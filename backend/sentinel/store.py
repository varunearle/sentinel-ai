"""SQLite storage for gateway events and scan results, kept apart per lab.

Labs live in memory, so records from an earlier process belong to nobody. The
store therefore starts empty each time.
"""

from collections.abc import Callable, Collection, Sequence
from dataclasses import asdict
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    event,
    insert,
    select,
)

from .network import Event

MAX_EVENTS_PER_LAB = 5000
MAX_EVENTS_PER_READ = 500
MAX_EVENTS_FIRST_READ = 200
MAX_NUMBERED_ROWS = 20
AUDIT_SHOWN = 40
OPEN_ACTIONS = ("pending_approval", "unconfirmed", "active")

metadata = MetaData()

events_table = Table(
    "events",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("seq", Integer, primary_key=True),
    Column("ts", String, nullable=False),
    Column("origin", String, nullable=False),
    Column("src_ip", String, nullable=False),
    Column("dst_ip", String, nullable=False),
    Column("protocol", String, nullable=False),
    Column("port", Integer),
    Column("tls", Boolean),
    Column("method", String),
    Column("path", String),
    Column("username", String),
    Column("auth", String, nullable=False),
    Column("outcome", String, nullable=False),
    Column("status", Integer),
    Column("token_sha256", String),
    Column("decision", String, nullable=False),
    Column("diverted_to", String),
    Column("source_type", String, nullable=False),
)
devices_table = Table(
    "devices",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("mac", String, primary_key=True),
    Column("data", JSON, nullable=False),
)
scans_table = Table(
    "scans",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("number", Integer, primary_key=True),
    Column("data", JSON, nullable=False),
)
incidents_table = Table(
    "incidents",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("number", Integer, primary_key=True),
    Column("data", JSON, nullable=False),
)
honeytokens_table = Table(
    "honeytokens",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("number", Integer, primary_key=True),
    Column("sha256", String, nullable=False),
    Column("used", Boolean, nullable=False),
    Column("data", JSON, nullable=False),
)
actions_table = Table(
    "actions",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("number", Integer, primary_key=True),
    Column("open", Boolean, nullable=False),
    Column("data", JSON, nullable=False),
)
audit_table = Table(
    "audit",
    metadata,
    Column("lab_id", String, primary_key=True),
    Column("number", Integer, primary_key=True),
    Column("data", JSON, nullable=False),
)
ALL_TABLES = (
    events_table,
    devices_table,
    scans_table,
    incidents_table,
    honeytokens_table,
    actions_table,
    audit_table,
)


class Store:
    def __init__(self, path: str) -> None:
        self._engine = create_engine(f"sqlite:///{path}")
        event.listen(self._engine, "connect", _set_pragmas)
        metadata.drop_all(self._engine)
        metadata.create_all(self._engine)
        # What each lab's lists held at the last read. Dashboards ask for them every
        # two seconds and they rarely change, so a write clears the list it changed.
        # Callers must not change what they get.
        self._seen: dict[tuple[str, Table], Any] = {}

    def _cached(self, table: Table, lab_id: str, read: Callable[[], Any]) -> Any:
        key = (lab_id, table)
        if key not in self._seen:
            self._seen[key] = read()
        return self._seen[key]

    def _changed(self, lab_id: str, *tables: Table) -> None:
        for table in tables:
            self._seen.pop((lab_id, table), None)

    def close(self) -> None:
        self._engine.dispose()

    def add_events(
        self, lab_id: str, events: Sequence[Event], cited: Collection[int] = ()
    ) -> None:
        """Save events and drop the oldest, except those an incident cites."""
        if not events:
            return
        oldest_kept = events[-1].seq - MAX_EVENTS_PER_LAB
        with self._engine.begin() as db:
            db.execute(insert(events_table), [{"lab_id": lab_id, **asdict(e)} for e in events])
            if oldest_kept > 0:
                db.execute(
                    delete(events_table).where(
                        events_table.c.lab_id == lab_id,
                        events_table.c.seq <= oldest_kept,
                        events_table.c.seq.not_in(cited),
                    )
                )

    def events_after(self, lab_id: str, after: int) -> list[dict[str, Any]]:
        """Oldest first. With after=0, the most recent events."""
        limit = MAX_EVENTS_PER_READ if after > 0 else MAX_EVENTS_FIRST_READ
        query = select(events_table).where(events_table.c.lab_id == lab_id)
        if after > 0:
            query = query.where(events_table.c.seq > after).order_by(events_table.c.seq)
        else:
            query = query.order_by(events_table.c.seq.desc())
        with self._engine.connect() as db:
            rows = [_event_row(r) for r in db.execute(query.limit(limit))]
        return rows if after > 0 else rows[::-1]

    def event(self, lab_id: str, seq: int) -> dict[str, Any] | None:
        query = select(events_table).where(
            events_table.c.lab_id == lab_id, events_table.c.seq == seq
        )
        with self._engine.connect() as db:
            row = db.execute(query).first()
        return _event_row(row) if row else None

    def save_scan(
        self, lab_id: str, scan: dict[str, Any], devices: Sequence[dict[str, Any]]
    ) -> None:
        with self._engine.begin() as db:
            db.execute(insert(scans_table).values(lab_id=lab_id, number=scan["number"], data=scan))
            db.execute(delete(devices_table).where(devices_table.c.lab_id == lab_id))
            if devices:
                db.execute(
                    insert(devices_table),
                    [{"lab_id": lab_id, "mac": d["mac"], "data": d} for d in devices],
                )
        self._changed(lab_id, scans_table, devices_table)

    def devices(self, lab_id: str) -> list[dict[str, Any]]:
        return self._cached(devices_table, lab_id, lambda: self._read_devices(lab_id))

    def _read_devices(self, lab_id: str) -> list[dict[str, Any]]:
        query = (
            select(devices_table.c.data)
            .where(devices_table.c.lab_id == lab_id)
            .order_by(devices_table.c.mac)
        )
        with self._engine.connect() as db:
            return list(db.execute(query).scalars())

    def last_scan(self, lab_id: str) -> dict[str, Any] | None:
        return self._cached(scans_table, lab_id, lambda: self._read_last_scan(lab_id))

    def _read_last_scan(self, lab_id: str) -> dict[str, Any] | None:
        query = (
            select(scans_table.c.data)
            .where(scans_table.c.lab_id == lab_id)
            .order_by(scans_table.c.number.desc())
            .limit(1)
        )
        with self._engine.connect() as db:
            return db.execute(query).scalar()

    def save_incidents(self, lab_id: str, incidents: Sequence[dict[str, Any]]) -> None:
        rows = [{"lab_id": lab_id, "number": i["number"], "data": i} for i in incidents]
        self._replace(incidents_table, lab_id, rows)

    def incidents(self, lab_id: str) -> list[dict[str, Any]]:
        return self._cached(incidents_table, lab_id, lambda: self._read_incidents(lab_id))

    def _read_incidents(self, lab_id: str) -> list[dict[str, Any]]:
        return self._numbered(incidents_table, lab_id)

    def save_honeytokens(
        self, lab_id: str, tokens: Sequence[tuple[str, dict[str, Any]]]
    ) -> None:
        """Add or update. Each entry is a fingerprint and what the owner may see."""
        rows = [
            {
                "lab_id": lab_id,
                "number": data["number"],
                "sha256": sha256,
                "used": bool(data["uses"]),
                "data": data,
            }
            for sha256, data in tokens
        ]
        if rows:
            with self._engine.begin() as db:
                db.execute(insert(honeytokens_table).prefix_with("OR REPLACE"), rows)
            self._changed(lab_id, honeytokens_table)

    def honeytokens(self, lab_id: str) -> list[dict[str, Any]]:
        """Used ones, then the newest unused ones up to the limit. Oldest first."""
        return self._cached(honeytokens_table, lab_id, lambda: self._read_honeytokens(lab_id))

    def _read_honeytokens(self, lab_id: str) -> list[dict[str, Any]]:
        table = honeytokens_table
        query = (
            select(table.c.data)
            .where(table.c.lab_id == lab_id)
            .order_by(table.c.used.desc(), table.c.number.desc())
            .limit(MAX_NUMBERED_ROWS)
        )
        with self._engine.connect() as db:
            return sorted(db.execute(query).scalars(), key=lambda t: t["number"])

    def save_actions(self, lab_id: str, actions: Sequence[dict[str, Any]]) -> None:
        rows = [
            {
                "lab_id": lab_id,
                "number": a["number"],
                "open": a["status"] in OPEN_ACTIONS,
                "data": a,
            }
            for a in actions
        ]
        if rows:
            with self._engine.begin() as db:
                db.execute(insert(actions_table).prefix_with("OR REPLACE"), rows)
            self._changed(lab_id, actions_table)

    def actions(self, lab_id: str) -> list[dict[str, Any]]:
        """Open ones, then the newest finished ones up to the limit. Newest first."""
        return self._cached(actions_table, lab_id, lambda: self._read_actions(lab_id))

    def _read_actions(self, lab_id: str) -> list[dict[str, Any]]:
        table = actions_table
        query = (
            select(table.c.data)
            .where(table.c.lab_id == lab_id)
            .order_by(table.c.open.desc(), table.c.number.desc())
            .limit(MAX_NUMBERED_ROWS)
        )
        with self._engine.connect() as db:
            return sorted(db.execute(query).scalars(), key=lambda a: -a["number"])

    def add_audit(self, lab_id: str, entries: Sequence[dict[str, Any]]) -> None:
        """Entries are only ever added. A reset removes the whole lab's records."""
        if entries:
            rows = [{"lab_id": lab_id, "number": e["number"], "data": e} for e in entries]
            with self._engine.begin() as db:
                db.execute(insert(audit_table), rows)
            self._changed(lab_id, audit_table)

    def audit(self, lab_id: str, limit: int | None = AUDIT_SHOWN) -> list[dict[str, Any]]:
        """Newest first."""
        if limit == AUDIT_SHOWN:
            return self._cached(audit_table, lab_id, lambda: self._read_audit(lab_id, limit))
        return self._read_audit(lab_id, limit)

    def _read_audit(self, lab_id: str, limit: int | None) -> list[dict[str, Any]]:
        query = (
            select(audit_table.c.data)
            .where(audit_table.c.lab_id == lab_id)
            .order_by(audit_table.c.number.desc())
            .limit(limit)
        )
        with self._engine.connect() as db:
            return list(db.execute(query).scalars())

    def existing_events(self, lab_id: str, seqs: Collection[int]) -> set[int]:
        """Which of these events this lab has."""
        wanted = [s for s in seqs if 0 < s < 2**31][:MAX_EVENTS_PER_READ]
        query = select(events_table.c.seq).where(
            events_table.c.lab_id == lab_id, events_table.c.seq.in_(wanted)
        )
        with self._engine.connect() as db:
            return set(db.execute(query).scalars())

    def case_events(
        self, lab_id: str, sources: Sequence[str], wanted: Collection[int]
    ) -> dict[int, dict[str, Any]]:
        """The wanted events and the latest ones these sources sent themselves."""
        table = events_table
        ours = select(table).where(table.c.lab_id == lab_id)
        latest = (
            ours.where(table.c.src_ip.in_(sources), table.c.origin == "home")
            .order_by(table.c.seq.desc())
            .limit(MAX_EVENTS_FIRST_READ)
        )
        cited = ours.where(table.c.seq.in_(sorted(wanted)[:2000]))
        with self._engine.connect() as db:
            rows = [_event_row(r) for query in (latest, cited) for r in db.execute(query)]
        return {r["seq"]: r for r in sorted(rows, key=lambda r: r["seq"])}

    def _replace(self, table: Table, lab_id: str, rows: list[dict[str, Any]]) -> None:
        with self._engine.begin() as db:
            db.execute(delete(table).where(table.c.lab_id == lab_id))
            if rows:
                db.execute(insert(table), rows)
        self._changed(lab_id, table)

    def _numbered(self, table: Table, lab_id: str) -> list[dict[str, Any]]:
        query = (
            select(table.c.data)
            .where(table.c.lab_id == lab_id)
            .order_by(table.c.number.desc())
            .limit(MAX_NUMBERED_ROWS)
        )
        with self._engine.connect() as db:
            return list(db.execute(query).scalars())[::-1]

    def delete_lab(self, lab_id: str) -> None:
        with self._engine.begin() as db:
            for table in ALL_TABLES:
                db.execute(delete(table).where(table.c.lab_id == lab_id))
        self._changed(lab_id, *ALL_TABLES)


def _event_row(row: Any) -> dict[str, Any]:
    return {k: v for k, v in row._mapping.items() if k != "lab_id"}


def _set_pragmas(connection: Any, _record: Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=OFF")
    cursor.close()
