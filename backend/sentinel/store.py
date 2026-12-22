"""SQLite storage for gateway events and scan results, kept apart per lab.

Labs live in memory, so records from an earlier process belong to nobody. The
store therefore starts empty each time.
"""

from collections.abc import Sequence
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
ALL_TABLES = (events_table, devices_table, scans_table)


class Store:
    def __init__(self, path: str) -> None:
        self._engine = create_engine(f"sqlite:///{path}")
        event.listen(self._engine, "connect", _set_pragmas)
        metadata.drop_all(self._engine)
        metadata.create_all(self._engine)

    def close(self) -> None:
        self._engine.dispose()

    def add_events(self, lab_id: str, events: Sequence[Event]) -> None:
        if not events:
            return
        oldest_kept = events[-1].seq - MAX_EVENTS_PER_LAB
        with self._engine.begin() as db:
            db.execute(insert(events_table), [{"lab_id": lab_id, **asdict(e)} for e in events])
            db.execute(
                delete(events_table).where(
                    events_table.c.lab_id == lab_id, events_table.c.seq <= oldest_kept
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

    def devices(self, lab_id: str) -> list[dict[str, Any]]:
        query = (
            select(devices_table.c.data)
            .where(devices_table.c.lab_id == lab_id)
            .order_by(devices_table.c.mac)
        )
        with self._engine.connect() as db:
            return list(db.execute(query).scalars())

    def last_scan(self, lab_id: str) -> dict[str, Any] | None:
        query = (
            select(scans_table.c.data)
            .where(scans_table.c.lab_id == lab_id)
            .order_by(scans_table.c.number.desc())
            .limit(1)
        )
        with self._engine.connect() as db:
            return db.execute(query).scalar()

    def delete_lab(self, lab_id: str) -> None:
        with self._engine.begin() as db:
            for table in ALL_TABLES:
                db.execute(delete(table).where(table.c.lab_id == lab_id))


def _event_row(row: Any) -> dict[str, Any]:
    return {k: v for k, v in row._mapping.items() if k != "lab_id"}


def _set_pragmas(connection: Any, _record: Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=OFF")
    cursor.close()
