"""The AI investigator on Google Gemini, through the Interactions API.

It has the same instructions, the same read-only tools and the same limits as
the one in llm.py, and its report goes through the same checks.

Docs: https://ai.google.dev/gemini-api/docs/function-calling
      https://ai.google.dev/gemini-api/docs/structured-output
"""

import asyncio
import logging
import random
from typing import Any

from google import genai
from google.genai import types
from google.genai.interactions import Interaction

from .agent import CaseFile, Notebook
from .llm import (
    MAX_OUTPUT_TOKENS,
    MAX_TOOL_CALLS,
    MAX_TURNS,
    REPORT_SCHEMA,
    SYSTEM,
    TOOL_DEFINITIONS,
    InvestigatorFailed,
    answer_tool_call,
    first_message,
    read_report,
)

log = logging.getLogger("sentinel")

# Google answers 503 when a model is overloaded, and advises to wait longer each time.
# Only that answer is tried again. The deadline of the whole run still holds.
OVERLOADED = 503
PAUSES = (1, 2, 4, 8)
pause = asyncio.sleep

TOOLS = [
    {
        "type": "function",
        "name": tool["name"],
        "description": tool["description"],
        "parameters": tool["input_schema"],
    }
    for tool in TOOL_DEFINITIONS
]


class _Overloaded(Exception):
    """The service is too busy right now."""


class GeminiInvestigator:
    def __init__(self, client: Any, model: str, timeout: float) -> None:
        self._client = client
        self._model = model
        self._timeout = timeout
        self.label = f"{model} (Google)"

    async def investigate(self, case: CaseFile, notebook: Notebook) -> Any:
        steps: list[dict[str, Any]] = [
            {"type": "user_input", "content": [{"type": "text", "text": first_message(case)}]}
        ]
        calls_left = MAX_TOOL_CALLS
        for turn in range(MAX_TURNS):
            may_use_tools = turn < MAX_TURNS - 1 and calls_left > 0
            reply = await self._ask(steps, may_use_tools)
            if reply.status == "completed":
                return read_report(reply.output_text or "")
            calls = [s for s in reply.steps or [] if s.type == "function_call"]
            if reply.status != "requires_action" or not may_use_tools or not calls:
                raise InvestigatorFailed(_why_stopped(reply.status))
            # The whole answer goes back, thoughts included, or the API refuses the next request.
            steps += [s.model_dump(exclude_none=True) for s in reply.steps]
            for call in calls:
                calls_left -= 1
                text, failed = answer_tool_call(
                    case, notebook, call.name, call.arguments, calls_left >= 0
                )
                steps.append(
                    {
                        "type": "function_result",
                        "name": call.name,
                        "call_id": call.id,
                        "result": [{"type": "text", "text": text}],
                        "is_error": failed,
                    }
                )
        raise InvestigatorFailed("it did not finish in time")

    async def _ask(self, steps: list[dict[str, Any]], may_use_tools: bool) -> Any:
        for seconds in PAUSES:
            try:
                return await self._ask_once(steps, may_use_tools)
            except _Overloaded:
                await pause(seconds * random.uniform(1, 1.5))
        try:
            return await self._ask_once(steps, may_use_tools)
        except _Overloaded:
            raise InvestigatorFailed("the AI service is overloaded") from None

    async def _ask_once(self, steps: list[dict[str, Any]], may_use_tools: bool) -> Any:
        try:
            reply = await self._client.aio.interactions.create(
                model=self._model,
                input=steps,
                system_instruction=SYSTEM,
                tools=TOOLS,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": REPORT_SCHEMA,
                },
                generation_config={
                    "tool_choice": "auto" if may_use_tools else "none",
                    "thinking_level": "low",
                    "max_output_tokens": MAX_OUTPUT_TOKENS,
                },
                store=False,
                timeout=self._timeout,
            )
            if not isinstance(reply, Interaction):
                raise TypeError("not an interaction")
            return reply
        except Exception as error:
            # The SDK also lets plain Python errors out when an answer has a wrong form.
            # The details can name the account, so only the kind of error is logged.
            log.warning("AI investigator failed: %s", type(error).__name__)
            if getattr(error, "status_code", None) == OVERLOADED:
                raise _Overloaded from None
            if type(error).__name__ == "APITimeoutError":
                raise InvestigatorFailed("it did not answer in time") from None
            raise InvestigatorFailed("the AI service returned an error") from None


def _why_stopped(status: str | None) -> str:
    if status == "incomplete":
        return "its answer was cut off"
    return "it gave no usable answer"


def connect(api_key: str, model: str, timeout: float) -> GeminiInvestigator:
    options = types.HttpOptions(retry_options=types.HttpRetryOptions(attempts=1))
    return GeminiInvestigator(genai.Client(api_key=api_key, http_options=options), model, timeout)
