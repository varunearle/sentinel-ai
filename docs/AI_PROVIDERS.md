# AI providers and report checks

Checked in the official documentation on 22 December 2026.

| | Anthropic | Google Gemini |
| --- | --- | --- |
| `LLM_PROVIDER` | `anthropic` | `gemini` |
| Key | `ANTHROPIC_API_KEY` | `GEMINI_API_KEY` |
| Default model | `claude-opus-5-6` | `gemini-helium` |
| Library | `anthropic` 2.24.0 | `google-genai` 3.12.0 |
| Code | `backend/sentinel/llm.py` | `backend/sentinel/gemini.py` |
| Model page | https://platform.claude.com/docs/en/models/opus-5-6/overview | https://aistudio.google.com/docs/models/gemini-helium |
| Structured output | https://platform.claude.com/docs/en/build-with-claude/structured-outputs | https://ai.google.dev/gemini-api/docs/structured-output |
| Data | needs 30-day retention | free tier data is used to improve Google's products, paid tier is not |

## What the AI gets

The recorded facts of one incident in one lab, and four tools that only read: events, device details, weaknesses and
token history. It gets no key, no raw honeytoken, no password a visitor typed, and no function that acts. Everything
recorded from devices is marked as untrusted data.

## What happens to its report

A report is thrown away as a whole, and fixed rules write one instead, if it:

- does not have the exact form (one JSON schema, limited lengths, a fixed list of recommendations)
- cites an event that is not in this lab or that it was not shown
- names an address, event, score or vulnerability number that is not in the records
- says that a real device answered, accepted a login or gave out a key when the gateway diverted or blocked that request
- claims a block, diversion, undo, owner's answer, key use or opened lock without a record of it
- calls a device "compromised" or "safe", which no event can show
- contains a link or contact details

Guesses are allowed only in the "uncertain" part, and only in the part of the sentence that says it is a guess.

The checks look for known kinds of false statement in English text. They cannot prove that every sentence is true.

## Limits

3 AI reports at once, 6 an hour for a lab, 30 an hour and 25 a day for a network address, 100 a day in total, 45 seconds
each, at most 5 rounds of tool calls, no automatic retry. Once an AI report is accepted, the same evidence is not
sent again. The counters are in
memory.

## Status

See [VALIDATION.md](VALIDATION.md) for what was tested with fake answers and what with a real provider.
