"""A chat turn's steps for the page: what the chatbot did before it answered, in order, and the answer itself.

The model's text before a tool call is a "working note"; the text of its last model response, when no tool call
follows it, is the answer. A turn's steps are the notes and the tool calls, in the order the stream showed them
(`{"kind": "note", "text"}` and `{"kind": "tool", "id", "tool", "args", "ok"}`), built from the model messages stored
with the turn: the same masked argument summary as the stream, and never a tool's result.
"""

from typing import Any

from agents.chat_turn import argument_summary
from pydantic_ai.messages import (
    ModelMessage,
    ModelMessagesTypeAdapter,
    ModelRequest,
    ModelResponse,
    RetryPromptPart,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)


def _stored_tool_steps(tools: Any) -> list[dict[str, Any]]:
    """The tool lines stored with a turn (a turn without readable messages has only these)."""
    return [
        {"kind": "tool", "id": t.get("id"), "tool": t.get("tool"), "args": t.get("args") or "", "ok": t.get("ok")}
        for t in tools or []
        if isinstance(t, dict) and t.get("tool")
    ]


def steps_of_messages(messages: list[ModelMessage]) -> tuple[list[dict[str, Any]], str]:
    """The steps and the answer of a turn's MESSAGES. The answer is the text of the last model response when it calls
    no tool; a turn that did not end in such text has none (all its text is notes)."""
    steps: list[dict[str, Any]] = []
    by_call: dict[str, dict[str, Any]] = {}
    last_text: tuple[int, str] | None = None  # (index in steps of its note, text) of the last response with text
    last_call_after = False  # a tool call came after that text
    for message in messages:
        if isinstance(message, ModelResponse):
            text = "".join(p.content for p in message.parts if isinstance(p, TextPart))
            calls = [p for p in message.parts if isinstance(p, ToolCallPart)]
            if text.strip():
                steps.append({"kind": "note", "text": text})
                last_text = (len(steps) - 1, text)
                last_call_after = False
            if calls:
                last_call_after = True
            for call in calls:
                step = {
                    "kind": "tool",
                    "id": call.tool_call_id,
                    "tool": call.tool_name,
                    "args": argument_summary(call.tool_name, call.args_as_dict()),
                    "ok": False,  # until a result says otherwise: a call without one was cut off
                }
                steps.append(step)
                by_call[call.tool_call_id] = step
        elif isinstance(message, ModelRequest):
            for part in message.parts:
                if isinstance(part, ToolReturnPart | RetryPromptPart) and part.tool_call_id in by_call:
                    by_call[part.tool_call_id]["ok"] = isinstance(part, ToolReturnPart)
    answer = ""
    if last_text is not None and not last_call_after:
        index, answer = last_text
        del steps[index]
    return steps, answer


def turn_steps(model_messages: Any, tools: Any, reply: str, status: str) -> tuple[list[dict[str, Any]], str]:
    """The (steps, answer) of a stored turn. Without readable model messages (a failed turn stores none, and an old
    row may not parse) the turn's stored tool lines are the steps, and its reply is the answer of a succeeded turn or
    one note of a failed one."""
    try:
        messages = ModelMessagesTypeAdapter.validate_python(model_messages or [])
    except Exception:
        messages = []
    if messages:
        steps, answer = steps_of_messages(messages)
        if steps or answer:
            return steps, answer
    steps = _stored_tool_steps(tools)
    if status == "succeeded":
        return steps, reply
    if reply.strip():
        steps.insert(0, {"kind": "note", "text": reply})
    return steps, ""
