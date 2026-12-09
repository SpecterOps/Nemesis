"""The hooks an agent definition names: input builders (run input -> prompt values) and output handlers (run output
-> writes), registered by name. Definitions carry only the name, never code (plan §4.1).

The generic hooks are the ones a UI-defined agent may pick. Built-in agents may register their own (step 4,
`builtin/hooks.py`), which only built-in definitions may name. The generic ones are placeholders until the runner
(step 3b) fills them in; `none` already does nothing.
"""

from collections.abc import Awaitable, Callable
from typing import Any

# What a hook is given and returns is the runner's contract (step 3b); here only the names matter
Hook = Callable[..., Awaitable[Any]]

GENERIC_INPUT_BUILDERS: frozenset[str] = frozenset({"none", "file_text", "finding_summary"})
GENERIC_OUTPUT_HANDLERS: frozenset[str] = frozenset({"none", "transform", "findings"})

INPUT_BUILDERS: dict[str, Hook] = {}
OUTPUT_HANDLERS: dict[str, Hook] = {}


async def _nothing(*_args: Any, **_kwargs: Any) -> None:
    return None


def _placeholder(kind: str, name: str) -> Hook:
    async def hook(*_args: Any, **_kwargs: Any) -> Any:
        raise NotImplementedError(f"The {kind} {name!r} is not implemented yet")

    hook.__name__ = f"{kind}_{name}"
    return hook


def register_input_builder(name: str, hook: Hook) -> None:
    INPUT_BUILDERS[name] = hook


def register_output_handler(name: str, hook: Hook) -> None:
    OUTPUT_HANDLERS[name] = hook


register_input_builder("none", _nothing)
register_output_handler("none", _nothing)
for _name in GENERIC_INPUT_BUILDERS - {"none"}:
    register_input_builder(_name, _placeholder("input_builder", _name))
for _name in GENERIC_OUTPUT_HANDLERS - {"none"}:
    register_output_handler(_name, _placeholder("output_handler", _name))
