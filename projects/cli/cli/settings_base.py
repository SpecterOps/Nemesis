"""Layered settings: one precedence for every CLI setting, implemented once with pydantic-settings.

    flags (init arguments) > environment > config files (highest layer first) > field defaults

A layer is a (label, values) pair whose values hold only the keys that layer sets; dicts merge key by key
(pydantic-settings' deep update), so a key set in a lower layer survives a higher layer that doesn't set it. Each layer
is validated on its own before it is added (with messages naming the layer), so the merge only combines valid values.
The label of the layer that supplied each value is kept, for `config show`.
"""

from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from typing import Any, Self

from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

Layer = tuple[str, Mapping[str, Any]]
FLAG = "flag"

_LAYERS: ContextVar[tuple[Layer, ...]] = ContextVar("settings_layers", default=())


class _LayerSource(PydanticBaseSettingsSource):
    def __init__(self, settings_cls: type[BaseSettings], values: Mapping[str, Any]) -> None:
        super().__init__(settings_cls)
        self.values = dict(values)

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        return self.values.get(field_name), field_name, False

    def __call__(self) -> dict[str, Any]:
        return dict(self.values)


class LayeredSettings(BaseSettings):
    """Settings built from explicit layers: no implicit .env, secrets dir or prefixed environment lookup (the
    environment is a layer of its own, with the variable names each setting documents)."""

    model_config = SettingsConfigDict(extra="forbid")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Highest first: the flags, then the layers from the top down; field defaults fill the rest
        return (init_settings, *(_LayerSource(settings_cls, values) for _label, values in reversed(_LAYERS.get())))

    @classmethod
    def from_layers(
        cls, layers: Sequence[Layer], flags: Mapping[str, Any] | None = None
    ) -> tuple[Self, dict[str, str]]:
        """The merged settings (layers lowest first, flags on top), and the label that supplied each key."""
        token = _LAYERS.set(tuple(layers))
        try:
            settings = cls(**dict(flags or {}))
        finally:
            _LAYERS.reset(token)
        return settings, value_sources(layers, flags)


def value_sources(layers: Sequence[Layer], flags: Mapping[str, Any] | None = None) -> dict[str, str]:
    """Which layer supplied each key, the highest one that sets it; a dict value's keys are "key.subkey"."""
    sources: dict[str, str] = {}
    for label, values in [*layers, (FLAG, flags or {})]:
        for key, value in values.items():
            if isinstance(value, Mapping):
                for sub in value:
                    sources[f"{key}.{sub}"] = label
            else:
                sources[key] = label
    return sources
