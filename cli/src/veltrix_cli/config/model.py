"""Configuration model: profiles in a YAML file, overridden by environment variables."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

OutputFormat = Literal["table", "json", "csv"]
ColorMode = Literal["auto", "always", "never"]
LogLevel = Literal["debug", "info", "warning", "error"]
Language = Literal["auto", "en", "fr"]
SecretStore = Literal["auto", "keyring", "file"]
SecretName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
ProfileName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
PresetName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
ItemName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]


class NetworkSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    user_agent: str = Field(default="VELTRIX-OSINT-CLI", min_length=1, max_length=200)
    retries: int = Field(default=2, ge=0, le=5)  # new attempts after a transient failure (429, 503, dropped link)


class PluginSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disabled: list[str] = Field(default_factory=list)


class Preset(BaseModel):
    """A named choice of collection modules and plugins (`collect --preset NAME`)."""

    model_config = ConfigDict(extra="forbid")

    description: str = Field(default="", max_length=200)
    modules: list[ItemName] = Field(default_factory=list, max_length=20)
    plugins: list[ItemName] = Field(default_factory=list, max_length=100)


class Profile(BaseModel):
    """One named set of settings. Secrets are kept apart and never printed in clear."""

    model_config = ConfigDict(extra="forbid")

    output: OutputFormat = "table"
    language: Language = "auto"
    color: ColorMode = "auto"
    log_level: LogLevel = "warning"
    database_url: str | None = None
    store_evidence: bool = True  # keep raw source responses with their hash during collection
    # RFC 3161 timestamp authority: when set, `collect` has each new seal timestamped there.
    tsa_url: str | None = None
    network: NetworkSettings = Field(default_factory=NetworkSettings)
    plugins: PluginSettings = Field(default_factory=PluginSettings)
    presets: dict[PresetName, Preset] = Field(default_factory=dict)
    # Where `config secret set` stores a value: the system keyring (auto: when one is usable) or this file.
    secret_store: SecretStore = "auto"  # noqa: S105  # nosec B105 - a store name, not a secret
    secrets: dict[SecretName, str] = Field(default_factory=dict)  # file store, owner-only file
    keyring_secrets: list[SecretName] = Field(default_factory=list)  # names only: the values are in the keyring

    @field_validator("tsa_url")
    @classmethod
    def _https(cls, value: str | None) -> str | None:
        if value is not None and (not value.startswith("https://") or len(value) > 300):
            raise ValueError("tsa_url must be an https:// URL of 300 characters at most")
        return value

    @field_validator("database_url")
    @classmethod
    def _sqlite_or_postgres(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith(("sqlite:///", "postgresql+psycopg://", "postgresql://")):
            raise ValueError("database_url must be a sqlite:/// or postgresql:// URL")
        return value


class ConfigFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active_profile: ProfileName = "default"
    profiles: dict[ProfileName, Profile] = Field(default_factory=lambda: {"default": Profile()})


# Keys `config set` may change, with dotted paths inside the active profile.
SETTABLE_KEYS: tuple[str, ...] = (
    "output",
    "language",
    "color",
    "log_level",
    "database_url",
    "store_evidence",
    "tsa_url",
    "secret_store",
    "network.timeout_seconds",
    "network.retries",
    "network.user_agent",
)
