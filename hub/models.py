from datetime import UTC, date, datetime, time
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, StringConstraints

ID = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
SiteDescription = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
AssetKind = Literal["node", "switch", "pdu", "ups"]
SourceKind = Literal["switch", "pdu", "ups", "metrics", "bmc"]
BmcPower = Literal["on", "off", "powering_on", "powering_off", "paused", "sleeping", "hibernating"]
BmcHealth = Literal["ok", "warning", "critical"]
Mode = Literal["synthetic", "captured_snapshot", "live"]
Role = Literal["viewer", "editor"]
LinkKind = Literal["ethernet", "power_feed"]
LINK_ENDPOINT_KINDS: dict[LinkKind, tuple[str, str]] = {
    "ethernet": ("port", "interface"),
    "power_feed": ("outlet", "psu"),
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def utc_now() -> datetime:
    return datetime.now(UTC)


def stamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def verification_time(value: AwareDatetime | date) -> datetime:
    return value if isinstance(value, datetime) else datetime.combine(value, time.min, UTC)
