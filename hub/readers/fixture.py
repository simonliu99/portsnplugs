import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, FiniteFloat, NonNegativeInt

from hub.models import ID, BmcHealth, BmcPower, Label, Mode, StrictModel

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
DEMO_NAMES = ("minimal", "dual", "training")
PAYLOAD_KINDS = {"switch": "switch", "pdu-a": "pdu", "pdu-b": "pdu", "ups": "ups", "metrics": "metrics"}


class Source(StrictModel):
    id: ID
    asset_id: ID
    object_id: Label
    endpoint: Literal["switch.test", "pdu-a.test", "pdu-b.test", "ups.test", "metrics.test"]
    payload: Literal["switch", "pdu-a", "pdu-b", "ups", "metrics"]
    kind: Literal["switch", "pdu", "ups", "metrics"]
    mode: Mode
    freshness_seconds: int = Field(gt=0, le=86400)
    timeout_seconds: float = Field(gt=0, le=10)
    interval_seconds: int = Field(gt=0, le=600)
    future_tolerance_seconds: int = Field(ge=0, le=60)


class Settings(StrictModel):
    site_id: ID
    name: Label
    sources: tuple[Source, ...]
    grafana_url: Literal["https://grafana.example.test/d/demo-node"] | None = None


def packaged_settings(demo: str) -> bytes:
    if demo not in DEMO_NAMES:
        raise ValueError("Choose a packaged synthetic demo")
    return (FIXTURES / "settings" / f"{demo}.json").read_bytes()


def settings_for(demo: str) -> Settings:
    settings = Settings.model_validate_json(packaged_settings(demo))
    if len({source.id for source in settings.sources}) != len(settings.sources):
        raise ValueError("Duplicate packaged source ID")
    for source in settings.sources:
        if PAYLOAD_KINDS[source.payload] != source.kind or source.endpoint != f"{source.payload}.test":
            raise ValueError("Invalid packaged source configuration")
    return settings


def demo_seed(demo: str) -> bytes:
    if demo not in DEMO_NAMES:
        raise ValueError("Choose a packaged synthetic demo")
    return (FIXTURES / "seeds" / f"{demo}.yaml").read_bytes()


class PortSample(StrictModel):
    id: ID
    admin_state: Literal["up", "down", "testing"] | None = None
    speed_mbps: NonNegativeInt | None = None
    vlans: tuple[Annotated[int, Field(ge=1, le=4094)], ...] = ()
    macs: tuple[Annotated[str, Field(pattern=r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")], ...] = ()


class SwitchSample(StrictModel):
    kind: Literal["switch"]
    ports: tuple[PortSample, ...]


AdminState = Literal["up", "down", "testing"]


class ObservedPort(PortSample):
    admin_state: AdminState | None = Field(default=None, exclude_if=lambda state: state is None)


class ObservedSwitchSample(StrictModel):
    kind: Literal["switch"]
    ports: tuple[ObservedPort, ...]


class OutletSample(StrictModel):
    id: ID
    energized: bool | None = None


class PduSample(StrictModel):
    kind: Literal["pdu"]
    outlets: tuple[OutletSample, ...]


class UpsSample(StrictModel):
    kind: Literal["ups"]
    state: Literal["online", "on_battery", "offline"] | None = None
    charge_percent: Annotated[FiniteFloat, Field(ge=0, le=100)] | None = None
    load_percent: Annotated[FiniteFloat, Field(ge=0)] | None = None
    runtime_seconds: NonNegativeInt | None = None


class FilesystemSample(StrictModel):
    mount: Label
    used_bytes: NonNegativeInt
    total_bytes: NonNegativeInt


class MetricsSample(StrictModel):
    kind: Literal["metrics"]
    cpu_percent: Annotated[FiniteFloat, Field(ge=0, le=100)] | None = None
    memory_used_bytes: NonNegativeInt | None = None
    filesystems: tuple[FilesystemSample, ...] | None = None


class BmcSample(StrictModel):
    kind: Literal["bmc"]
    power: BmcPower | None
    health: BmcHealth | None


FixtureSample = SwitchSample | PduSample | UpsSample | MetricsSample
Sample = Annotated[ObservedSwitchSample | PduSample | UpsSample | MetricsSample | BmcSample, Field(discriminator="kind")]


class MetricSeries(StrictModel):
    identity: Label | None = None
    instance: Label
    sample_at: AwareDatetime | None
    values: MetricsSample


class Reply(StrictModel):
    endpoint: Label
    identity: Label
    provenance: Label
    sample_at: AwareDatetime | None = None
    sample: Annotated[FixtureSample, Field(discriminator="kind")] | None = None
    series: tuple[MetricSeries, ...] = ()


Transport = Callable[[Source], Awaitable[Reply]]


async def packaged_transport(source: Source) -> Reply:
    # Source payload is an enum from the packaged catalog.
    return Reply.model_validate_json(
        (FIXTURES / "payloads" / f"{source.payload}.json").read_bytes()
    )


class IdentityMismatch(ValueError):
    pass


def normalize(source: Source, response: Reply) -> tuple[FixtureSample, AwareDatetime | None, str]:
    if response.endpoint != source.endpoint:
        raise IdentityMismatch("Fixture endpoint mismatch")
    if source.kind == "metrics":
        matches = [series for series in response.series if series.identity == source.object_id]
        if len(matches) != 1:
            raise IdentityMismatch("Metric object identity mismatch")
        series = matches[0]
        return series.values, series.sample_at, response.provenance
    if response.identity != source.object_id:
        raise IdentityMismatch("Fixture object identity mismatch")
    if response.sample is None or response.sample.kind != source.kind:
        raise ValueError("Fixture response does not match source capability")
    return response.sample, response.sample_at, response.provenance


def encode_sample(sample: Sample | SwitchSample, provenance: str) -> str:
    return json.dumps({"sample": sample.model_dump(mode="json"), "provenance": provenance})
