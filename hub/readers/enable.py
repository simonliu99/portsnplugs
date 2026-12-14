from contextlib import closing
from datetime import datetime
from pathlib import Path

from pydantic import TypeAdapter

from hub.audit import write as audit
from hub.db import connect, transaction
from hub.demo import FixtureVolume
from hub.models import ID, Label
from hub.readers.fixture import Source, packaged_settings


def reconciliation_settings(volume: FixtureVolume, path: Path | None) -> dict[str, Source]:
    if path is not None:
        try:
            if path.read_bytes() == packaged_settings(volume.profile.removeprefix("demo:")):
                return {source.id: source for source in volume.settings.sources}
        except OSError:
            pass
    return {}


def enable_readers(
    database: Path, volume: FixtureVolume, operator: str, identities: list[str], now: datetime,
    settings_path: Path | None,
) -> tuple[list[str], list[str]]:
    operator = TypeAdapter(Label).validate_python(operator)
    source_ids: set[str] = {TypeAdapter(ID).validate_python(identity) for identity in identities}
    settings = reconciliation_settings(volume, settings_path)
    enabled: list[str] = []
    refused: list[str] = []
    assets: list[str] = []
    with closing(connect(database)) as conn, transaction(conn, write=True):
        volume.verify(conn)
        for identity in sorted(source_ids):
            source = settings.get(identity)
            row = conn.execute(
                """
                SELECT b.asset_id, b.object_id
                FROM source_bindings b JOIN assets a ON a.id = b.asset_id
                WHERE b.id = ? AND a.retired_at IS NULL
                """,
                (identity,),
            ).fetchone()
            if (
                source is None or row is None
                or (row["asset_id"], row["object_id"]) != (source.asset_id, source.object_id)
            ):
                refused.append(identity)
                continue
            conn.execute(
                """
                UPDATE source_bindings
                SET suspended = 0, restore_inhibited = 0, generation = generation + 1
                WHERE id = ?
                """,
                (identity,),
            )
            assets.append(source.asset_id)
            enabled.append(identity)
        audit.append(
            conn, audit.host_actor(operator), now,
            audit.ReadersEvent(tuple(enabled), tuple(refused), tuple(assets)),
        )
    return enabled, refused
