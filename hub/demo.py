import sqlite3
from dataclasses import dataclass
from pathlib import Path

from hub.db import MIGRATIONS, initialize, open_site, require_site
from hub.inventory.seed import import_seed
from hub.models import utc_now
from hub.readers.fixture import Settings, demo_seed, settings_for


def fixture_initialize(database: Path, fixture: str, *, if_missing: bool = False) -> bool:
    settings = settings_for(fixture)
    return initialize(database, settings.site_id, settings.name, f"demo:{fixture}", if_missing=if_missing)


class VolumeUnavailable(ValueError):
    pass


FixtureUnavailable = VolumeUnavailable


@dataclass(frozen=True)
class FixtureVolume:
    settings: Settings
    profile: str

    def verify(self, conn: sqlite3.Connection) -> sqlite3.Row:
        if conn.execute("PRAGMA user_version").fetchone()[0] != len(MIGRATIONS):
            raise FixtureUnavailable("Unsupported or uninitialized fixture schema")
        try:
            return require_site(conn, self.settings.site_id, self.profile)
        except ValueError as exc:
            raise FixtureUnavailable(str(exc)) from exc


def fixture_open(database: Path, fixture: str) -> FixtureVolume:
    settings = settings_for(fixture)
    # Keep the PR 1 volume identifier so an existing fixture volume upgrades in place.
    volume = FixtureVolume(settings=settings, profile=f"demo:{fixture}")
    open_site(database, settings.site_id, volume.profile)
    return volume


def fixture_import(
    database: Path, fixture: str, operator: str, path: Path | None = None
) -> None:
    volume = fixture_open(database, fixture)
    packaged = demo_seed(fixture)
    raw = path.read_bytes() if path is not None else packaged
    bindings = (
        {source.id: (source.asset_id, source.object_id) for source in volume.settings.sources}
        if raw == packaged else None
    )
    import_seed(database, raw, operator, utc_now(), bindings=bindings, expected_profile=volume.profile)
