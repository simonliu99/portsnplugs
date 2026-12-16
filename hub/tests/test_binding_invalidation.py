import asyncio
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from hub.db import connect, transaction
from hub.demo import fixture_initialize, fixture_open
from hub.inventory.seed import import_seed
from hub.readers.claims import SourceClaims
from hub.readers.fixture import FIXTURES, Reply, Source, demo_seed, packaged_transport
from hub.readers.refresh import Refresh
from hub.tests.support import (
    INVENTORY,
    TestClock,
    cli,
    fixture_client,
    login,
    provision,
    seeded,
    write_headers,
)


@pytest.mark.parametrize("operation", ["address", "retire"])
def test_inventory_binding_invalidation_and_late_fixture_reply(tmp_path: Path, operation: str) -> None:
    database = seeded(tmp_path)
    clock = TestClock()
    account = provision(database, "editor")
    settings = fixture_open(database, "dual")
    switch = next(source for source in settings.settings.sources if source.id == "source-switch")
    volume = replace(settings, settings=settings.settings.model_copy(update={"sources": (switch,)}))
    calls: list[Source] = []

    with fixture_client(database, clock=clock) as app, closing(connect(database)) as conn:
        security = login(app, account)

        async def exercise() -> None:
            started, release = asyncio.Event(), asyncio.Event()

            async def transport(source: Source) -> Reply:
                calls.append(source)
                if len(calls) == 2:
                    started.set()
                    await release.wait()
                return await packaged_transport(source)

            refresh = Refresh(database, volume, claims=SourceClaims(), clock=clock, transport=transport)
            refresh.tick()
            await refresh.drain()
            assert calls == [switch]
            original = tuple(conn.execute("SELECT * FROM observations WHERE source_id = ?", (switch.id,)).fetchone())
            assert app.get("/api/v1/networking").json()["switches"][0]["observation"]["quality"] == "fresh"
            clock.advance(switch.interval_seconds)
            refresh.tick()
            await asyncio.wait_for(started.wait(), timeout=20)
            try:
                body: dict[str, object] = (
                    {"management_address": "192.0.2.42"} if operation == "address" else {"retire": True}
                )
                response = app.patch(
                    INVENTORY + "/assets/fabric", headers=write_headers(app, security), json=body,
                )
                assert response.status_code == 200, response.text
                assert calls == [switch, switch]
                assert tuple(conn.execute(
                    "SELECT asset_id, object_id, generation, suspended FROM source_bindings WHERE id = ?",
                    (switch.id,),
                ).fetchone()) == (switch.asset_id, switch.object_id, 2, 1)
            finally:
                release.set()
            await refresh.drain()
            assert tuple(conn.execute("SELECT * FROM observations WHERE source_id = ?", (switch.id,)).fetchone()) == original
            switches = app.get("/api/v1/networking").json()["switches"]
            assert switches == [] if operation == "retire" else switches[0]["observation"] is None
            if operation == "retire":
                node = app.get("/api/v1/nodes/compute").json()["node"]
                assert node["switches"] == []
                assert conn.execute("SELECT ended_at FROM links WHERE id = 'network-compute'").fetchone()[0]
            for _ in range(2):
                clock.advance(switch.interval_seconds)
                refresh.tick()
                await refresh.drain()
                assert calls == [switch, switch]

            restarted = fixture_open(database, "dual")
            restarted = replace(restarted, settings=restarted.settings.model_copy(update={"sources": (switch,)}))
            refresh = Refresh(database, restarted, claims=SourceClaims(), clock=clock, transport=transport)
            refresh.tick()
            await refresh.drain()
            assert calls == [switch, switch]

            enable = ("readers", "enable", "--operator", "host-test", "--settings",
                      str(FIXTURES / "settings" / "dual.json"), switch.id)
            refusal_command = enable
            if operation == "address":
                mismatch = tmp_path / "mismatch" / database.name
                fixture_initialize(mismatch, "dual")
                import_seed(
                    mismatch, demo_seed("dual"), "fixture-operator", clock(),
                    bindings=None, expected_profile="demo:dual",
                )
                with closing(connect(mismatch)) as mismatch_conn:
                    with transaction(mismatch_conn, write=True):
                        mismatch_conn.execute(
                            """
                            INSERT INTO source_bindings (
                                id, asset_id, object_id, generation, suspended, restore_inhibited
                            ) VALUES (?, ?, 'different-object', 2, 1, 1)
                            """,
                            (switch.id, switch.asset_id),
                        )
                    mismatch_result = cli(mismatch, *enable)
                    assert mismatch_result.returncode == 1 and switch.id in mismatch_result.stderr
                    assert mismatch_conn.execute(
                        "SELECT suspended FROM source_bindings WHERE id = ?", (switch.id,),
                    ).fetchone()[0] == 1
                    mismatch_events = list(mismatch_conn.execute(
                        "SELECT after_json FROM audit_events WHERE action = 'readers.enable' ORDER BY id"
                    ))
                    assert len(mismatch_events) == 1 and '"refused": ["source-switch"]' in mismatch_events[0][0]
                with transaction(conn, write=True):
                    conn.execute("UPDATE source_bindings SET restore_inhibited = 1 WHERE id = ?", (switch.id,))
                refusal_command = (*enable[:-2], str(tmp_path / "missing-settings.json"), switch.id)
            refused = cli(database, *refusal_command)
            assert refused.returncode == 1 and switch.id in refused.stderr
            assert conn.execute("SELECT suspended FROM source_bindings WHERE id = ?", (switch.id,)).fetchone()[0] == 1
            if operation == "retire":
                return
            approved = cli(database, *enable)
            assert approved.returncode == 0 and switch.id in approved.stdout
            assert tuple(conn.execute(
                "SELECT generation, suspended, restore_inhibited FROM source_bindings WHERE id = ?", (switch.id,),
            ).fetchone()) == (3, 0, 0)
            clock.advance(switch.interval_seconds)
            refresh.tick()
            await refresh.drain()
            assert calls == [switch, switch, switch]
            assert tuple(conn.execute(
                "SELECT generation, failure FROM observations WHERE source_id = ?", (switch.id,),
            ).fetchone()) == (3, None)
            state = app.get("/api/v1/networking").json()["switches"][0]["observation"]
            assert state["identity"] == "verified" and state["quality"] == "fresh"
            events = list(conn.execute("SELECT after_json FROM audit_events WHERE action = 'readers.enable' ORDER BY id"))
            assert len(events) == 2 and '"refused": ["source-switch"]' in events[0][0]
            assert '"reenabled": ["source-switch"]' in events[1][0]

        asyncio.run(exercise())
