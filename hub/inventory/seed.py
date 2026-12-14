import errno
import os
import sqlite3
from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import closing
from datetime import date, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Literal

import yaml
from pydantic import AwareDatetime, Field, TypeAdapter

from hub.audit.write import ExportEvent, SeedEvent, append, host_actor
from hub.db import connect, transaction
from hub.models import (
    ID,
    LINK_ENDPOINT_KINDS,
    Label,
    LinkKind,
    StrictModel,
    stamp,
    verification_time,
)


class Component(StrictModel):
    id: ID
    label: Label | None = None


class Lag(Component):
    members: tuple[ID, ...]


class Outlet(Component):
    bank: ID


class Asset(StrictModel):
    id: ID
    name: Label
    management_address: Label | None = None


class Switch(Asset):
    kind: Literal["switch"]
    ports: tuple[Component, ...] = ()
    lags: tuple[Lag, ...] = ()


class Node(Asset):
    kind: Literal["node"]
    interfaces: tuple[Component, ...] = ()
    psus: tuple[Component, ...] = ()


class Pdu(Asset):
    kind: Literal["pdu"]
    banks: tuple[Component, ...] = ()
    outlets: tuple[Outlet, ...] = ()


class Ups(Asset):
    kind: Literal["ups"]


SeedAsset = Annotated[Switch | Node | Pdu | Ups, Field(discriminator="kind")]


class Verification(StrictModel):
    source: Label
    verifier: Label
    date: AwareDatetime | date
    revision: Label


class Link(StrictModel):
    id: ID
    kind: LinkKind
    endpoints: tuple[str, str]
    verification: Verification


class Seed(StrictModel):
    schema_version: Literal[1]
    site_id: ID
    site_name: Label
    inventory_revision: Label
    assets: tuple[SeedAsset, ...]
    links: tuple[Link, ...]
    sources: tuple[()] = ()


def components(asset: SeedAsset) -> dict[str, tuple[Component, ...]]:
    match asset:
        case Switch():
            return {"port": asset.ports, "lag": asset.lags}
        case Node():
            return {"interface": asset.interfaces, "psu": asset.psus}
        case Pdu():
            return {"bank": asset.banks, "outlet": asset.outlets}
        case Ups():
            return {}


def endpoints(
    links: tuple[Link, ...], kinds: Mapping[str, str]
) -> list[tuple[Link, str, str]]:
    ids: set[str] = set()
    active: set[str] = set()
    ordered = []
    for link in links:
        a, b = link.endpoints
        pair = kinds.get(a), kinds.get(b)
        expected = LINK_ENDPOINT_KINDS[link.kind]
        if pair == expected[::-1]:
            a, b = b, a
        elif pair != expected:
            raise ValueError(f"Incompatible or absent endpoints on {link.id}")
        if link.id in ids or {a, b} & active:
            raise ValueError("Duplicate link ID or active endpoint")
        ids.add(link.id)
        active.update((a, b))
        ordered.append((link, a, b))
    return ordered


class SeedLoader(yaml.SafeLoader):
    pass


def unique_mapping(
    loader: yaml.SafeLoader, node: yaml.MappingNode
) -> dict[str, object]:
    loader.flatten_mapping(node)
    fields: set[str] = set()
    for key_node, _ in node.value:
        if not isinstance(key_node, yaml.ScalarNode) or key_node.tag != "tag:yaml.org,2002:str":
            raise ValueError("Seed fields must be unique strings")
        key = loader.construct_scalar(key_node)
        if key in fields:
            raise ValueError("Seed fields must be unique strings")
        fields.add(key)
    result = loader.construct_mapping(node)
    return {str(key): item for key, item in result.items()}


SeedLoader.add_constructor("tag:yaml.org,2002:map", unique_mapping)


def parse_seed(raw: bytes) -> Seed:
    return Seed.model_validate(yaml.load(raw, Loader=SeedLoader))


_COMPONENT_FIELDS = {
    "switch": {"ports": "port", "lags": "lag"},
    "node": {"interfaces": "interface", "psus": "psu"},
    "pdu": {"banks": "bank", "outlets": "outlet"},
    "ups": {},
}


def inventory_seed(conn: sqlite3.Connection, site: sqlite3.Row) -> Seed:
    members: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
    for row in conn.execute(
        """
        SELECT m.asset_id, m.lag_id, m.port_id FROM lag_members m
        JOIN assets a ON a.id = m.asset_id
        JOIN components lag ON lag.asset_id = m.asset_id AND lag.id = m.lag_id
        JOIN components port ON port.asset_id = m.asset_id AND port.id = m.port_id
        WHERE a.retired_at IS NULL AND lag.retired_at IS NULL AND port.retired_at IS NULL
        ORDER BY m.asset_id, m.lag_id, m.port_id
        """
    ):
        members[row["asset_id"], row["lag_id"]].append(row["port_id"])

    parts: defaultdict[tuple[str, str], list[dict[str, object]]] = defaultdict(list)
    for row in conn.execute(
        """
        SELECT c.asset_id, c.id, c.kind, c.label, c.bank_id
        FROM components c JOIN assets a ON a.id = c.asset_id
        WHERE a.retired_at IS NULL AND c.retired_at IS NULL
        ORDER BY c.asset_id, c.id
        """
    ):
        component: dict[str, object] = {"id": row["id"], "label": row["label"]}
        if row["kind"] == "lag":
            component["members"] = members[row["asset_id"], row["id"]]
        elif row["kind"] == "outlet":
            component["bank"] = row["bank_id"]
        parts[row["asset_id"], row["kind"]].append(component)

    assets = []
    for row in conn.execute(
        "SELECT id, kind, name, management_address FROM assets WHERE retired_at IS NULL ORDER BY id"
    ):
        assets.append({
            "id": row["id"],
            "kind": row["kind"],
            "name": row["name"],
            "management_address": row["management_address"],
            **{field: parts[row["id"], kind] for field, kind in _COMPONENT_FIELDS[row["kind"]].items()},
        })

    links = []
    for row in conn.execute(
        """
        SELECT id, kind, a_asset, a_component, b_asset, b_component,
               verification_source, verifier_label, verified_at, revision, source_revision
        FROM links WHERE ended_at IS NULL ORDER BY id
        """
    ):
        links.append({
            "id": row["id"],
            "kind": row["kind"],
            "endpoints": (f"{row['a_asset']}/{row['a_component']}", f"{row['b_asset']}/{row['b_component']}"),
            "verification": {
                "source": row["verification_source"],
                "verifier": row["verifier_label"],
                "date": row["verified_at"],
                "revision": row["source_revision"] if row["source_revision"] is not None else str(row["revision"]),
            },
        })

    return Seed.model_validate({
        "schema_version": 1,
        "site_id": site["id"],
        "site_name": site["name"],
        "inventory_revision": f"export-{site['revision']}",
        "assets": assets,
        "links": links,
        "sources": [],
    })


def export_seed(
    database: Path,
    path: Path,
    operator: str,
    now: datetime,
    verify_site: Callable[[sqlite3.Connection], sqlite3.Row],
) -> None:
    operator = TypeAdapter(Label).validate_python(operator)
    if path.exists(follow_symlinks=False):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path)
    with NamedTemporaryFile(dir=path.parent, prefix=".inventory-export-") as staged:
        with closing(connect(database)) as conn, transaction(conn, write=True):
            seed = inventory_seed(conn, verify_site(conn))
            raw = yaml.safe_dump(seed.model_dump(mode="json"), allow_unicode=True).encode("utf-8")
            staged.write(raw)
            staged.flush()
            os.fsync(staged.fileno())
            append(
                conn, host_actor(operator), now,
                ExportEvent(seed.site_id, sha256(raw).hexdigest(), seed.inventory_revision),
            )
        # The committed audit records preparation even if publication loses the race for the destination.
        os.link(staged.name, path)


def import_seed(
    database: Path,
    raw: bytes,
    operator: str,
    now: datetime,
    *,
    bindings: Mapping[str, tuple[str, str]] | None = None,
    expected_profile: str | None = None,
) -> None:
    seed = parse_seed(raw)
    operator = TypeAdapter(Label).validate_python(operator)
    digest = sha256(raw).hexdigest()
    with closing(connect(database)) as conn, transaction(conn, write=True):
        site = conn.execute("SELECT * FROM site").fetchone()
        if site is None or site["id"] != seed.site_id:
            raise ValueError("Seed site does not match the database")
        if expected_profile is not None and site["profile"] != expected_profile:
            raise ValueError("Seed profile does not match the database")
        if site["inventory_populated"] or conn.execute("SELECT 1 FROM assets LIMIT 1").fetchone():
            raise ValueError("Inventory was already populated")
        revision = site["revision"] + 1
        kinds: dict[str, str] = {}
        for asset in seed.assets:
            conn.execute(
                "INSERT INTO assets (id, kind, name, management_address) VALUES (?, ?, ?, ?)",
                (asset.id, asset.kind, asset.name, asset.management_address),
            )
            for kind, items in components(asset).items():
                for item in items:
                    identity = f"{asset.id}/{item.id}"
                    if identity in kinds:
                        raise ValueError(f"Duplicate component {identity}")
                    bank = item.bank if isinstance(item, Outlet) else None
                    if bank and kinds.get(f"{asset.id}/{bank}") != "bank":
                        raise ValueError(f"Invalid bank on {identity}")
                    conn.execute(
                        "INSERT INTO components (asset_id, id, kind, label, bank_id) VALUES (?, ?, ?, ?, ?)",
                        (asset.id, item.id, kind, item.label or item.id, bank),
                    )
                    kinds[identity] = kind
            if isinstance(asset, Switch):
                for lag in asset.lags:
                    for member in lag.members:
                        if kinds.get(f"{asset.id}/{member}") != "port":
                            raise ValueError(f"Invalid LAG member {member}")
                        conn.execute("INSERT INTO lag_members VALUES (?, ?, ?)", (asset.id, lag.id, member))
        for link, a, b in endpoints(seed.links, kinds):
            a_asset, a_component = a.split("/")
            b_asset, b_component = b.split("/")
            proof = link.verification
            conn.execute(
                """
                INSERT INTO links (
                    id, kind, a_asset, a_component, b_asset, b_component, verification_source,
                    verifier_kind, verifier_id, verifier_label, verified_at, revision, source_revision
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'fixture', NULL, ?, ?, ?, ?)
                """,
                (
                    link.id, link.kind, a_asset, a_component, b_asset, b_component,
                    proof.source, proof.verifier, stamp(verification_time(proof.date)),
                    revision, proof.revision,
                ),
            )
        for source, (asset_id, identity) in (bindings or {}).items():
            conn.execute(
                "INSERT INTO source_bindings (id, asset_id, object_id) VALUES (?, ?, ?)",
                (source, asset_id, identity),
            )
        conn.execute(
            "UPDATE site SET name = ?, revision = ?, inventory_populated = 1, seed_sha256 = ?",
            (seed.site_name, revision, digest),
        )
        append(
            conn, host_actor(operator), now,
            SeedEvent(seed.site_id, revision, digest, seed.inventory_revision, tuple(a.id for a in seed.assets)),
        )
