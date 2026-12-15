import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from secrets import token_hex
from typing import Annotated, Literal

from pydantic import BeforeValidator, ConfigDict, StringConstraints, model_validator

from hub.audit import write as audit
from hub.models import ID, LINK_ENDPOINT_KINDS, AssetKind, Label, LinkKind, StrictModel, stamp

ComponentKind = Literal["port", "lag", "interface", "psu", "bank", "outlet"]
_COMPONENTS: dict[AssetKind, tuple[ComponentKind, ...]] = {
    "switch": ("port",),
    "node": ("interface", "psu"),
    "pdu": ("bank", "outlet"),
    "ups": (),
}
Evidence = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]


def require_true(value: object) -> Literal[True]:
    if value is not True:
        raise ValueError("Explicit confirmation is required")
    return True


Confirmed = Annotated[Literal[True], BeforeValidator(require_true)]


class EditInput(StrictModel):
    model_config = ConfigDict(strict=True)


class AssetDraft(EditInput):
    kind: AssetKind
    name: Label
    management_address: Label | None = None


class AssetUpdate(EditInput):
    name: Label | None = None
    management_address: Label | None = None

    @model_validator(mode="after")
    def validate_update(self) -> "AssetUpdate":
        if not self.model_fields_set or ("name" in self.model_fields_set and self.name is None):
            raise ValueError("Supply a name or management address change")
        return self


class ComponentDraft(EditInput):
    kind: Literal["port", "interface", "psu", "bank", "outlet"]
    label: Label
    bank_id: ID | None = None


class ComponentUpdate(EditInput):
    label: Label | None = None
    bank_id: ID | None = None

    @model_validator(mode="after")
    def validate_update(self) -> "ComponentUpdate":
        if not self.model_fields_set or ("label" in self.model_fields_set and self.label is None):
            raise ValueError("Supply a label or bank change")
        return self


class Retirement(EditInput):
    retire: Confirmed


class LinkEndpoint(EditInput):
    asset_id: ID
    component_id: ID


class LinkDraft(EditInput):
    kind: LinkKind
    a: LinkEndpoint
    b: LinkEndpoint
    confirmed: Confirmed
    evidence_note: Evidence


class EndLink(EditInput):
    end: Confirmed


class MutationError(ValueError):
    status = 422


class Missing(MutationError):
    status = 404


class Conflict(MutationError):
    status = 409


@dataclass(frozen=True)
class Edit:
    conn: sqlite3.Connection
    actor: audit.Actor
    now: datetime
    revision: int

    def finish(self, event: audit.InventoryEvent) -> None:
        self.conn.execute("UPDATE site SET revision = ?, inventory_populated = 1", (self.revision,))
        audit.append(self.conn, self.actor, self.now, event)

    def asset(self, asset_id: str) -> sqlite3.Row:
        row: sqlite3.Row | None = self.conn.execute(
            "SELECT * FROM assets WHERE id = ? AND retired_at IS NULL", (asset_id,),
        ).fetchone()
        if row is None:
            raise Missing("Active asset not found")
        return row

    def component(self, endpoint: LinkEndpoint) -> sqlite3.Row:
        row: sqlite3.Row | None = self.conn.execute(
            """
            SELECT c.* FROM components c JOIN assets a ON a.id = c.asset_id
            WHERE c.asset_id = ? AND c.id = ? AND c.retired_at IS NULL AND a.retired_at IS NULL
            """,
            (endpoint.asset_id, endpoint.component_id),
        ).fetchone()
        if row is None:
            raise Missing("Active component not found")
        return row

    def link(self, identity: str) -> sqlite3.Row:
        row: sqlite3.Row | None = self.conn.execute(
            "SELECT * FROM links WHERE id = ? AND ended_at IS NULL", (identity,),
        ).fetchone()
        if row is None:
            raise Missing("Active link not found")
        return row

    def invalidate(self, asset_id: str, *, suspend: bool = False) -> None:
        self.conn.execute(
            """
            UPDATE source_bindings SET generation = generation + 1, suspended = MAX(suspended, ?)
            WHERE asset_id = ?
            """,
            (int(suspend), asset_id),
        )

    def end_links(self, asset_id: str, component_ids: tuple[str, ...] | None = None) -> tuple[sqlite3.Row, ...]:
        links = tuple(
            row for row in self.conn.execute(
                """
                SELECT * FROM links WHERE ended_at IS NULL AND (a_asset = ? OR b_asset = ?) ORDER BY id
                """,
                (asset_id, asset_id),
            )
            if component_ids is None
            or (row["a_component"] if row["a_asset"] == asset_id else row["b_component"]) in component_ids
        )
        self.conn.executemany(
            "UPDATE links SET ended_at = ? WHERE id = ?",
            [(stamp(self.now), row["id"]) for row in links],
        )
        return links


def asset_state(row: sqlite3.Row) -> audit.AssetState:
    return audit.AssetState(row["kind"], row["name"], row["management_address"] is not None, False)


def component_state(row: sqlite3.Row) -> audit.ComponentState:
    return audit.ComponentState(row["kind"], row["label"], row["bank_id"], False)


def link_state(row: sqlite3.Row, *, ended: bool = False) -> audit.LinkState:
    return audit.LinkState(
        row["kind"], row["a_asset"], row["a_component"], row["b_asset"], row["b_component"], ended,
    )


def link_assets(*links: sqlite3.Row) -> tuple[str, ...]:
    return tuple(row[key] for row in links for key in ("a_asset", "b_asset"))


def create_asset(edit: Edit, draft: AssetDraft) -> str:
    identity = token_hex(16)
    edit.conn.execute(
        "INSERT INTO assets (id, kind, name, management_address) VALUES (?, ?, ?, ?)",
        (identity, draft.kind, draft.name, draft.management_address),
    )
    edit.finish(audit.InventoryEvent(
        "asset.create", "asset", identity, edit.revision, None,
        audit.AssetState(draft.kind, draft.name, draft.management_address is not None, False),
        (identity,),
    ))
    return identity


def change_asset(edit: Edit, identity: str, draft: AssetUpdate | Retirement) -> str:
    row = edit.asset(identity)
    before = asset_state(row)
    if isinstance(draft, Retirement):
        links = edit.end_links(identity)
        edit.invalidate(identity, suspend=True)
        edit.conn.execute("UPDATE assets SET retired_at = ? WHERE id = ?", (stamp(edit.now), identity))
        edit.finish(audit.InventoryEvent(
            "asset.retire", "asset", identity, edit.revision, before,
            audit.AssetState(before.kind, before.name, before.has_management_address, True),
            (identity, *link_assets(*links)), ended_links=tuple(row["id"] for row in links),
        ))
    else:
        name = draft.name if draft.name is not None else before.name
        address = draft.management_address if "management_address" in draft.model_fields_set else row["management_address"]
        address_changed = address != row["management_address"]
        edit.conn.execute(
            "UPDATE assets SET name = ?, management_address = ? WHERE id = ?", (name, address, identity),
        )
        if address_changed:
            edit.invalidate(identity, suspend=True)
        edit.finish(audit.InventoryEvent(
            "asset.update", "asset", identity, edit.revision, before,
            audit.AssetState(before.kind, name, address is not None, False), (identity,),
            management_address_changed=address_changed,
        ))
    return identity


def validate_bank(edit: Edit, asset_id: str, kind: ComponentKind, bank_id: str | None) -> None:
    if kind == "outlet":
        if bank_id is None:
            raise MutationError("An outlet requires an active bank on the same asset")
        bank = edit.component(LinkEndpoint(asset_id=asset_id, component_id=bank_id))
        if bank["kind"] != "bank":
            raise MutationError("An outlet requires an active bank on the same asset")
    elif bank_id is not None:
        raise MutationError("Only an outlet can belong to a bank")


def create_component(edit: Edit, asset_id: str, draft: ComponentDraft) -> str:
    asset = edit.asset(asset_id)
    if draft.kind not in _COMPONENTS[asset["kind"]]:
        raise MutationError("Component kind does not belong to this asset")
    validate_bank(edit, asset_id, draft.kind, draft.bank_id)
    identity = token_hex(16)
    edit.conn.execute(
        "INSERT INTO components (asset_id, id, kind, label, bank_id) VALUES (?, ?, ?, ?, ?)",
        (asset_id, identity, draft.kind, draft.label, draft.bank_id),
    )
    edit.finish(audit.InventoryEvent(
        "component.create", "component", identity, edit.revision, None,
        audit.ComponentState(draft.kind, draft.label, draft.bank_id, False), (asset_id,),
    ))
    return identity


@dataclass(frozen=True)
class DiscoveredComponent:
    kind: Literal["outlet", "port"]
    key: str
    bank_key: str | None = None
    bank_label: str | None = None


@dataclass(frozen=True)
class Discovery:
    created: tuple[str, ...] = ()
    adopted: tuple[str, ...] = ()
    missing: int = 0
    revision: int | None = None


def discover_components(
    edit: Edit, asset_id: str, rows: tuple[DiscoveredComponent, ...], kinds: tuple[str, ...],
) -> Discovery:
    active = edit.conn.execute(
        "SELECT id, kind, label, device_key FROM components WHERE asset_id = ? AND retired_at IS NULL",
        (asset_id,),
    )
    keyed: dict[tuple[str, str], str] = {}
    unkeyed: dict[tuple[str, str], list[str]] = {}
    for part in active:
        if part["device_key"] is None:
            unkeyed.setdefault((part["kind"], part["label"]), []).append(part["id"])
        else:
            keyed[(part["kind"], part["device_key"])] = part["id"]
    reported = {(row.kind, row.key) for row in rows}
    missing = sum(kind in kinds and (kind, key) not in reported for kind, key in keyed)
    created: list[str] = []
    adopted: list[str] = []

    def insert(kind: str, key: str, label: str, bank_id: str | None = None) -> str:
        identity = token_hex(16)
        edit.conn.execute(
            "INSERT INTO components (asset_id, id, kind, label, bank_id, device_key) VALUES (?, ?, ?, ?, ?, ?)",
            (asset_id, identity, kind, label, bank_id, key),
        )
        created.append(identity)
        return identity

    for row in rows:
        pair = (row.kind, row.key)
        if pair in keyed:
            continue
        matches = unkeyed.get(pair, [])
        if len(matches) > 1:
            raise Conflict("duplicate_label")
        if matches:
            identity = matches[0]
            edit.conn.execute(
                "UPDATE components SET device_key = ? WHERE asset_id = ? AND id = ?",
                (row.key, asset_id, identity),
            )
            adopted.append(identity)
        else:
            bank_id = None
            if row.bank_key is not None:
                assert row.bank_label is not None
                bank = ("bank", row.bank_key)
                bank_id = keyed.get(bank)
                if bank_id is None:
                    bank_id = keyed[bank] = insert("bank", row.bank_key, row.bank_label)
            identity = insert(row.kind, row.key, row.key, bank_id)
        keyed[pair] = identity
    revision = None
    if created or adopted:
        edit.conn.execute("UPDATE site SET revision = ?, inventory_populated = 1", (edit.revision,))
        revision = edit.revision
    return Discovery(tuple(created), tuple(adopted), missing, revision)


def component_order(row: sqlite3.Row) -> tuple[str, tuple[tuple[int, str], ...], str]:
    label: str = row["label"]
    # Length and lexical order compare arbitrary digit runs without integer conversion.
    parts = tuple(
        (len(part.lstrip("0") or "0"), part.lstrip("0") or "0") if index % 2 else (0, part)
        for index, part in enumerate(re.split(r"([0-9]+)", label))
    )
    return row["asset_id"], parts, row["id"]


def change_component(
    edit: Edit, asset_id: str, identity: str, draft: ComponentUpdate | Retirement,
) -> str:
    row = edit.component(LinkEndpoint(asset_id=asset_id, component_id=identity))
    before = component_state(row)
    if isinstance(draft, Retirement):
        retired = (identity, *(
            outlet["id"] for outlet in edit.conn.execute(
                """
                SELECT id FROM components
                WHERE asset_id = ? AND bank_id = ? AND retired_at IS NULL ORDER BY id
                """,
                (asset_id, identity),
            )
        ))
        links = edit.end_links(asset_id, retired)
        edit.conn.executemany(
            "UPDATE components SET retired_at = ? WHERE asset_id = ? AND id = ?",
            [(stamp(edit.now), asset_id, part_id) for part_id in retired],
        )
        edit.invalidate(asset_id)
        edit.finish(audit.InventoryEvent(
            "component.retire", "component", identity, edit.revision, before,
            audit.ComponentState(before.kind, before.label, before.bank_id, True),
            (asset_id, *link_assets(*links)), ended_links=tuple(row["id"] for row in links),
            retired_components=retired,
        ))
    else:
        label = draft.label if draft.label is not None else before.label
        bank_id = draft.bank_id if "bank_id" in draft.model_fields_set else before.bank_id
        validate_bank(edit, asset_id, row["kind"], bank_id)
        edit.conn.execute(
            "UPDATE components SET label = ?, bank_id = ? WHERE asset_id = ? AND id = ?",
            (label, bank_id, asset_id, identity),
        )
        edit.finish(audit.InventoryEvent(
            "component.update", "component", identity, edit.revision, before,
            audit.ComponentState(before.kind, label, bank_id, False), (asset_id,),
        ))
    return identity


def insert_link(edit: Edit, draft: LinkDraft) -> tuple[str, audit.LinkState]:
    a, b = draft.a, draft.b
    left, right = edit.component(a), edit.component(b)
    kinds = (left["kind"], right["kind"])
    expected = LINK_ENDPOINT_KINDS[draft.kind]
    if kinds == expected[::-1]:
        a, b = b, a
    elif kinds != expected:
        raise MutationError("Link endpoints are incompatible")
    if a.asset_id == b.asset_id:
        raise MutationError("Link endpoints must belong to different assets")
    identity = token_hex(16)
    try:
        edit.conn.execute(
            """
            INSERT INTO links (
                id, kind, a_asset, a_component, b_asset, b_component, verification_source,
                verifier_kind, verifier_id, verifier_label, verified_at, revision, evidence_note
            ) VALUES (?, ?, ?, ?, ?, ?, 'manual', ?, ?, ?, ?, ?, ?)
            """,
            (
                identity, draft.kind, a.asset_id, a.component_id, b.asset_id, b.component_id,
                edit.actor.kind, edit.actor.id, edit.actor.label, stamp(edit.now), edit.revision,
                draft.evidence_note,
            ),
        )
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
            raise Conflict("A selected endpoint already has an active link") from exc
        raise
    return identity, audit.LinkState(
        draft.kind, a.asset_id, a.component_id, b.asset_id, b.component_id, False,
    )


def create_link(edit: Edit, draft: LinkDraft) -> str:
    identity, state = insert_link(edit, draft)
    edit.finish(audit.InventoryEvent(
        "link.create", "link", identity, edit.revision, None, state, (state.a_asset, state.b_asset),
    ))
    return identity


def change_link(edit: Edit, identity: str, draft: LinkDraft | EndLink) -> str:
    old = edit.link(identity)
    edit.conn.execute("UPDATE links SET ended_at = ? WHERE id = ?", (stamp(edit.now), identity))
    if isinstance(draft, EndLink):
        edit.finish(audit.InventoryEvent(
            "link.end", "link", identity, edit.revision, link_state(old), link_state(old, ended=True),
            link_assets(old), ended_links=(identity,),
        ))
        return identity
    replacement, state = insert_link(edit, draft)
    edit.finish(audit.InventoryEvent(
        "link.replace", "link", identity, edit.revision, link_state(old), state,
        (*link_assets(old), state.a_asset, state.b_asset), ended_links=(identity,),
        replacement_id=replacement,
    ))
    return replacement
