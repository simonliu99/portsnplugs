import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
from typing import Literal

from hub.models import AssetKind, Role, stamp


@dataclass(frozen=True)
class Actor:
    kind: Literal["host", "account", "unauthenticated"]
    id: str | None
    label: str


def host_actor(label: str) -> Actor:
    return Actor("host", sha256(label.encode()).hexdigest(), label)


@dataclass(frozen=True)
class AccountState:
    role: Role
    enabled: bool


@dataclass(frozen=True)
class AssetState:
    kind: AssetKind
    name: str
    has_management_address: bool
    retired: bool


@dataclass(frozen=True)
class ComponentState:
    kind: str
    label: str
    bank_id: str | None
    retired: bool


@dataclass(frozen=True)
class LinkState:
    kind: str
    a_asset: str
    a_component: str
    b_asset: str
    b_component: str
    ended: bool


@dataclass(frozen=True)
class SeedEvent:
    site_id: str
    revision: int
    sha256: str
    inventory_revision: str
    assets: tuple[str, ...]


@dataclass(frozen=True)
class ExportEvent:
    site_id: str
    sha256: str
    inventory_revision: str


@dataclass(frozen=True)
class SiteState:
    name: str
    description: str


@dataclass(frozen=True)
class SiteUpdateEvent:
    site_id: str
    revision: int
    before: SiteState
    after: SiteState


@dataclass(frozen=True)
class InventoryImportEvent:
    site_id: str
    revision: int
    sha256: str
    inventory_revision: str
    source_site_name: str
    assets: tuple[str, ...]


AccountEventKind = Literal[
    "account.create", "account.enable", "account.disable", "account.role", "account.reset", "login.reenable",
    "account.password.change", "account.sessions.revoke",
]


@dataclass(frozen=True)
class AccountListEvent:
    site_id: str


@dataclass(frozen=True)
class AccountEvent:
    action: AccountEventKind
    account_id: str
    before: AccountState | None
    after: AccountState


MachineCredentialAction = Literal[
    "machine_credential.issue", "machine_credential.rotate", "machine_credential.revoke",
]
MachineScope = Literal["inventory:read"]


@dataclass(frozen=True)
class MachineCredentialEvent:
    action: MachineCredentialAction
    credential_id: str
    scopes: tuple[MachineScope, ...]


@dataclass(frozen=True)
class LoginEvent:
    account_id: str | None
    outcome: Literal["success", "rejected", "throttled"]


@dataclass(frozen=True)
class LogoutEvent:
    account_id: str


@dataclass(frozen=True)
class ReadersEvent:
    reenabled: tuple[str, ...]
    refused: tuple[str, ...]
    assets: tuple[str, ...]


CommissionCode = Literal[
    "unknown_source", "association_changed", "asset_unavailable", "port_unavailable",
    "drift_suspended", "already_active",
]
SnapshotCode = Literal[
    "unknown_source", "not_commissioned", "drift_suspended", "ineligible", "too_large",
    "invalid_snapshot", "source_mismatch", "identity_mismatch", "unmapped_port", "clock_behind",
    "future_capture", "not_newer", "undated_replacement",
]
ReaderOutcome = Literal["accepted", "refused"]


@dataclass(frozen=True)
class CommissionEvent:
    source_id: str
    asset_id: str | None
    outcome: ReaderOutcome
    code: CommissionCode | None
    generation: int | None = None
    digest: str | None = None


@dataclass(frozen=True)
class SnapshotEvent:
    source_id: str
    asset_id: str | None
    outcome: ReaderOutcome
    code: SnapshotCode | None
    generation: int | None = None
    captured_at: datetime | None = None
    file_sha256: str | None = None


@dataclass(frozen=True)
class DriftEvent:
    source_ids: tuple[str, ...]
    assets: tuple[str, ...]


ReaderSourceAction = Literal[
    "reader_source.create", "reader_source.update", "reader_source.enable", "reader_source.disable",
    "reader_source.delete",
]


@dataclass(frozen=True)
class ReaderSourceEvent:
    action: ReaderSourceAction
    source_id: str
    asset_id: str
    adapter: str
    changed: tuple[str, ...] = ()
    target_changed: bool = False
    credential_changed: bool = False
    generation: int | None = None
    identity_pinned: bool | None = None
    created_components: tuple[str, ...] = ()
    adopted_components: tuple[str, ...] = ()
    missing: int | None = None
    inventory_revision: int | None = None


@dataclass(frozen=True)
class RestoreEvent:
    site_id: str
    artifact_sha256: str
    prior_event_id: int | None


InventoryAction = Literal[
    "asset.create", "asset.update", "asset.retire",
    "component.create", "component.update", "component.retire",
    "link.create", "link.replace", "link.end",
]
InventoryState = AssetState | ComponentState | LinkState


@dataclass(frozen=True)
class InventoryEvent:
    action: InventoryAction
    subject_kind: Literal["asset", "component", "link"]
    subject_id: str
    revision: int
    before: InventoryState | None
    after: InventoryState
    assets: tuple[str, ...]
    ended_links: tuple[str, ...] = ()
    retired_components: tuple[str, ...] = ()
    management_address_changed: bool = False
    replacement_id: str | None = None


Event = (
    SeedEvent | ExportEvent | SiteUpdateEvent | InventoryImportEvent | AccountListEvent | AccountEvent |
    LoginEvent | LogoutEvent | ReadersEvent | MachineCredentialEvent |
    CommissionEvent | SnapshotEvent | DriftEvent | ReaderSourceEvent | RestoreEvent | InventoryEvent
)


def append(conn: sqlite3.Connection, actor: Actor, now: datetime, event: Event) -> None:
    if not conn.in_transaction:
        raise RuntimeError("Audit events require an active transaction")
    revision = None
    assets: tuple[str, ...] = ()
    before: dict[str, object] | None = None
    after: dict[str, object] | None = None
    subject_id: str | None
    match event:
        case SeedEvent():
            action, subject_kind, subject_id = "seed", "site", event.site_id
            revision, assets = event.revision, event.assets
            after = {"seed_sha256": event.sha256, "inventory_revision": event.inventory_revision}
        case ExportEvent():
            action, subject_kind, subject_id = "export", "site", event.site_id
            after = {"seed_sha256": event.sha256, "inventory_revision": event.inventory_revision}
        case SiteUpdateEvent():
            action, subject_kind, subject_id = "site.update", "site", event.site_id
            revision = event.revision
            before, after = asdict(event.before), asdict(event.after)
        case InventoryImportEvent():
            action, subject_kind, subject_id = "inventory.import", "site", event.site_id
            revision, assets = event.revision, event.assets
            after = {
                "seed_sha256": event.sha256, "inventory_revision": event.inventory_revision,
                "source_site_name": event.source_site_name,
            }
        case AccountListEvent():
            action, subject_kind, subject_id = "account.list", "site", event.site_id
        case AccountEvent():
            action, subject_kind, subject_id = event.action, "account", event.account_id
            before = asdict(event.before) if event.before else None
            after = asdict(event.after)
        case MachineCredentialEvent():
            action, subject_kind, subject_id = event.action, "machine_credential", event.credential_id
            after = {"scopes": event.scopes}
        case LoginEvent():
            action = "login.success" if event.outcome == "success" else "login.failed"
            subject_kind, subject_id = "account", event.account_id or "unknown"
            after = {"outcome": event.outcome}
        case LogoutEvent():
            action, subject_kind, subject_id = "logout", "account", event.account_id
        case ReadersEvent():
            action, subject_kind, subject_id = "readers.enable", "readers", None
            assets = event.assets
            after = {"reenabled": event.reenabled, "refused": event.refused}
        case CommissionEvent():
            action, subject_kind, subject_id = "readers.commission", "readers", event.source_id
            assets = (event.asset_id,) if event.asset_id is not None else ()
            after = asdict(event)
        case SnapshotEvent():
            action, subject_kind, subject_id = "readers.import", "readers", event.source_id
            assets = (event.asset_id,) if event.asset_id is not None else ()
            after = asdict(event)
            after["captured_at"] = stamp(event.captured_at) if event.captured_at is not None else None
        case DriftEvent():
            action, subject_kind, subject_id = "readers.drift", "readers", None
            assets = event.assets
            after = asdict(event)
        case ReaderSourceEvent():
            action, subject_kind, subject_id = event.action, "readers", event.source_id
            revision = event.inventory_revision
            assets = (event.asset_id,)
            after = {
                key: value for key, value in asdict(event).items() if key not in {"action", "source_id", "asset_id"}
            }
        case RestoreEvent():
            action, subject_kind, subject_id = "restore", "site", event.site_id
            after = {"artifact_sha256": event.artifact_sha256, "prior_event_id": event.prior_event_id}
        case InventoryEvent():
            action, subject_kind, subject_id = event.action, event.subject_kind, event.subject_id
            revision, assets = event.revision, event.assets
            before = asdict(event.before) if event.before else None
            after = asdict(event.after)
            if event.ended_links:
                after["ended_links"] = event.ended_links
            if event.retired_components:
                after["retired_components"] = event.retired_components
            if event.management_address_changed:
                after["management_address_changed"] = True
            if event.replacement_id is not None:
                after["replacement_id"] = event.replacement_id
    event_id = conn.execute(
        """
        INSERT INTO audit_events (
            actor_kind, actor_id, actor_label, occurred_at, action, revision,
            subject_kind, subject_id, before_json, after_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            actor.kind, actor.id, actor.label, stamp(now), action, revision, subject_kind, subject_id,
            json.dumps(before) if before is not None else None,
            json.dumps(after) if after is not None else None,
        ),
    ).lastrowid
    conn.executemany(
        "INSERT INTO audit_event_assets VALUES (?, ?)",
        [(event_id, asset_id) for asset_id in sorted(set(assets))],
    )
