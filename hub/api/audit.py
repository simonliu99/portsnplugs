import sqlite3
from typing import Annotated, Literal, TypeAlias

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from hub.audit.write import CommissionCode, MachineScope, ReaderOutcome, SnapshotCode, host_actor
from hub.auth.http import AuthHTTP, ReadAccess
from hub.inventory.write import ComponentKind
from hub.models import ID, AssetKind, Label, LinkKind, Role, SiteDescription

ActorKind = Literal["host", "account", "unauthenticated"]
ActorID = Annotated[str, StringConstraints(pattern=r"^([a-f0-9]{32}|[a-f0-9]{64})$")]
Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
AuditAction = Literal[
    "seed", "export", "account.create", "account.enable", "account.disable", "account.role", "account.reset",
    "account.list", "account.password.change", "account.sessions.revoke",
    "machine_credential.issue", "machine_credential.rotate", "machine_credential.revoke",
    "login.success", "login.failed", "login.reenable", "logout", "readers.enable", "restore",
    "readers.commission", "readers.import", "readers.drift",
    "reader_source.create", "reader_source.update", "reader_source.enable", "reader_source.disable",
    "reader_source.delete",
    "asset.create", "asset.update", "asset.retire", "component.create", "component.update",
    "component.retire", "link.create", "link.replace", "link.end",
    "site.update", "inventory.import",
]


class AuditActor(BaseModel):
    kind: ActorKind
    id: ActorID | None
    label: str


class AuditSubject(BaseModel):
    kind: Literal["site", "account", "asset", "component", "link", "readers", "machine_credential"]
    id: str | None


class AuditSeed(BaseModel):
    seed_sha256: Digest
    inventory_revision: str


class AuditInventoryImport(AuditSeed):
    source_site_name: Label


class AuditSiteState(BaseModel):
    name: str
    description: SiteDescription


class AuditAccountState(BaseModel):
    role: Role
    enabled: bool


class AuditLogin(BaseModel):
    outcome: Literal["success", "rejected", "throttled"]


class AuditReaders(BaseModel):
    reenabled: list[ID]
    refused: list[ID]


class AuditCommission(BaseModel):
    source_id: ID
    asset_id: ID | None
    outcome: ReaderOutcome
    code: CommissionCode | None
    generation: int | None
    digest: Digest | None


class AuditSnapshot(BaseModel):
    source_id: ID
    asset_id: ID | None
    outcome: ReaderOutcome
    code: SnapshotCode | None
    generation: int | None
    captured_at: AwareDatetime | None
    file_sha256: Digest | None


class AuditDrift(BaseModel):
    source_ids: list[ID]
    assets: list[ID]


class AuditReaderSource(BaseModel):
    adapter: Literal["nut", "snmp-sentry", "snmp-switch", "snmp-switch-v3", "bmc"]
    changed: list[str]
    target_changed: bool
    credential_changed: bool = False
    generation: int | None
    identity_pinned: bool | None
    created_components: list[ID]
    adopted_components: list[ID]
    missing: int | None
    inventory_revision: int | None


class AuditRestore(BaseModel):
    artifact_sha256: Digest
    prior_event_id: int | None


class AuditAssetState(BaseModel):
    kind: AssetKind
    name: str
    has_management_address: bool
    retired: bool


class AuditAssetUpdate(AuditAssetState):
    management_address_changed: bool = Field(default_factory=bool)


class AuditAssetRetirement(AuditAssetState):
    ended_links: list[ID] = Field(default_factory=list)


class AuditComponentState(BaseModel):
    kind: ComponentKind
    label: str
    bank_id: ID | None
    retired: bool


class AuditComponentRetirement(AuditComponentState):
    ended_links: list[ID] = Field(default_factory=list)
    retired_components: list[ID] = Field(default_factory=list)


class AuditLinkState(BaseModel):
    kind: LinkKind
    a_asset: ID
    a_component: ID
    b_asset: ID
    b_component: ID
    ended: bool


class AuditLinkEnd(AuditLinkState):
    ended_links: list[ID]


class AuditLinkReplacement(AuditLinkEnd):
    replacement_id: ID


class AuditMachineCredential(BaseModel):
    scopes: list[MachineScope]


AuditDetail: TypeAlias = (
    AuditInventoryImport | AuditSiteState | AuditSeed | AuditAccountState | AuditLogin | AuditReaders |
    AuditCommission | AuditSnapshot |
    AuditDrift | AuditReaderSource | AuditRestore |
    AuditAssetState | AuditAssetUpdate | AuditAssetRetirement | AuditComponentState |
    AuditComponentRetirement | AuditLinkState | AuditLinkEnd | AuditLinkReplacement | AuditMachineCredential
)

# Parse each column with only the model for its action. Unknown JSON fields are discarded.
_DETAILS: dict[str, tuple[type[AuditDetail] | None, type[AuditDetail] | None]] = {
    "seed": (None, AuditSeed),
    "export": (None, AuditSeed),
    "site.update": (AuditSiteState, AuditSiteState),
    "inventory.import": (None, AuditInventoryImport),
    "account.create": (None, AuditAccountState),
    "account.enable": (AuditAccountState, AuditAccountState),
    "account.disable": (AuditAccountState, AuditAccountState),
    "account.role": (AuditAccountState, AuditAccountState),
    "account.reset": (AuditAccountState, AuditAccountState),
    "account.list": (None, None),
    "account.password.change": (AuditAccountState, AuditAccountState),
    "account.sessions.revoke": (AuditAccountState, AuditAccountState),
    "machine_credential.issue": (None, AuditMachineCredential),
    "machine_credential.rotate": (None, AuditMachineCredential),
    "machine_credential.revoke": (None, AuditMachineCredential),
    "login.success": (None, AuditLogin),
    "login.failed": (None, AuditLogin),
    "login.reenable": (AuditAccountState, AuditAccountState),
    "logout": (None, None),
    "readers.enable": (None, AuditReaders),
    "readers.commission": (None, AuditCommission),
    "readers.import": (None, AuditSnapshot),
    "readers.drift": (None, AuditDrift),
    "reader_source.create": (None, AuditReaderSource),
    "reader_source.update": (None, AuditReaderSource),
    "reader_source.enable": (None, AuditReaderSource),
    "reader_source.disable": (None, AuditReaderSource),
    "reader_source.delete": (None, AuditReaderSource),
    "restore": (None, AuditRestore),
    "asset.create": (None, AuditAssetState),
    "asset.update": (AuditAssetState, AuditAssetUpdate),
    "asset.retire": (AuditAssetState, AuditAssetRetirement),
    "component.create": (None, AuditComponentState),
    "component.update": (AuditComponentState, AuditComponentState),
    "component.retire": (AuditComponentState, AuditComponentRetirement),
    "link.create": (None, AuditLinkState),
    "link.replace": (AuditLinkState, AuditLinkReplacement),
    "link.end": (AuditLinkState, AuditLinkEnd),
}


class AuditEntry(BaseModel):
    id: int
    occurred_at: AwareDatetime
    actor: AuditActor
    action: AuditAction
    subject: AuditSubject
    revision: int | None
    before: AuditDetail | None
    after: AuditDetail | None


class UnavailableAuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    action: Literal["unavailable"]


class AuditPage(BaseModel):
    events: list[AuditEntry | UnavailableAuditEntry]
    next_cursor: int | None


def project_detail(model: type[AuditDetail] | None, raw: str | None) -> AuditDetail | None:
    return model.model_validate_json(raw, strict=True) if model is not None and raw is not None else None


def project(row: sqlite3.Row, site_id: str) -> AuditEntry | UnavailableAuditEntry:
    action = row["action"]
    models = _DETAILS.get(action)
    if models is not None:
        before, after = models
        try:
            actor_id, subject_kind, subject_id = row["actor_id"], row["subject_kind"], row["subject_id"]
            if action == "seed" and row["actor_kind"] == "host" and actor_id is None:
                # PR 1 recorded the operator label and associations, but had no IDs for this event.
                actor_id = host_actor(row["actor_label"]).id
                subject_kind, subject_id = "site", site_id
            return AuditEntry(
                id=row["id"], occurred_at=row["occurred_at"], action=action, revision=row["revision"],
                actor=AuditActor(kind=row["actor_kind"], id=actor_id, label=row["actor_label"]),
                subject=AuditSubject(kind=subject_kind, id=subject_id),
                before=project_detail(before, row["before_json"]), after=project_detail(after, row["after_json"]),
            )
        except ValidationError:
            pass
    return UnavailableAuditEntry(id=row["id"], action="unavailable")


def select_events(
    conn: sqlite3.Connection,
    actor_kind: ActorKind | None,
    actor_id: str | None,
    asset_id: str | None,
    cursor: int | None,
    limit: int,
    action: AuditAction | None = None,
) -> list[sqlite3.Row]:
    table = "audit_events AS e"
    predicates = ["1 = 1"]
    params: list[str | int] = []
    if asset_id is not None:
        table += " JOIN audit_event_assets AS a ON a.event_id = e.id"
        predicates.append("a.asset_id = ?")
        params.append(asset_id)
    if cursor is not None:
        predicates.append("e.id < ?")
        params.append(cursor)
    if actor_kind is not None:
        predicates.append("e.actor_kind = ?")
        params.append(actor_kind)
    # Before the legacy seed lookup, so that lookup also honors the filter.
    if action is not None:
        predicates.append("e.action = ?")
        params.append(action)

    legacy_seed = None
    if actor_kind == "host" and actor_id is not None:
        # The unique revision lookup adds at most one legacy match to the indexed actor query.
        where = " AND ".join(predicates)
        candidate = conn.execute(
            f"SELECT e.* FROM {table} WHERE {where}"
            " AND e.revision = 1 AND e.action = 'seed' AND e.actor_id IS NULL",
            params,
        ).fetchone()
        if candidate is not None and host_actor(candidate["actor_label"]).id == actor_id:
            legacy_seed = candidate
    if actor_id is not None:
        predicates.append("e.actor_id = ?")
        params.append(actor_id)

    where = " AND ".join(predicates)
    rows = conn.execute(
        f"SELECT e.* FROM {table} WHERE {where} ORDER BY e.id DESC LIMIT ?",
        (*params, limit),
    ).fetchall()
    if legacy_seed is not None:
        rows.append(legacy_seed)
        rows.sort(key=lambda row: row["id"], reverse=True)
        return rows[:limit]
    return rows


def audit_router(auth: AuthHTTP) -> APIRouter:
    router = APIRouter(prefix="/audit")

    def editor(access: Annotated[ReadAccess | None, Depends(auth.api_read, scope="function")]) -> ReadAccess:
        assert access is not None
        if access.session.role != "editor":
            raise HTTPException(403, "Editor access required")
        return access

    @router.get("", response_model_exclude_unset=True)
    def audit_log(
        access: Annotated[ReadAccess, Depends(editor)],
        actor_kind: ActorKind | None = None,
        actor_id: ActorID | None = None,
        asset_id: ID | None = None,
        action: AuditAction | None = None,
        cursor: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 25,
    ) -> AuditPage:
        if actor_id is not None and actor_kind not in {"account", "host"}:
            raise HTTPException(422, "An actor ID requires an account or host actor kind")
        rows = select_events(access.conn, actor_kind, actor_id, asset_id, cursor, limit + 1, action)
        displayed = rows[:limit]
        events = [project(row, access.site["id"]) for row in displayed]
        return AuditPage(events=events, next_cursor=displayed[-1]["id"] if len(rows) > limit else None)

    return router
