import hmac
import math
import re
import sqlite3
from base64 import b64decode, b64encode
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from pathlib import Path
from secrets import token_hex, token_urlsafe
from threading import BoundedSemaphore
from typing import Annotated, Literal

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from pydantic import StringConstraints, TypeAdapter

from hub.audit import write as audit
from hub.db import connect, transaction
from hub.models import Label, Role, stamp
from hub.readers.refresh import Clock

Username = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
SiteCheck = Callable[[sqlite3.Connection], sqlite3.Row]
AccountAction = Literal["enable", "disable", "role", "reset"]
AccountMutation = AccountAction | Literal["password.change", "sessions.revoke"]
SESSION_SECONDS = 8 * 60 * 60
WINDOW_SECONDS = 60
ACCOUNT_LIMIT = 5
ADDRESS_LIMIT = 4
DEVICE_SECONDS = 90 * 24 * 60 * 60
_LOGIN_SHARDS = 32
_TOKEN = re.compile(r"[0-9a-f]{64}")
_DEVICE = re.compile(r"([1-9][0-9]{0,11})\.([0-9a-f]{64})")
_HASHER = PasswordHasher(
    type=Type.ID, memory_cost=65_536, time_cost=3, parallelism=1, salt_len=16, hash_len=32,
)
_ANONYMOUS = audit.Actor("unauthenticated", None, "Unauthenticated")


@dataclass(frozen=True)
class Session:
    account_id: str
    username: str
    role: Role
    csrf_token: str

    @property
    def actor(self) -> audit.Actor:
        return audit.Actor("account", self.account_id, self.username)


@dataclass(frozen=True)
class LoginResult:
    session: Session | None = None
    token: str | None = None
    throttled: bool = False
    device: str | None = None


@dataclass(frozen=True)
class RecoveryAccount:
    id: str
    username: str
    role: Role
    epoch: int


def token_digest(token: str) -> str:
    return sha256(token.encode("ascii")).hexdigest()


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 1024:
        raise ValueError("Password must contain 12 to 1024 characters")
    return _HASHER.hash(password)


def password_matches(hash_value: str, password: str) -> bool:
    try:
        return _HASHER.verify(hash_value, password)
    except (InvalidHashError, VerificationError):
        return False


class AccountsExist(Exception):
    """An account exists, so first-account setup is closed."""


class DuplicateAccount(ValueError):
    def __init__(self) -> None:
        super().__init__("Account already exists")


class LastEditor(ValueError):
    def __init__(self) -> None:
        super().__init__("The site must keep an enabled editor")


def accounts_exist(conn: sqlite3.Connection) -> bool:
    # Any row closes setup, whatever its state: enabled, disabled or pending recovery.
    return bool(conn.execute("SELECT EXISTS (SELECT 1 FROM accounts)").fetchone()[0])


def lookup_account(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    account: sqlite3.Row | None = conn.execute(
        "SELECT * FROM accounts WHERE username = ?", (username,),
    ).fetchone()
    return account


def insert_account(
    conn: sqlite3.Connection, username: str, role: Role, credential_hash: str,
    actor: audit.Actor, now: datetime,
) -> str:
    if lookup_account(conn, username) is not None:
        raise DuplicateAccount
    account_id = token_hex(16)
    conn.execute(
        "INSERT INTO accounts (id, username, role, credential_hash, enabled) VALUES (?, ?, ?, ?, 1)",
        (account_id, username, role, credential_hash),
    )
    audit.append(conn, actor, now, audit.AccountEvent("account.create", account_id, None, audit.AccountState(role, True)))
    return account_id


def create_account(
    database: Path,
    username: str,
    role: Role,
    password: str,
    operator: str,
    now: datetime,
    *,
    verify_site: SiteCheck | None = None,
    first: bool = False,
) -> None:
    username = TypeAdapter(Username).validate_python(username)
    operator = TypeAdapter(Label).validate_python(operator)
    credential_hash = hash_password(password)
    try:
        with closing(connect(database)) as conn, transaction(conn, write=True):
            if verify_site is not None:
                verify_site(conn)
            if first and accounts_exist(conn):
                raise AccountsExist
            insert_account(conn, username, role, credential_hash, audit.host_actor(operator), now)
    except DuplicateAccount as exc:
        raise ValueError(str(exc)) from exc


def mutate_account(
    conn: sqlite3.Connection, row: sqlite3.Row, action: AccountMutation, actor: audit.Actor, now: datetime,
    *, role: Role | None = None, new_hash: str | None = None,
) -> None:
    if action in {"enable", "reset", "password.change"}:
        require_ordinary_credentials(row)
    before = audit.AccountState(row["role"], bool(row["enabled"]))
    after = before
    credential_hash = None
    event: audit.AccountEventKind
    match action:
        case "role":
            if role is None:
                raise ValueError("Role is required")
            event, after = "account.role", audit.AccountState(role, before.enabled)
        case "reset" | "password.change":
            if new_hash is None:
                raise ValueError("Password is required")
            credential_hash = new_hash
            event = "account.reset" if action == "reset" else "account.password.change"
        case "enable":
            event, after = "account.enable", audit.AccountState(before.role, True)
        case "disable":
            event, after = "account.disable", audit.AccountState(before.role, False)
        case "sessions.revoke":
            event = "account.sessions.revoke"

    if before.role == "editor" and before.enabled and (after.role != "editor" or not after.enabled):
        other = conn.execute(
            """
            SELECT 1 FROM accounts WHERE role = 'editor' AND enabled = 1
                AND recovery_pending = 0 AND credential_hash IS NOT NULL AND id != ? LIMIT 1
            """,
            (row["id"],),
        ).fetchone()
        if other is None:
            raise LastEditor

    conn.execute(
        """
        UPDATE accounts
        SET role = ?, enabled = ?, credential_hash = COALESCE(?, credential_hash), epoch = epoch + 1
        WHERE id = ?
        """,
        (after.role, int(after.enabled), credential_hash, row["id"]),
    )
    conn.execute("DELETE FROM sessions WHERE account_id = ?", (row["id"],))
    audit.append(conn, actor, now, audit.AccountEvent(event, row["id"], before, after))


def change_account(
    database: Path,
    username: str,
    action: AccountAction,
    operator: str,
    now: datetime,
    *,
    role: Role | None = None,
    password: str | None = None,
    verify_site: SiteCheck | None = None,
) -> None:
    operator = TypeAdapter(Label).validate_python(operator)
    new_hash = hash_password(password) if password is not None else None
    try:
        with closing(connect(database)) as conn, transaction(conn, write=True):
            if verify_site is not None:
                verify_site(conn)
            row = lookup_account(conn, username)
            if row is None:
                raise ValueError("Account does not exist")
            mutate_account(conn, row, action, audit.host_actor(operator), now, role=role, new_hash=new_hash)
    except LastEditor as exc:
        raise ValueError(str(exc)) from exc


def require_ordinary_credentials(row: sqlite3.Row) -> None:
    if row["recovery_pending"]:
        raise ValueError("Account is pending recovery; use login re-enable")


def check_reset(database: Path, username: str, verify_site: SiteCheck) -> None:
    with closing(connect(database)) as conn, transaction(conn):
        verify_site(conn)
        row = lookup_account(conn, username)
        if row is None:
            raise ValueError("Account does not exist")
        require_ordinary_credentials(row)


def review_recovery(database: Path, username: str, verify_site: SiteCheck) -> RecoveryAccount:
    with closing(connect(database)) as conn, transaction(conn):
        verify_site(conn)
        row = lookup_account(conn, username)
        if row is None or not row["recovery_pending"]:
            raise ValueError("Account is not pending recovery")
        return RecoveryAccount(row["id"], row["username"], row["role"], row["epoch"])


def reenable_login(
    database: Path, account: RecoveryAccount, operator: str, now: datetime, verify_site: SiteCheck,
) -> str:
    operator = TypeAdapter(Label).validate_python(operator)
    password = token_urlsafe(32)
    credential_hash = hash_password(password)
    with closing(connect(database)) as conn, transaction(conn, write=True):
        verify_site(conn)
        updated = conn.execute(
            """
            UPDATE accounts SET credential_hash = ?, enabled = 1, recovery_pending = 0, epoch = epoch + 1
            WHERE id = ? AND username = ? AND role = ? AND epoch = ? AND recovery_pending = 1
            """,
            (credential_hash, account.id, account.username, account.role, account.epoch),
        )
        if updated.rowcount != 1:
            raise ValueError("Account changed during recovery review; review it again")
        audit.append(
            conn, audit.host_actor(operator), now, audit.AccountEvent(
                "login.reenable", account.id, audit.AccountState(account.role, False),
                audit.AccountState(account.role, True),
            ),
        )
    return password


def reserve_attempt(
    conn: sqlite3.Connection, bucket: str, now: datetime,
) -> Literal["admitted", "refused", "repeated"]:
    second = int(now.timestamp())
    row = conn.execute(
        "SELECT window_start, count FROM login_attempts WHERE bucket = ?", (bucket,)
    ).fetchone()
    start, count = second, 0
    if row is not None and second < row["window_start"] + WINDOW_SECONDS:
        start, count = row["window_start"], row["count"]
    # The first refusal stores ACCOUNT_LIMIT + 1; later refusals in the window write nothing.
    if count > ACCOUNT_LIMIT:
        return "repeated"
    conn.execute(
        """
        INSERT INTO login_attempts VALUES (?, ?, ?)
        ON CONFLICT (bucket) DO UPDATE SET window_start = excluded.window_start, count = excluded.count
        """,
        (bucket, start, count + 1),
    )
    return "admitted" if count < ACCOUNT_LIMIT else "refused"


def free_address_slot(conn: sqlite3.Connection, address: str, now: datetime) -> str | None:
    moment = now.timestamp()
    conn.execute(
        "DELETE FROM login_attempts WHERE substr(bucket, 1, 8) = 'address:' AND (window_start <= ? OR window_start > ?)",
        (int(moment) - WINDOW_SECONDS, math.ceil(moment) + WINDOW_SECONDS),
    )
    for index in range(ADDRESS_LIMIT):
        slot = f"address:{index}:{address}"
        if conn.execute("SELECT 1 FROM login_attempts WHERE bucket = ?", (slot,)).fetchone() is None:
            return slot
    return None


def charge_address(conn: sqlite3.Connection, slot: str, now: datetime) -> None:
    conn.execute("INSERT INTO login_attempts VALUES (?, ?, 1)", (slot, math.ceil(now.timestamp())))


def reserve_password_check(conn: sqlite3.Connection, account_id: str, now: datetime) -> bool:
    return reserve_attempt(conn, f"password-change:{account_id}", now) == "admitted"


def ordinary_login_bucket(username: str) -> str:
    digest = sha256(username.encode("utf-8")).digest()
    index = int.from_bytes(digest, "big") % _LOGIN_SHARDS
    return f"name:{index}"


def login_credential(account: sqlite3.Row | None) -> str | None:
    if account is None or account["enabled"] != 1 or account["recovery_pending"] != 0:
        return None
    credential = account["credential_hash"]
    return credential if isinstance(credential, str) else None


def canonical_base64(field: str) -> bool:
    try:
        decoded = b64decode(field + "=" * (-len(field) % 4), validate=True)
    except ValueError:
        return False
    return b64encode(decoded).decode("ascii").rstrip("=") == field


def restore_generation(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT generation FROM auth_restore_state WHERE singleton = 1").fetchone()
    if row is None:
        raise sqlite3.DatabaseError("Restore generation is missing")
    return str(row["generation"])


def device_mac(credential_hash: str, generation: str, expires: int) -> str:
    key = sha256(b"pp-device-v1\0" + credential_hash.encode("utf-8")).digest()
    return hmac.new(key, f"{generation}\0{expires}".encode("ascii"), "sha256").hexdigest()


def issue_device(credential_hash: str, generation: str, now: datetime) -> str:
    expires = int(now.timestamp()) + DEVICE_SECONDS
    return f"{expires}.{device_mac(credential_hash, generation, expires)}"


def device_claim(cookie: str | None, now: datetime) -> tuple[int, str] | None:
    match = _DEVICE.fullmatch(cookie) if cookie is not None else None
    if match is None:
        return None
    second, expires = int(now.timestamp()), int(match[1])
    if not second < expires <= second + DEVICE_SECONDS:
        return None
    return expires, match[2]


def device_matches(claim: tuple[int, str], credential_hash: str, generation: str) -> bool:
    expires, mac = claim
    return hmac.compare_digest(device_mac(credential_hash, generation, expires), mac)


class Store:
    def __init__(self, database: Path, clock: Clock, verify_site: SiteCheck, *, address_limit: bool = False) -> None:
        self.database = database
        self.clock = clock
        self.verify_site = verify_site
        self.address_limit = address_limit
        self.hash_slots = BoundedSemaphore(2)
        self.dummy_hash = ""

    def prepare(self) -> None:
        self.dummy_hash = hash_password(token_hex(32))
        if not self.address_limit:
            with closing(connect(self.database)) as conn, transaction(conn, write=True):
                conn.execute("DELETE FROM login_attempts WHERE substr(bucket, 1, 8) = 'address:'")

    def eligible_verifier(self, account: sqlite3.Row | None) -> str | None:
        credential = login_credential(account)
        dummy_prefix, dummy_salt, dummy_tag = self.dummy_hash.rsplit("$", 2)
        parts: list[str] = []
        if credential is not None and len(credential) == len(self.dummy_hash):
            parts = credential.rsplit("$", 2)
        if [len(part) for part in parts] != [len(dummy_prefix), len(dummy_salt), len(dummy_tag)]:
            credential = None
            parts = [dummy_prefix, dummy_salt, dummy_tag]
        prefix, salt, tag = parts
        verifier = credential if credential is not None else self.dummy_hash
        try:
            profile_ok = not _HASHER.check_needs_rehash(verifier)
        except InvalidHashError:
            profile_ok = False
        salt_ok = canonical_base64(salt)
        tag_ok = canonical_base64(tag)
        if profile_ok and prefix == dummy_prefix and salt_ok and tag_ok:
            return credential
        return None

    def login(
        self, username: str, password: str, previous_token: str | None, device: str | None,
        address: str | None = None,
    ) -> LoginResult:
        with closing(connect(self.database)) as conn, transaction(conn, write=True):
            self.verify_site(conn)
            generation = restore_generation(conn)
            candidate = lookup_account(conn, username)
            candidate_id = candidate["id"] if candidate is not None else None
            now = self.clock()
            bucket = ordinary_login_bucket(username)
            claim = device_claim(device, now)
            verifier = None
            if claim is not None:
                verifier = self.eligible_verifier(candidate)
                valid_device = device_matches(claim, verifier or self.dummy_hash, generation)
                if verifier is not None and valid_device:
                    bucket, address = f"known:{candidate_id}", None
            slot = None
            if address is not None:
                slot = free_address_slot(conn, address, now)
                if slot is None:
                    return LoginResult(throttled=True)
            outcome = reserve_attempt(conn, bucket, now)
            if outcome != "admitted":
                if outcome == "refused":
                    audit.append(conn, _ANONYMOUS, now, audit.LoginEvent(candidate_id, "throttled"))
                return LoginResult(throttled=True)
            if slot is not None:
                charge_address(conn, slot, now)

        if claim is None:
            verifier = self.eligible_verifier(candidate)
        with self.hash_slots:
            matched = password_matches(verifier or self.dummy_hash, password)

        with closing(connect(self.database)) as conn, transaction(conn, write=True):
            self.verify_site(conn)
            current = lookup_account(conn, username)
            now = self.clock()
            if (
                verifier is None or not matched or candidate is None or current is None
                or current["id"] != candidate["id"]
                or current["epoch"] != candidate["epoch"]
                or login_credential(current) != verifier
            ):
                resolved_id = current["id"] if current is not None else candidate_id
                audit.append(conn, _ANONYMOUS, now, audit.LoginEvent(resolved_id, "rejected"))
                return LoginResult()
            token = token_hex(32)
            session = Session(current["id"], current["username"], current["role"], token_hex(32))
            self.delete_session(conn, previous_token)
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (stamp(now),))
            conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                (
                    token_digest(token), session.account_id, current["epoch"], session.csrf_token,
                    stamp(now + timedelta(seconds=SESSION_SECONDS)),
                ),
            )
            audit.append(conn, session.actor, now, audit.LoginEvent(session.account_id, "success"))
            device = issue_device(verifier, restore_generation(conn), now)
            return LoginResult(session, token, device=device)

    def resolve(self, conn: sqlite3.Connection, token: str | None) -> Session | None:
        if token is None or _TOKEN.fullmatch(token) is None:
            return None
        row = conn.execute(
            """
            SELECT a.id, a.username, a.role, s.csrf_token
            FROM sessions s JOIN accounts a ON s.account_id = a.id
            WHERE s.token_hash = ? AND s.expires_at > ? AND a.enabled AND a.epoch = s.epoch
            """,
            (token_digest(token), stamp(self.clock())),
        ).fetchone()
        if row is None:
            return None
        return Session(row["id"], row["username"], row["role"], row["csrf_token"])

    @staticmethod
    def delete_session(conn: sqlite3.Connection, token: str | None) -> None:
        if token is not None and _TOKEN.fullmatch(token) is not None:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_digest(token),))
