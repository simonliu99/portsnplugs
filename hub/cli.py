import argparse
import getpass
import json
import os
import sqlite3
import sys
import warnings
from pathlib import Path

from hub.auth import machine
from hub.auth.store import (
    change_account,
    check_reset,
    create_account,
    reenable_login,
    review_recovery,
)
from hub.backup import backup, restore
from hub.db import initialize, open_site
from hub.demo import FixtureVolume, fixture_import, fixture_initialize, fixture_open
from hub.inventory.seed import export_seed, import_seed
from hub.live import LiveVolume, Refused, commission, import_snapshot, load_site
from hub.models import utc_now
from hub.readers.enable import enable_readers
from hub.readers.fixture import DEMO_NAMES, settings_for


def password_from_input() -> str:
    if not sys.stdin.isatty():
        value = sys.stdin.readline(1026)
        if not value:
            raise ValueError("Supply a password through protected stdin or a terminal")
        return value.removesuffix("\n")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("Password: ")
        second = getpass.getpass("Confirm password: ")
    if first != second:
        raise ValueError("Passwords do not match")
    return first


def confirm_recovery(database: Path, volume: FixtureVolume | LiveVolume, username: str, operator: str) -> None:
    account = review_recovery(database, username, volume.verify)
    with open("/dev/tty") as confirmation, open("/dev/tty", "w") as terminal:
        terminal.write(f"Restore login for {account.username} ({account.id}), role {account.role}.\n")
        terminal.write("Type the exact role to confirm: ")
        terminal.flush()
        if confirmation.readline().rstrip("\n") != account.role:
            raise ValueError("Account role confirmation did not match")
        password = reenable_login(database, account, operator, utc_now(), volume.verify)
        terminal.write(f"New password: {password}\n")
        terminal.flush()


def live_reader_command(args: argparse.Namespace) -> Refused | None:
    if args.action == "enable":
        raise ValueError("Use readers commission on a live site")
    now = utc_now()
    if args.action == "commission":
        return commission(args.database, args.site, args.source_id, args.operator, now)
    return import_snapshot(args.database, args.site, args.source_id, args.operator, args.file, now)


def machine_credential_command(args: argparse.Namespace, volume: FixtureVolume | LiveVolume) -> None:
    if args.action == "list":
        rows = machine.list_credentials(args.database, volume.verify)
        print(json.dumps([dict(row) for row in rows]))
        return
    if args.action == "revoke":
        machine.revoke(args.database, volume.verify, args.client_id, args.operator, utc_now())
        return
    try:
        terminal = open("/dev/tty", "w")
    except OSError:
        raise ValueError("a terminal is required") from None
    with terminal:
        machine.issue_or_rotate(
            args.database, volume.verify, args.operator, utc_now(), args.expires_days, terminal,
            label=args.label if args.action == "issue" else None,
            client_id=args.client_id if args.action == "rotate" else None,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage a Ports and Plugs volume")
    parser.add_argument("--database", type=Path, default=Path("/data/inventory.db"))
    site_profile = parser.add_mutually_exclusive_group(required=True)
    site_profile.add_argument("--fixture", choices=DEMO_NAMES)
    site_profile.add_argument("--site", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init")
    seed = commands.add_parser("seed")
    seed.add_argument("--operator", required=True)
    seed.add_argument("--file", type=Path)
    export = commands.add_parser("export")
    export.add_argument("--operator", required=True)
    export.add_argument("--file", type=Path, required=True)
    export.add_argument("--for-web", action="store_true", help="Write a JSON file for Settings import")
    save = commands.add_parser("backup")
    save.add_argument("--directory", type=Path, required=True)
    save.add_argument("--keep", type=int)
    recover = commands.add_parser("restore")
    recover.add_argument("--artifact", type=Path, required=True)
    recover.add_argument("--operator", required=True)
    recover.add_argument("--replace", action="store_true", help="Replace a stopped database for the same site")
    login = commands.add_parser("login").add_subparsers(dest="action", required=True)
    reenable = login.add_parser("re-enable")
    reenable.add_argument("username")
    reenable.add_argument("--operator", required=True)
    accounts = commands.add_parser("accounts").add_subparsers(dest="action", required=True)
    for name in ("create", "enable", "disable", "role", "reset"):
        account = accounts.add_parser(name)
        account.add_argument("username")
        account.add_argument("--operator", required=True)
        if name in {"create", "role"}:
            account.add_argument("--role", choices=["viewer", "editor"], required=True)
    machine_commands = commands.add_parser("machine-credentials").add_subparsers(dest="action", required=True)
    machine_commands.add_parser("list")
    for name in ("issue", "rotate", "revoke"):
        credential = machine_commands.add_parser(name)
        credential.add_argument("label" if name == "issue" else "client_id")
        credential.add_argument("--operator", required=True)
        if name in {"issue", "rotate"}:
            credential.add_argument("--expires-days", type=int, default=machine.MAX_EXPIRY_DAYS)
    readers = commands.add_parser("readers").add_subparsers(dest="action", required=True)
    enable = readers.add_parser("enable")
    enable.add_argument("--operator", required=True)
    enable.add_argument("--settings", type=Path, default=os.environ.get("PORTSNPLUGS_SETTINGS"))
    enable.add_argument("source_ids", nargs="+")
    for name in ("commission", "import-snapshot"):
        reader = readers.add_parser(name)
        reader.add_argument("source_id")
        reader.add_argument("--operator", required=True)
        if name == "import-snapshot":
            reader.add_argument("--file", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "readers":
            if args.site is not None:
                result = live_reader_command(args)
                if result is not None:
                    parser.exit(1, f"Refused: {result.code}\n")
                return
            if args.action != "enable":
                raise ValueError("Reader commissioning and snapshot import require --site")
        live = LiveVolume(load_site(args.site)) if args.site is not None else None
        if args.command == "init":
            if live is None:
                fixture_initialize(args.database, args.fixture)
            else:
                initialize(args.database, live.site.site_id, live.site.name, live.profile)
        elif args.command == "seed":
            if live is None:
                fixture_import(args.database, args.fixture, args.operator, args.file)
            else:
                if args.file is None:
                    raise ValueError("Live seed requires --file")
                open_site(args.database, live.site.site_id, live.profile)
                import_seed(
                    args.database, args.file.read_bytes(), args.operator, utc_now(),
                    bindings=None, expected_profile=live.profile,
                )
        elif args.command in {"export", "backup", "restore", "machine-credentials"}:
            volume: FixtureVolume | LiveVolume = live or FixtureVolume(
                settings_for(args.fixture), f"demo:{args.fixture}",
            )
            site_id = volume.site.site_id if isinstance(volume, LiveVolume) else volume.settings.site_id
            if args.command == "machine-credentials":
                machine_credential_command(args, volume)
            elif args.command == "export":
                export_seed(args.database, args.file, args.operator, utc_now(), volume.verify, for_web=args.for_web)
            elif args.command == "backup":
                artifact = backup(args.database, args.directory, site_id, volume.profile, keep=args.keep)
                print(f"Backup: {artifact}")
            else:
                restore(
                    args.database, args.artifact, site_id, volume.profile, args.operator, utc_now(),
                    replace=args.replace,
                )
        else:
            if live is None:
                volume = fixture_open(args.database, args.fixture)
            else:
                open_site(args.database, live.site.site_id, live.profile)
                volume = live
            if args.command == "login":
                confirm_recovery(args.database, volume, args.username, args.operator)
            elif args.command == "accounts":
                if args.action == "create":
                    create_account(
                        args.database, args.username, args.role, password_from_input(),
                        args.operator, utc_now(), verify_site=volume.verify,
                    )
                else:
                    password = None
                    if args.action == "reset":
                        check_reset(args.database, args.username, volume.verify)
                        password = password_from_input()
                    change_account(
                        args.database, args.username, args.action, args.operator, utc_now(),
                        role=getattr(args, "role", None), password=password, verify_site=volume.verify,
                    )
            else:
                assert isinstance(volume, FixtureVolume)
                enabled, refused = enable_readers(
                    args.database, volume, args.operator, args.source_ids, utc_now(), args.settings,
                )
                if enabled:
                    print("Enabled: " + ", ".join(enabled))
                if refused:
                    parser.exit(1, "Refused: " + ", ".join(refused) + "\n")
    except getpass.GetPassWarning:
        parser.exit(1, "Command refused: terminal cannot hide password input\n")
    except (EOFError, OSError, sqlite3.Error, ValueError) as exc:
        # Pydantic validation messages can contain the submitted value.
        if type(exc) is ValueError:
            message = exc.args[0]
        elif type(exc) in {FileNotFoundError, FileExistsError}:
            message = str(exc)
        else:
            message = "Invalid input or unavailable volume"
        parser.exit(1, f"Command refused: {message}\n")


if __name__ == "__main__":
    main()
