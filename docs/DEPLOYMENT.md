# Fixture deployment

Ports and Plugs serves the UI and API from one FastAPI process. Each Compose project has one local SQLite volume. The packaged sites use in-process fixture transports. Initialize the volume and create named application accounts from the host CLI. Seeding is optional and works once on a never-populated volume.

## Stage the image

Pull the published Linux amd64 image before starting either Compose profile. Both profiles use `pull_policy: never`.

```sh
export PORTSNPLUGS_IMAGE=ghcr.io/simonliu99/portsnplugs:edge
docker pull --platform linux/amd64 "$PORTSNPLUGS_IMAGE"
```

Each publish from `master` pushes a full commit SHA tag. A publish advances `edge` when its commit matches the upstream `master` tip at the channel check. A stable version publish pushes its literal `vX.Y.Z` tag and advances `latest` when that tag is the highest stable upstream tag in Git version order. Use decimal version components without leading zeros for release tags. To select a specific build, set `PORTSNPLUGS_IMAGE` to its published reference, such as `ghcr.io/simonliu99/portsnplugs:v1.2.3` or `ghcr.io/simonliu99/portsnplugs:0123456789abcdef0123456789abcdef01234567`, then run the same pull command.

Repository visibility and package visibility have separate controls. A newly published package starts private. While it remains private, sign in with `docker login ghcr.io` before pulling. The owner sets package access. If an existing package with the same name denies the workflow token, the owner connects it to this repository and grants GitHub Actions write access before a rerun.

For a local build, run these commands from the repository root.

```sh
export PORTSNPLUGS_IMAGE=portsnplugs:demo
docker build --build-arg "VCS_REF=$(git rev-parse HEAD)" --file deploy/Dockerfile --tag "$PORTSNPLUGS_IMAGE" .
```

Use the same staged image for both access paths. Record its immutable image ID with `docker image inspect --format '{{.Id}}' "$PORTSNPLUGS_IMAGE"`. Compose uses the staged image with pull and build disabled at startup. Keep Docker administration with host administrators.

## Loopback demo

Set the published port and the exact browser origin together. Compose publishes the demo listener on IPv4 loopback.

```sh
export PORTSNPLUGS_FIXTURE=dual
export PORTSNPLUGS_PORT=8080
export PORTSNPLUGS_ORIGIN="http://portsnplugs.localhost:$PORTSNPLUGS_PORT"
DEMO_PROJECT=portsnplugs-demo
demo_compose() {
    docker compose -p "$DEMO_PROJECT" -f deploy/compose.yaml "$@"
}
demo_cli() {
    demo_compose run --rm --no-deps --pull never hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" "$@"
}
demo_cli init
demo_cli seed --operator demo-admin
demo_cli accounts create demo-viewer --role viewer --operator demo-admin
demo_cli accounts create demo-editor --role editor --operator demo-admin
demo_compose up -d --wait --no-build --pull never
```

Enter a password at each account prompt. Open `http://portsnplugs.localhost:8080` and sign in with one of the accounts. Readiness at `/readyz` returns `{"status":"ready"}` using the same Host as the browser.

Use a separate Compose project, port, and matching browser origin for each additional [packaged site](#packaged-sites).

To upgrade an existing PR 1 demo, reuse its Compose project name and volume. Stop the old hub, clear `PORTSNPLUGS_DEMO`, and use the fixture, origin, and port settings above. Start the new image to apply the database migration. Provision access for a PR 1 volume with the account commands above. Existing named accounts on an upgraded PR 2 volume retain their assigned roles.

## Staff Unix socket on Linux

Use a dedicated staff group on the Docker host. Give staff members traversal on the socket directory and connect access to the group-owned socket. The image runs as UID and GID `10001`. Verify that the owner ID you set on the host appears as UID `10001` inside the container if Docker maps user IDs. Use a separate project and volume for this deployment.

```sh
: "${STAFF_GROUP:?Set STAFF_GROUP to the authorized Linux group}"
export PORTSNPLUGS_SOCKET_DIR=/run/portsnplugs-staff
export PORTSNPLUGS_FIXTURE=dual
export PORTSNPLUGS_ORIGIN=http://portsnplugs.localhost:8081
sudo install -d -o 10001 -g "$STAFF_GROUP" -m 2710 "$PORTSNPLUGS_SOCKET_DIR"
STAFF_PROJECT=portsnplugs-staff
staff_compose() {
    docker compose -p "$STAFF_PROJECT" -f deploy/compose.staff.yaml "$@"
}
staff_cli() {
    staff_compose run --rm --no-deps --pull never hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" "$@"
}
staff_cli init
staff_cli seed --operator staff-admin
staff_cli accounts create staff-viewer --role viewer --operator staff-admin
staff_cli accounts create staff-editor --role editor --operator staff-admin
staff_compose up -d --wait --no-build --pull never
```

Create one account per staff member and grant the role they need. Use the label for the operator performing the CLI action. To revoke an account and its sessions, run `staff_cli accounts disable` with the account's username and the operator label via `--operator`. Recreate the protected directory after a host reboot when `/run` is temporary. The launcher binds `hub.sock` with mode `0660`. The staff service has no TCP listener, port mapping, or container network.

Permit local SSH stream-local forwarding for authorized staff on the Linux host. From a staff workstation, set `STAFF_SSH` to the authorized SSH login and host, then keep this command running while using the application.

```sh
: "${STAFF_SSH:?Set STAFF_SSH to your SSH login and host}"
ssh -NT -o ExitOnForwardFailure=yes \
    -L 127.0.0.1:8081:/run/portsnplugs-staff/hub.sock "$STAFF_SSH"
```

Open `http://portsnplugs.localhost:8081` in the browser. The SSH login must have access to the remote socket. Application sign-in still uses the named viewer or editor account. Complete [owner check O1](#o1-staff-access) on the deployment host and each managed browser.

## Trusted HTTPS fallback

If a managed browser rejects the Secure cookie on the forwarded origin, set `PORTSNPLUGS_ORIGIN` to the exact HTTPS browser origin and recreate the staff service. Configure an administrator-managed TLS terminator with a certificate already trusted by staff browsers. Give its process staff-group access to `hub.sock` and upstream to that socket. Preserve the approved `Host` authority and browser `Origin`, leave the session cookie attributes intact, and strip `Forwarded`, all `X-Forwarded-*` headers and other client-supplied proxy identity headers. Route UI and API through the same origin. Verify readiness through the terminator, then verify sign-in, an editor action, and logout at that origin.

## Packaged sites

Use the same staged image for each site. Select the fixture with `PORTSNPLUGS_FIXTURE` and initialize its own local inventory volume. Compose mounts the selected settings file read-only. Initialization stamps the site ID. A different site's existing volume fails startup.

| Fixture | Site | Inventory and wiring |
| --- | --- | --- |
| `dual` | Dual Feed Demo (`demo-dual`) | Synthetic dual-feed node, inventory-only node, switch, PDUs, UPS, and packaged observations |
| `minimal` | Workshop Demo (`demo`) | One switch, one PDU, single-PSU workstation, verified demo links, and an unmapped outlet. No UPS or metrics backend. |
| `training` | Training Inventory (`training-inventory`) | Three switches, three PDUs, one UPS, and five nodes. The inventory has no wiring or bound readers. |

Initialize Training Inventory on a fresh volume. To keep using the retired sample, keep its existing volume paired with the previous private image.

See the [fixture provenance](../fixtures/README.md). Keep site settings and reader activation separate from the inventory seed.

## Seed and edit inventory

For a fresh, never-populated volume, `demo_cli seed --operator demo-admin` imports the selected packaged seed. Use `staff_cli` for the staff profile. To supply a typed seed file, set `SEED_FILE` to its absolute host path and mount it read-only.

```sh
: "${SEED_FILE:?Set SEED_FILE to the absolute typed seed file path}"
staff_compose run --rm --no-deps --pull never --volume "$SEED_FILE:/input/site.yaml:ro" \
    hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" \
    seed --file /input/site.yaml --operator staff-admin
```

You can also initialize an empty volume and add inventory in the browser. Sign in as an editor. Use Networking for switches, Power for PDUs and UPSs, and Nodes for hosts. For each physical link, select both endpoints, confirm the cable or feed, and enter an evidence note. Leave unverified links unmapped. Audit shows the recorded changes and supports asset and actor filters.

## Export inventory

On the source Docker host, set `INVENTORY_EXPORT_DIR` to the absolute path of a protected local staging directory outside the repository and the SQLite volume. Give the image's mapped runtime UID ownership and set the mode to `0700`. Set `INVENTORY_EXPORT_OPERATOR` to the host operator label for the audit record. The example uses the source `demo_compose` helper. For a staff source, use its `staff_compose` helper.

```sh
: "${INVENTORY_EXPORT_DIR:?Set INVENTORY_EXPORT_DIR to a protected local directory}"
: "${INVENTORY_EXPORT_OPERATOR:?Set INVENTORY_EXPORT_OPERATOR to the host operator label}"
demo_compose run --rm --no-deps --pull never --volume "$INVENTORY_EXPORT_DIR:/inventory-export" \
    hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" \
    export --file /inventory-export/site.yaml --operator "$INVENTORY_EXPORT_OPERATOR"
```

The command creates a mode-`0600` seed file at `site.yaml` in the staging directory and refuses an existing file. Transfer the file through a protected channel and keep it out of the repository. On the destination, select a configuration with the same site ID, run its `init` command on a fresh volume, and use the [read-only seed input recipe](#seed-and-edit-inventory) with `SEED_FILE` set to the transferred file.

The file carries active assets, components, bank and LAG memberships, and active verified links. For a manual link the verifying account's username appears only in the link's `verification.verifier` field. The export omits other account fields, sessions, secrets, reader credentials and settings, bindings, observations, evidence notes, and retired inventory and audit history. Provision accounts separately. The destination's Sources page is empty after import. See [Live site and snapshot import](#live-site-and-snapshot-import) to create the first reader binding on a live volume.

Audit records the prepared file's SHA-256 and inventory revision. If publication fails after that record commits, the command reports failure and the audit entry still describes the prepared bytes. An interrupted command can leave a private `.inventory-export-*` staging file. Remove it after confirming the command has stopped.

## Live site and snapshot import

Keep the canonical JSON site file outside the checkout and mount it read-only for the hub and CLI. Use a regular file with group and world write permissions removed. Set `PORTSNPLUGS_SITE` to its mounted path and leave `PORTSNPLUGS_FIXTURE` unset. Use `--site` with the same canonical file for every command. The site file uses `portsnplugs.live-site/1`; see the [invented example](../fixtures/live/site.json) for its fields. Each switch entry identifies one asset, its device serial, the inventory IDs of the mapped ports, and the snapshot freshness and future-time limits.

From the environment that can access the SQLite volume, set `LIVE_DATABASE`, `LIVE_SITE_FILE`, `LIVE_SEED_FILE`, `LIVE_SOURCE_ID`, `LIVE_CAPTURE_FILE`, and `LIVE_OPERATOR`. The seed must have the same site ID and use seed v1 with `sources: []`. Run `init` and `seed` once on the fresh volume. Provision named accounts with the same profile option.

```sh
live_cli() {
    python -m hub.cli --database "${LIVE_DATABASE:?}" --site "${LIVE_SITE_FILE:?}" "$@"
}
live_cli init
live_cli seed --file "${LIVE_SEED_FILE:?}" --operator "${LIVE_OPERATOR:?}"
live_cli readers commission "${LIVE_SOURCE_ID:?}" --operator "${LIVE_OPERATOR:?}"
live_cli readers import-snapshot "${LIVE_SOURCE_ID:?}" \
    --file "${LIVE_CAPTURE_FILE:?}" --operator "${LIVE_OPERATOR:?}"
```

The capture is JSON with format `portsnplugs.switch-snapshot/1` and fields `source_id`, `identity`, `captured_at`, `provenance`, and `ports`. Each port entry has its inventory `id` and may contain `speed_mbps`, `vlans`, and `macs`. Copy `identity` from the serial the switch reports in the same capture session. The hub compares it with the commissioned serial and displays the result as `attested`. Record the capture time with a time zone, or use JSON `null` if it is unknown. An undated capture displays unknown age and can only be the first capture. An accepted replacement must have a newer capture time.

To change the site file, stop the hub, let all running `readers` commands finish, replace the file, then start the hub. Startup records drift and suspends affected bindings before serving reads. If a reader command first discovers drift for its binding, it commits the suspension and refuses. Run a separate `readers commission` after checking the new file. Moving a reader to another device or asset requires a new source ID.

To export a live volume, use the host export staging procedure with `live_cli export` and the mounted destination path. The resulting seed has `sources: []`.

Restore with the current canonical site file and leave the former volume intact. Re-enable approved accounts through `live_cli login re-enable` on a protected interactive terminal. Verify the binding, run `live_cli readers commission`, and import a fresh capture taken after the restore. The restored volume retains the capture watermark from the artifact. Captures made after that backup on the former volume are outside its history.

## Source qualification

All packaged payload bytes are synthetic. The switch exercises captured-snapshot semantics with fixture data. Qualification of a live adapter requires the operator's separate commissioning checks.

| Source | Synthetic fixture | Captured snapshot | Live qualification |
| --- | --- | --- | --- |
| Switch | Synthetic switch response | Manual switch snapshot import exercised with synthetic data | Pending separate commissioning |
| PDU | Synthetic responses for two PDUs | No device capture | Pending separate commissioning |
| UPS | Synthetic state, charge, load, and runtime | No device capture | Pending separate commissioning |
| Metrics | Synthetic host metrics response | No device capture | Pending separate commissioning |
| BMC | No packaged response | No device capture | Pending identity and separate commissioning |

## Back up and restore

Run backup against the source project with the hub running. Use protected local staging on the Docker host, separate from the SQLite volume and NFS. Set the staging directory owner to the image's mapped runtime UID and the mode to `0700`. Keep the private age identity in administrator custody outside staging, the SQLite volume, and the export. Supply its public recipient to backup. Set `BACKUP_STAGING` and `BACKUP_RECIPIENT` before running this example.

```sh
: "${BACKUP_STAGING:?Set BACKUP_STAGING to the protected local stage directory}"
: "${BACKUP_RECIPIENT:?Set BACKUP_RECIPIENT to the public age recipient}"
staff_compose run --rm --no-deps --pull never --volume "$BACKUP_STAGING:/staging" \
    hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" \
    backup --staging-dir /staging --recipient "$BACKUP_RECIPIENT"
```

Save the ciphertext path printed after `Backup:` for restore. The backup uses SQLite's online backup API and checks the scrubbed snapshot before encryption. Inventory, verified links, historical audit, and observation timestamps remain in the copy. The snapshot contains disabled accounts and inhibited readers. For an approved NFS copy, also bind the mounted export root at `/nfs` and add `--nfs-dir /nfs --nfs-source "$O2_NFS_SOURCE"` to the backup command. Set the exact approved mount source first. A copy failure leaves the local ciphertext available. Use [owner check O2](#o2-truenas-nfs-backup-and-retrieval) to qualify the actual export.

Choose a previously unused Compose project with a fresh local volume. Leave the former volume available for audit evidence recorded after the snapshot. Set `RECOVERY_PROJECT`, `RECOVERY_ARTIFACT` to the printed path under `/staging`, and `RECOVERY_IDENTITY` to the protected absolute path of the local identity file. Give the runtime UID read access to that identity for the one-off restore command. Keep the fixture selection the same as the source.

```sh
: "${RECOVERY_PROJECT:?Set RECOVERY_PROJECT to a new Compose project name}"
: "${RECOVERY_ARTIFACT:?Set RECOVERY_ARTIFACT to the ciphertext path in /staging}"
: "${RECOVERY_IDENTITY:?Set RECOVERY_IDENTITY to the protected local identity path}"
test "$RECOVERY_PROJECT" != "$STAFF_PROJECT"
recovery_compose() {
    docker compose -p "$RECOVERY_PROJECT" -f deploy/compose.staff.yaml "$@"
}
recovery_compose run --rm --no-deps --pull never \
    --volume "$BACKUP_STAGING:/staging:ro" --volume "$RECOVERY_IDENTITY:/recovery/identity:ro" \
    hub python -m hub.cli --database /data/inventory.db --fixture "$PORTSNPLUGS_FIXTURE" \
    restore --artifact "$RECOVERY_ARTIFACT" --identity /recovery/identity --operator staff-admin
```

Restore publishes the database only after decryption, verification against the shipped schema and expected site, migration, lockdown, and integrity checks. The restored data directory must be empty apart from its initialization lock. If an interrupted restore left a `.restore-*` staging directory or a database sidecar, delete that volume, which may hold the decrypted snapshot, and restore into a new one.

## Recover access and readers

Before starting the recovered staff instance, configure its protected socket directory, SSH forward or HTTPS origin, and matching `PORTSNPLUGS_ORIGIN`. Use a distinct socket directory and origin if the former hub is still running. Start the recovered hub while its accounts are still disabled and its readers are inhibited.

```sh
recovery_compose up -d --wait --no-build --pull never hub
```

Use a protected interactive terminal. Set `RECOVERY_USER` to the restored account you intend to enable. Check the account and displayed role, enter that exact role at confirmation, and give the new credential to the account holder through your protected handoff process. The CLI displays it once.

```sh
: "${RECOVERY_USER:?Set RECOVERY_USER to the restored account to enable}"
recovery_cli() {
    recovery_compose exec hub python -m hub.cli --database /data/inventory.db \
        --fixture "$PORTSNPLUGS_FIXTURE" "$@"
}
recovery_cli login re-enable "$RECOVERY_USER" --operator staff-admin
```

Repeat this step separately for each approved account. The ordinary account enable and reset commands refuse recovery-pending accounts. All prior sessions are invalidated. For each approved source, verify the exact settings and binding identity before using `recovery_cli readers enable` with its source ID and `--operator staff-admin`. Until then, the restored reader stays inhibited. Previously collected observations retain their original timestamps.

If the hub clock jumped forward, correct the host clock and verify it against the operator's time source before reconciling readers. For each affected binding, verify that the source clock is also in range and that the mounted settings still match the source, asset, and object. `readers enable` starts a new binding generation. A successful refresh replaces the cached observation and establishes the new generation's time reference.

Verify sign-in with the new credential and review the restored inventory and audit record.

## Owner qualification

Keep acceptance evidence by tested revision, tree, and staged image ID. The PR acceptance record lists evidence for the fixture checks. O1 and O2 remain open until the owner records both results. Live adapter qualification follows separately.

### O1 staff access

**Open.** On the Linux deployment host set `O1_SOCKET_DIR`, `O1_ORIGIN`, `O1_STAFF_USER`, `O1_OUTSIDER_USER`, and `O1_HUB_CONTAINER` to the deployed socket directory, exact configured browser origin, authorized staff identity, unrelated identity, and running staff hub. Run the host check from the repository root with Docker access and permission to run the probes as those two users.

```sh
deploy/checks/staff-access.sh host
```

On a staff workstation, open the documented SSH forward using the authorized staff identity. Check that the unrelated identity cannot reach the application over the same forwarding path. At the exact forwarded origin in each managed browser, sign in as a named editor, perform a permitted edit on an approved test asset, then log out and reload. If the browser blocks the forwarded cookie, record that attempt and repeat through the trusted HTTPS fallback.

Set `O1_ORIGIN`, `O1_OS_VERSION`, and `O1_BROWSER_VERSION` from the browser check. Set `O1_SIGN_IN`, `O1_EDIT`, and `O1_LOGOUT` to `pass` or `fail` from the observed results, then record them.

```sh
deploy/checks/staff-access.sh browser
```

Keep the host and browser records under `~/portsnplugs-checks/3/` on the machines that ran them. Record the SSH access results alongside the host record. Keep credentials and cookie values out of the records.

### O2 TrueNAS NFS backup and retrieval

**Open.** Run on the Linux deployment host from the repository root. Use the existing staff Compose environment and image. Set the following values before starting.

| Variable | Value |
| --- | --- |
| `O2_SOURCE_PROJECT` | Running staff Compose project |
| `O2_RESTORE_PROJECT` | New test Compose project for the isolated local restore |
| `O2_STAGING_DIR` | Absolute local staging directory owned by the mapped runtime UID with mode `0700` |
| `O2_NFS_DIR` | Absolute mount point of the approved TrueNAS export |
| `O2_NFS_SOURCE` | Exact source string reported by `findmnt` for that mount point |
| `O2_RECIPIENT` | Public age recipient |
| `O2_IDENTITY` | Protected absolute local identity path readable by the restore CLI |
| `O2_OPERATOR` | Host operator label for the test restore audit event |

Give the runtime UID the approved ACL access to the export. The check validates the mount and source, stages encrypted backup locally, compares the original and retrieved ciphertext checksums, and restores the retrieved copy into the fresh local volume. It keeps the test volume available for inspection.

```sh
deploy/checks/nfs-backup.sh
```

Keep the result under `~/portsnplugs-checks/3/` and the ciphertext and identity in their protected locations.
