# Deployment

Ports and Plugs runs as one container. It serves the UI and API over HTTPS on port 8443 and keeps its SQLite database and certificate in one data volume.

## Start

The default image `ghcr.io/simonliu99/portsnplugs:latest` is built for `linux/amd64` only. Repository visibility and package visibility have separate controls. A newly published package starts private. While it remains private, sign in to the registry before pulling. The owner sets package access.

```sh
docker login ghcr.io
```

If an existing package with the same name denies the workflow token, the owner connects it to this repository and grants GitHub Actions write access before a rerun.

The Release image workflow publishes from stable release tags. Each run publishes its literal `vX.Y.Z` tag and advances `latest` when that version is the highest stable upstream tag in Git version order. To run a specific version, set `image` in your copy of the Compose file to a reference such as `ghcr.io/simonliu99/portsnplugs:v1.2.3`.

Until the first stable publication creates `latest`, use [Local build](#local-build) for a new install or set `image` to a deliberately selected, available digest before pulling.

Start with a new, empty data folder in the named volume Compose creates. For an existing volume, follow [Upgrade](#upgrade) or [Restore](#restore). Use Docker Compose 2.24.4 or later for the maintenance overrides.

Run these commands from a checkout, or change `deploy/compose.yaml` to the path of your copy of that file.

```sh
PROJECT=portsnplugs
hub_compose() { docker compose -p "$PROJECT" -f deploy/compose.yaml "$@"; }
hub_compose pull hub
hub_compose up -d --wait
```

The hub publishes port 8443 on every host interface. On first start it creates the database and a self-signed certificate in the data volume.

The Compose file runs the hub with a read-only root filesystem, no Linux capabilities and `no-new-privileges`. The hub writes only to the data volume and to a 64 MiB `/tmp` that lives in memory. Keep these settings in your copy of the Compose file. These settings were observed in a running hub with Docker Compose 2.24.4 and Docker Engine 29.10.2. This guide claims no minimum Engine version.

### Verify an image

Release images carry a signed GitHub build provenance attestation for their manifest digest. To check a release tag or `latest` before you run it, read the digest from the registry and verify the attestation with the GitHub CLI signed in to an account that can read the package.

```sh
IMAGE=ghcr.io/simonliu99/portsnplugs:latest
IMAGE_DIGEST=$(docker buildx imagetools inspect --raw "$IMAGE" | python3 -c 'import hashlib, sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
gh attestation verify "oci://ghcr.io/simonliu99/portsnplugs@$IMAGE_DIGEST" --bundle-from-oci --repo simonliu99/portsnplugs --signer-workflow simonliu99/portsnplugs/.github/workflows/release-image.yml --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners
```

The attestation names the commit and the branch or tag the workflow built. The [release source index](RELEASE-SOURCE.md) links each published digest to its source. To run exactly the verified build, set `image` in your copy of the Compose file to `ghcr.io/simonliu99/portsnplugs@` followed by the printed digest.

For historical images with provenance, use the original signer workflow for that digest. For images attested by Container image, the signer is `simonliu99/portsnplugs/.github/workflows/image.yml`.

Docker marks the hub unhealthy when its HTTPS readiness check keeps failing. If the hub process is running, review its logs with the `hub_compose` helper and check whether it can read the data volume and whether the reader scheduler is still running. The Compose restart policy acts on process exit. After resolving any storage problem, restart the hub. A stalled volume read can keep the hub process alive during shutdown. Docker may send its final kill signal after the stop grace period.

## Open the page

Open `https://<host>:8443`, where `<host>` is the name or address of the machine running the container. The browser warns that it does not trust the generated certificate. Accept a certificate exception for this site in the browser. Do not install the generated certificate as a trusted certificate authority. For a page that opens without an exception, use a certificate issued for the access name, as described in [Certificate](#certificate). The inventory is empty under the site name `Site`, and the page header reads `Site · Revision 0`. Until the first account exists, the page shows Setup instead of sign-in.

## Create the first account

Until the first account exists, each start prints a new setup code to the container log. Read the newest code:

```sh
hub_compose logs --no-log-prefix hub | grep '^Setup code: ' | tail -n 1
```

The command prints one line that starts with the words Setup code, then the code. On the Setup page, enter only the code, a username, and a password of 12 to 1024 characters. Setup creates an `editor` account, then shows sign-in. Only the newest code works. Once any account exists, the hub prints no code and the Setup page is closed.

Sign in as an editor and open **Accounts** to create further accounts. On a narrow screen, open **More** to find **Accounts**. An account created with the host CLI before web setup also closes the Setup page.

## Manage accounts

Editors can list accounts, create viewers and editors, change roles, disable accounts, reset another account's password, and sign an account out everywhere. Each successful action appears in **Audit**, including listing accounts. Changing a role, disabling an account, resetting its password, or signing it out everywhere ends all of that account's sessions.

**Reset password** shows a generated password once. Share it privately with the account holder. It works until the account's password changes again. If you close the dialog or lose the response after a reset commits, reset the password again to get a new value. Resetting a disabled account keeps it disabled.

Every account holder can use **Change password** with their current password. After saving, sign in again with the new password. **Sign out everywhere** ends every session for your account, including the one you use to select it. **Sign out** closes the current session.

Keep at least one enabled editor. To remove the sole enabled editor, first create or promote a second editor, or enable an existing editor on the host. If the sole editor's password is compromised, use the host `reset` subcommand under `accounts` to rotate it and end its sessions. You can also create a second editor, then disable the compromised account.

### Host account controls

The hub CLI retains the `create`, `enable`, `disable`, `role`, and `reset` subcommands under `accounts`. Use `enable` on the host for a disabled ordinary account. Enabling, disabling, changing the role, and resetting the password revoke that account's sessions. Use the web controls to revoke sessions as a standalone action.

```sh
hub_cli() { hub_compose exec hub python -m hub.cli --site /app/fixtures/generic/site.json "$@"; }
hub_cli accounts create admin --role editor --operator setup
```

Enter the password twice at the prompts. `--operator` names the person running the command in the audit log. Use another username for each account, and `--role viewer` or `--role editor`.

For a legacy account marked **Recovery pending**, the host operator uses the `re-enable` subcommand under `login`. Review the account and confirm its existing role interactively before re-enabling sign-in.

## Sign-in limits

Sign-in attempts from a browser without a remembered sign-in are counted in 32 username groups. The group depends only on the username entered, whether or not an account uses it. Each group accepts five attempts a minute. Once a group's allowance is spent, every sign-in to a username in that group is refused until the minute ends, including one with the correct password. The Audit page records one refusal for that group in that minute. An optional setting [limits sign-ins by address](#limit-sign-ins-by-address-optional) as well.

A client that knows no usernames can keep all 32 groups spent with 192 requests a minute, about 3 a second. While it does, sign-in is refused from a new browser or one with cleared cookies, and for the first sign-in after setup, a restore or an editor password reset. Spending the group of one known username takes six requests a minute. Earlier versions gave usernames that match no account one shared allowance, so a client that knew no usernames could not refuse sign-in to an existing account. Keeping every group spent adds about 276,000 failed sign-in records a day to the audit log, and the audit log keeps every record. To prevent this, restrict which clients can reach the hub's port.

Those 192 requests include 160 admitted attempts. The daily audit figure is a sustained rate through the first refusal in each group's window. Under the same conditions, the previous shared allowance for unknown usernames produced about 8,640 failed sign-in records per day.

With the address limit on, keeping all 32 groups spent takes at least 40 client addresses, and spending the group of one known username takes two. An IPv6 client that reaches the hub through a trusted proxy from many /64 networks can still do either. The Audit page records no refusal caused by the address limit.

If the hub's clock runs ahead and is then set back, an allowance spent while it was ahead can refuse sign-ins for about two minutes on the corrected clock. After a correction of more than a minute, an allowance that nobody has used since can do this later, when the clock again nears the time it was spent. Corrections totaling 60 seconds or less give nobody extra attempts. Each larger correction can give each allowance one fresh set of attempts.

Refused sign-ins skip the password check for every username, whether or not an account uses it or can sign in. Response times can still differ.

Browsers that have signed in to an account successfully share a separate allowance of five attempts a minute for that account, so they can still sign in while someone else keeps the account's ordinary allowance spent. The browser keeps this status for 90 days after its last successful sign-in, and signing out keeps it. After a personal password change, the browser that made the change keeps its eligibility and uses any attempts left in the current remembered-browser window. Other browsers need a successful sign-in within their username group's allowance. That also applies to all browsers after an editor resets the password or after a restore, and to a browser with a new profile or cleared cookies. A browser remembers one account at a time. Personal password changes have a separate allowance of five current-password checks a minute per account.

### Limit sign-ins by address (optional)

This limit is off until you set `PORTSNPLUGS_ADDRESS_LIMIT=1`. With it on, each client address gets four sign-in checks a minute across all usernames, correct passwords included. If one address made all four checks in a fresh username group, another address with room can use the fifth. Browsers with a remembered sign-in keep their own allowance.

Devices share the four checks when the hub sees them at one address. That happens behind one gateway and, behind a proxy, within one IPv6 /64. The packaged hub listens on IPv4. If Docker relays direct IPv6 connections from one IPv4 address, those clients share one allowance. We expect that on the published port but have not measured it. The /64 rule applies when a trusted proxy forwards an IPv6 address. If every device looks like one address, four sign-ins a minute block new sign-ins for the whole site. The check below shows whether two devices share an address.

**If you use a proxy,** make it replace `X-Forwarded-For` with the one address it sees, remove `Forwarded`, `X-Real-IP` and every other `X-Forwarded-` header, and keep `Host`. Set `PORTSNPLUGS_TRUSTED_PROXY` in the hub service's environment to the address the proxy connects from. If the proxy is a container, give it a fixed address on the network it shares with the hub. Never use a Docker gateway address, because other clients can arrive from it. Set the address only if your network rules let nothing but the proxy connect from it. Make the proxy and hub changes together. Until both are in place, pages or sign-in through the proxy can return 400.

**Turn it on** at a quiet time. Add `PORTSNPLUGS_ADDRESS_LIMIT: "1"` to the hub service's environment in your Compose file. Define `serving_compose` as shown under [Serving command](#serving-command), then recreate the hub. A restart alone does not apply the change.

```sh
serving_compose up -d --wait --pull never hub
```

Check at a quiet time. Keep host access so you can undo the change. The check records failed sign-ins in Audit and can block new-browser sign-in for everyone sharing A's address for about a minute. Close all private windows on both devices first. Use fresh private sessions, the same username and the same site URL. Prepare the commands before starting. Finish in less than 60 seconds from A's first attempt.

1. On A enter a wrong password four times. Each try must say "Could not sign in".
2. Try once more on A. It must say "Too many sign-in attempts".
3. Without a proxy, skip this step. With one, run this on A through that proxy before B signs in. Use the same username and HTTPS origin, without a path or trailing slash. Use an unused example address different from A and B. Expect 429.

If curl does not trust the proxy's certificate, add `--cacert` and the certificate's path to both curl commands below.

```sh
SITE_URL=https://inventory.example.net
SITE_USER=admin
COOKIES=$(mktemp)
TOKEN=$(curl -sS -c "$COOKIES" "$SITE_URL/auth/bootstrap" | sed 's/.*"csrf_token":"\([^"]*\)".*/\1/')
curl -sS -o /dev/null -w '%{http_code}\n' -b "$COOKIES" -H "Origin: $SITE_URL" -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json' -H 'X-Forwarded-For: 203.0.113.9' --data "{\"username\":\"$SITE_USER\",\"password\":\"wrong\"}" "$SITE_URL/auth/login"
rm -f "$COOKIES"
```

4. Now sign in on B with the right password. Success confirms that B had a separate allowance in this run. With a proxy, require both the 429 in step 3 and B's success. If a step fails or time runs out, wait two quiet minutes and repeat with fresh private sessions. A repeated refusal can mean a shared address or other activity. Treat separation as unverified. Turn the limit off unless you accept sharing. Sharing never waives the proxy checks.

A 401 in step 3 means the attempt reached a password check. The proxy may have passed through the supplied address, or curl may have taken a different path. A 400 can mean an appended or disallowed header. Check the proxy configuration and repeat. Any unexpected result is inconclusive. If proxy handling cannot be verified, turn off the limit, remove trust and stop sending forwarding headers together.

5. Check your network rules first. Only the proxy may connect from its address. From another device try the hub directly, bypassing any client proxy. Use the hub's own certificate name and port and its direct IP. For a private certificate add `--cacert` with the trusted public certificate file. If network rules block the path, confirm the connection is blocked as intended. Otherwise require HTTP 400 with "Forwarding headers are refused".

```sh
HUB_NAME=inventory.example.net
HUB_PORT=8443
HUB_IP=192.0.2.10
curl -q -sS --noproxy '*' --max-time 10 --resolve "$HUB_NAME:$HUB_PORT:$HUB_IP" -w '\n%{http_code}\n' -H 'X-Forwarded-For: 203.0.113.9' "https://$HUB_NAME:$HUB_PORT/readyz"
```

This result checks only the path you tried. It cannot prove exclusive control of the proxy address. A certificate error, unexplained connection failure or any other reply leaves the check unverified. If you cannot establish exclusive control, remove trust, stop sending forwarding headers and turn off the limit until corrected.

Repeat the checks after changing Docker networking, the published port or the proxy.

**Turn it off** by setting the value to `"0"` and recreating the hub. A checked proxy setting can stay. To stop trusting a proxy, remove its setting and stop it sending `X-Forwarded-For` together. Otherwise its pages return 400.

**Backups and rollback.** While the limit is on, the database and its backups contain client addresses. Starting the hub with the limit off deletes them from the running database, not from existing backups. Deleted addresses can remain in unused parts of the file for a while, so a new backup can contain them even while the limit is off. Before you [roll back](#upgrade) to a version without these settings, stop the proxy sending `X-Forwarded-For`, because that version refuses it.

Do not log request headers or bodies to investigate. They contain passwords and cookies.

## Fill the inventory

Sign in as an editor and open Settings to save a site name and optional description. The name and description appear in the inventory headers and Audit records each save.

Use Networking for switches, Power for PDUs and UPSs, and Nodes for hosts. For each physical link, select both endpoints, confirm the cable or feed, and enter an evidence note. Leave unverified links unmapped. To open the history for an asset, expand **Manage assets and components** and choose **View audit history** beside the asset. Audit supports asset and actor filters.

## Move inventory to an empty site

On the running source install, make a web inventory export using the Compose helper from [Start](#start). The export contains active inventory and link evidence. Keep the file private and keep secrets out of inventory text, including evidence notes. Use your operator label in place of `migration`.

```sh
(
set -e
WEB_EXPORT_STAGE=$(hub_compose exec -T hub mktemp -d /tmp/portsnplugs-web-export.XXXXXXXX)
WEB_EXPORT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/portsnplugs-web-export.XXXXXXXX")
hub_compose exec -T hub python -m hub.cli --site /app/fixtures/generic/site.json export --for-web --operator migration --file "$WEB_EXPORT_STAGE/inventory.json"
hub_compose exec -T hub cat -- "$WEB_EXPORT_STAGE/inventory.json" > "$WEB_EXPORT_DIR/inventory.json"
hub_compose exec -T hub rm -- "$WEB_EXPORT_STAGE/inventory.json"
hub_compose exec -T hub rmdir -- "$WEB_EXPORT_STAGE"
printf '%s\n' "$WEB_EXPORT_DIR/inventory.json"
)
```

On the destination, sign in as an editor and open Settings. Select the printed JSON file path under Import inventory. The destination must have empty, unpopulated inventory. The file may contain up to 1 MiB and 10,000 inventory rows, including components, LAG memberships, and links.

Review the exported source name, site ID, revision, and counts next to the destination name. The source and destination must have the same logical site ID and profile. Generic installs share the ID `site` and profile `live:site`, so use the preview to verify the intended source and destination. Click the button that names the destination to confirm the import. The destination keeps its own site name and description. Imported links show the original evidence as imported verification. Audit records the importing account and the source site name.

The legacy version 1 CLI seed assigns the seed file's site name when it first populates a volume. It can replace a name already saved in Settings. Its seed audit event records the digest and inventory revision. The Settings import keeps the destination name and records the source name in the import audit event.

## Live readers

If you disable a source while its poll is still running, wait for the read to finish and retry **Discover** or **Enable**. If the hub is finishing other reader changes, retry **Enable** after those changes finish.

Complete any [Settings inventory import](#move-inventory-to-an-empty-site) or legacy CLI seed before adding reader sources. Adding a reader source by name populates the destination inventory. Both import methods require an empty, unpopulated inventory. To use a UPS from the imported inventory, select it as an existing asset when adding the reader.

1. Configure the NUT server's `upsd` to listen on an IP address the hub can reach. Note the UPS name configured in NUT and the serial number on the UPS label or its management page.
2. As an editor, open **Sources**, select **Add reader source**, and choose **UPS over NUT**. Enter the NUT server's IP address, port (3493 by default), and NUT UPS name. Enter a display name for a new UPS or select an existing UPS without a reader. Save the source.
3. Select **Enable**. Compare the reported device identity with the UPS serial number. Select **Confirm** if it matches, or **Cancel** to leave the source disabled. The hub checks the identity again before enabling the reader.
4. Refresh **Sources** to check for **Fresh** quality and `verified` identity. **Power** shows the UPS state, charge, load, and runtime as the reader collects them. If Sources shows an identity mismatch, check that NUT is serving the intended UPS.

Saving a change to the source or changing the UPS asset's management address disables the reader. Return to **Sources** and select **Enable** to resume reads. The hub checks the previously confirmed identity when you re-enable it.

### Server Technology PDUs

SNMP v2c sends the community string in clear text.

1. On the PDU, configure an SNMP v2c community whose effective permissions allow reads and deny writes. Choose a read-only community that does not occur in the PDU's serial number or outlet IDs. Restrict it to the hub's IP address. Use the site's approved authorization check to verify that a write attempt with this community is refused before commissioning.
2. Read the unit's serial number from its label or management page. If the address serves multiple units, record each serial separately.
3. In **Sources**, select **Add reader source**, then **Server Technology PDU over SNMP**. Enter the device IP address, port (161 by default), and the read-only community. Name a new PDU or select an existing PDU from inventory. Save the source. Add one source per unit when an address serves multiple units.
4. Select **Enable**. Compare the reported serial with the one on the unit, then select it and confirm. The hub checks the serial and adds its outlets. The confirmation and the Sources page identify the answering MIB. The hub tries **Sentry4-MIB** first and reads **Sentry3-MIB** when the Sentry4 serial table is empty.
5. In **Nodes**, add each system and its PSU inlets. Use **Add link** to assign each inlet to the correct outlet and record how you verified the connection.
6. Check **Sources** for **Fresh** quality and `verified` identity, and confirm the outlet readings in **Power**. If the device answers SNMP but serves neither Sentry serial table, the source reports `unsupported`. If the confirmed serial is absent, it reports `identity_mismatch`.

Saving a source or changing the PDU's management address disables it. Enable it again to check the bound serial and discover newly reported outlets. To rediscover while the source is enabled, select **Disable**, then **Enable**. An outlet the unit stops reporting stays in inventory with its assignment and reads **Not observed**. Renaming an outlet in inventory preserves its device ID and assignment.

### Dell OS9 switches

SNMP v2c sends the community string in clear text. To avoid that, use [SNMPv3](#dell-os9-switches-over-snmpv3).

1. Configure a read-only SNMP v2c community restricted to the hub's IP address. Confirm that the community can read the required tables and that the site's approved authorization check refuses a write. Choose a community that does not occur in the switch's interface names.
2. Record the bridge MAC address from the switch. Check the port and status columns in both forwarding tables with the read-only community. Verify a known learned address on the default VLAN in `dot1dTpFdbPort` and `dot1dTpFdbStatus` and another on a nondefault VLAN in `dot1qTpFdbPort` and `dot1qTpFdbStatus`. Where [Dell KB 000140453](https://www.dell.com/support/kbdoc/en-sg/000140453/force10-how-to-view-mac-address-table-entries-via-snmp-from-dell-force10-switches) applies, follow its steps to enable and save the BRIDGE-MIB walk setting, then check the default-VLAN read again.
3. In **Sources**, select **Add reader source** and choose **Dell OS9 switch over SNMP**. Enter the device IP address, port (161 by default), and community. Name a new switch or choose an existing switch without a source. Save it, select **Enable**, and compare the reported bridge MAC address with the one you recorded before confirming.
4. Verify that the switch reports the intended physical ports as Ethernet, with stable interface names and explicit `dot1dBasePortIfIndex` mappings. In **Networking**, check the discovered ports, speeds, memberships by VLAN ID, and learned MACs against known connections. The hub reads current VLAN egress membership at time mark 0. When that subtree is empty, it reads static egress membership. Each membership requires a VLAN ID from 1 to 4094 and an explicit mapping to the Ethernet port. MAC addresses learned on a link aggregation group are outside member-port attribution.
5. In **Nodes**, add each system and its network interfaces. Use **Add link** to assign each interface to the corresponding switch port and record how you verified it. Check **Sources** for **Fresh** quality and `verified` identity.

A switch can report VLAN membership using a local index instead of the VLAN ID. The live reader skips those rows and logs `vlan_local_index_unsupported`. If every reported VLAN has a local index, live VLAN lists are empty even when port speeds and MAC addresses are available. To record those memberships, configure a `switch-snapshot` source in the site file for that switch. The site file takes precedence for the asset, and each imported snapshot supplies its speed, VLANs, and MAC addresses.

Saving a source or changing the switch's management address disables it. Enable it again to check the bound bridge MAC address and discover newly reported ports. A port the switch stops reporting stays in inventory with its assignment. Renaming a port in inventory preserves its device key and assignment.

### Dell OS9 switches over SNMPv3

The hub reads these switches with SHA-1 authentication and AES-128-CFB encryption. SNMPv3 sends the username in clear text. The hub stores the username and two keys derived from the passphrases, encrypted with a key file. It never stores a passphrase. Reload any Sources page that was open before the upgrade that added SNMPv3.

These reads have been tested only against synthetic SNMPv3 agents, not a Dell switch. Three things are unconfirmed: that a user with no context set can read the required tables, that **Burned In MAC** is the bridge MAC address the switch reports, and that the switch raises its SNMP boot count on each reload. The steps below check the first two. After the next planned reload, check that the source returns to **Fresh** without a hub restart.

Create the [key file](#snmpv3-key) first. Then commission each switch:

1. On the switch, create a read-only user that requires authentication and encryption, with SHA-1 and AES-128-CFB, and restrict it to the hub's IP address. Use printable ASCII for the username and passphrases. The hub accepts usernames of 1 to 32 characters and passphrases of 8 to 64. Check the switch's own limits first. The Dell OS9 guides specify 8 to 20 characters for each passphrase, and the Z9100-ON guide limits the username to 20. Use the site's approved authorization check to verify that the switch refuses a write and an unencrypted read.
2. On the switch console, record the local engine ID from `show snmp engineID`. Record the bridge MAC address separately. The **Burned In MAC** in `show system` is only a candidate, so confirm it on the console or against the bound identity of an existing source for the same switch.
3. In **Sources**, select **Add reader source** and choose **Dell OS9 switch over SNMPv3**. Enter the IP address, port (161 by default), engine ID, username and both passphrases. Name a new switch or choose an existing switch without a source, then save. The row shows **Credentials set**.
4. Select **Enable** and compare the reported bridge MAC address with the one you recorded. Confirm only if they match. If they differ, select **Cancel** and find out which device answered. Do not adopt the reported address.
5. Follow steps 4 and 5 under [Dell OS9 switches](#dell-os9-switches) to check the ports, VLANs and learned addresses. The forwarding table requirements in step 2 there also apply.

Saving a source disables it until you select **Enable**. Leave the username and passphrases blank to keep the saved credentials. A new engine ID needs all three, because the stored keys belong to the old engine.

#### Move a switch from SNMP v2c

A source cannot change type. Record the **Bound identity** of the v2c source and verify it against the switch. Delete the source, then add the SNMPv3 source and select the same switch as an existing asset. The switch's ports and links stay in the inventory. Its last reading is gone until the first SNMPv3 read. After the new source shows **Fresh**, remove the v2c community from the switch.

#### SNMPv3 key

The key file holds 64 hexadecimal digits. The hub reads it once when it starts. It must be a regular file owned by UID 10001 with no permissions for anyone else. The root-only parent directory keeps other host accounts away from it. These commands create the key without printing it, refuse to replace an existing one, and print `1` when its format is right.

```sh
export PORTSNPLUGS_SNMPV3_KEY_DIR=/srv/portsnplugs-keys/snmpv3
sudo install -d -m 0700 -o root -g root /srv/portsnplugs-keys
sudo install -d -m 0700 -o 10001 -g 10001 "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}"
openssl rand -hex 32 | sudo sh -ec 'umask 077; set -C; cat > "$1"; chown 10001:10001 "$1"; chmod 0400 "$1"' sh "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key"
sudo grep -Ecx '[0-9a-f]{64}' "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key"
```

Keep one copy of each key in protected storage that your backups do not include. Anyone with both the key and a backup can recover the SNMPv3 credentials. Choose a new file name for each key, in a directory that holds nothing else but these copies, because the commands make that directory private to root. Set `KEY_COPY` to that path and record which backups use it. The last command refuses to replace an existing copy.

```sh
KEY_COPY=/srv/portsnplugs-key-copy/snmpv3-key
(
set -eu
: "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}" "${KEY_COPY:?}"
sudo install -d -m 0700 -o root -g root "$(dirname "$KEY_COPY")"
sudo sh -ec 'umask 077; set -C; cat < "$1" > "$2"; chown root:root "$2"; chmod 0400 "$2"' sh "$PORTSNPLUGS_SNMPV3_KEY_DIR/key" "$KEY_COPY"
)
```

Define `serving_compose` as shown under [Serving command](#serving-command), with the certificate override if the site uses one, and recreate the hub.

```sh
serving_compose up -d --wait --pull never hub
```

If the hub cannot use the key file, only SNMPv3 sources stop. They show **Credentials cannot be opened**, and saving SNMPv3 credentials is refused. The container log names the reason, but it does not report a missing file until the site has an SNMPv3 source. If the key directory itself is missing, Docker refuses to start the hub. Put the directory back, or unset `PORTSNPLUGS_SNMPV3_KEY_DIR` to start without SNMPv3 reads.

#### Put the same key back

Set `PORTSNPLUGS_SNMPV3_KEY_DIR` to the key directory for the hub you are recovering. For a restored hub, keep the separate path you chose under [After a restore](#after-a-restore). Set `KEY_COPY` to the copy of the key that encrypted the saved credentials and define `serving_compose` with that hub's settings. If the directory is gone, run the first three key creation commands above using that same path in the first command. If a key file is still there, move it aside. This keeps it.

```sh
sudo mv -n "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key" "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key.$(date +%s)"
```

Install the copy and recreate the hub. These commands refuse to replace a key file. A restart is not enough, because it cannot add the key mount to a hub that started without it. After recreation, refresh Sources and check that the affected rows show **Credentials set**. If they still show **Credentials cannot be opened**, verify the selected copy before entering credentials again.

```sh
(
set -eu
sudo sh -ec 'umask 077; set -C; cat < "$1" > "$2"; chown 10001:10001 "$2"; chmod 0400 "$2"' sh "${KEY_COPY:?}" "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key"
serving_compose up -d --wait --pull never --force-recreate hub
)
```

#### Replace the key

A new key cannot open credentials saved with the old one. Have the username and passphrases of every SNMPv3 switch ready. If the old key may have leaked, change the passphrases on the switches too. Keep the old copy as long as you might restore a backup made with it.

1. If the current key is still there, set `KEY_COPY` to its copy and run the command below. It prints `Removed` only if the copy has the same bytes. Otherwise it changes nothing. Stop unless the command prints `Removed`. If the copy is missing, make one first. If the current key is damaged, [move it aside](#put-the-same-key-back) instead.
2. Run the [key creation commands](#snmpv3-key) again.
3. Run the copy commands there again with a new file name in `KEY_COPY`.
4. Recreate the hub with the second command below.

```sh
sudo sh -c '[ ! "$1" -ef "$2" ] && cmp "$1" "$2" && rm -f "$2" && echo Removed' sh "${KEY_COPY:?}" "${PORTSNPLUGS_SNMPV3_KEY_DIR:?}/key"
```

```sh
serving_compose up -d --wait --pull never --force-recreate hub
```

For each SNMPv3 source, select **Edit**, enter the username and both passphrases, save, and select **Enable**. Other readers resume when the hub starts.

#### After a restore

A restore pauses every SNMPv3 source that has ever been enabled. Each one shows **Needs re-enable after restore** and has no new readings until you enable it. Other readers resume when the hub starts.

1. Put the key directory in place if you kept it. The backup and restore commands never mount it. If another hub on this machine uses that directory, make a separate one for the restored hub. Run the first three [key creation commands](#snmpv3-key) with another path in the first one, such as `/srv/portsnplugs-keys/restored`.
2. Restore as described under [Restore](#restore), and start the hub with `serving_compose`. After a restore to a fresh project, set `PROJECT` to its name in your shell. Otherwise later commands act on the original hub.
3. For each SNMPv3 source, compare the IP address and engine ID with the switch. If the row says **Credentials cannot be opened**, [put back](#put-the-same-key-back) the key in use when the backup was made, or enter the username and both passphrases again.
4. Select **Enable**. The hub checks the engine and the confirmed bridge MAC address before it resumes reads.

#### When an SNMPv3 read fails

Sources shows **Source read failed** for every cause. To see which one, select **Disable** and then **Enable**, and read the message.

**No valid reply arrived in time.** The hub cannot tell a wrong credential from a lost reply. Check that the hub can reach the switch, the switch's access rules, the local engine ID, the username, that the user has SHA-1 and AES-128-CFB, and both passphrases.

**The switch reported an earlier boot count or time than before.** The hub refuses these replies, because an old recorded reply looks the same. This failure code is `engine_time`. The last reading stays visible and ages. Check on the console that this is the expected switch and why its count went back, then restart the hub and select **Enable**. If this follows every reload, the switch is not keeping its boot count, and each reload needs the same steps.

```sh
serving_compose restart hub
```

### Node BMCs

In **Sources**, add a **Node BMC** source. Choose **Auto**, **Redfish**, or **IPMI 2.0**, then enter the BMC's IP address and the ports and accounts for the selected mode. Auto starts with Redfish. It tries IPMI when the HTTPS connection is refused or cannot connect within its budget, or when a verified HTTPS peer explicitly reports that its unauthenticated Redfish root is absent. Keep separate credentials for each protocol. Updating credentials replaces the saved set. Re-enter both pairs when rotating either one.

After you confirm the identity, all later reads use its protocol. To switch a bound source, delete it and add a new source on the same node, then confirm the new identity. **Nodes** shows power and health after the first scheduled read. A system reporting Off can still have energized PDU outlets.

#### Redfish

1. Provision a dedicated account with effective read-only access to the Redfish service root, Systems collection and one physical ComputerSystem. Restrict HTTPS access to the hub's management network. Obtain the SHA-256 fingerprint of the current leaf certificate from the BMC console, host local management access or a vendor tool running on that host.
2. Enter the HTTPS port (443 by default) and the Redfish username and password. You can enter the independently obtained fingerprint now.
3. If the fingerprint is empty, select **Discover** to preview the TLS peer fingerprint. Compare the preview with the value obtained locally and save it only if they match. The hub sends no HTTP during this preview. Each later read checks the current leaf before sending credentials. The pin trusts the saved leaf directly throughout its lifetime.
4. Select **Discover** and compare the system UUID with the intended system's displayed UUID, then confirm. **Nodes** shows power state and health after the first scheduled read. The health value comes from the system's Redfish status. A system that reports Off can still have energized PDU outlets.

For certificate rotation, disable the source, clear the saved fingerprint, save and repeat the independent fingerprint comparison, then select **Enable**; the hub checks the bound system UUID on the new pin. The source keeps its system UUID binding. If the BMC reports another UUID or leaf during a read, the hub marks the identity mismatch and keeps the prior verified values and collection time. Verify the intended device before changing any source settings. Redfish uses Basic authentication over pinned HTTPS. The source must expose one ComputerSystem and accept these reads without creating a Redfish session. The hub closes Redfish connections without sending a TLS `close_notify` alert. During commissioning, check whether the BMC logs an unexpected connection close.

#### IPMI 2.0

1. Confirm the target address and restrict access to UDP port 623 or your configured IPMI port to the hub's management network. Provision a dedicated device-local User account with a password of 20 random visible ASCII characters. Verify the account's effective User privilege and suite 17 support in the BMC's administration interface.
2. Enter the IPMI port and account in **Sources**. Select **Discover** and compare the authenticated managed system GUID with the intended system through the BMC console or host local access. The hub displays its 16 bytes as 32 lowercase hexadecimal digits in the order received. For comparison, use the same wire byte order.
3. Confirm the matching GUID to enable the source. During re-enable and scheduled reads, the hub authenticates the BMC's challenge and checks its GUID before sending the console proof. The hub completes peer authentication and checks the session's effective User privilege before reading chassis status.

IPMI shares the username in its first authentication message. A host that can reach the configured UDP port can obtain data to check password guesses offline for a named account. Chassis health covers current power, overload, cooling and drive faults reported by Get Chassis Status. Each exchange sends one request per step. A lost reply can use the whole read timeout, and the remote session may expire on its own when the timeout prevents a close. The hub closes its local socket.

## Address

With `PORTSNPLUGS_ORIGIN` unset, the hub answers on any name or address that reaches port 8443. It binds each sign-in and change to the address the browser used, and credentials and CSRF checks still apply. It does not bind the hub to a name. Any device that can reach the port can load the sign-in page, or the Setup page before the first account exists. Setup needs the newest code from the container log.

To accept one name only, uncomment `PORTSNPLUGS_ORIGIN` in the Compose file and set it to the exact HTTPS address the browser uses, such as `https://inventory.example.net:8443`. The hub then refuses requests for any other Host. It refuses to start with an `http` origin.

To listen on the local machine only, change the port line to `127.0.0.1:8443:8443`.

The hub refuses forwarding headers unless you name the one proxy that may send `X-Forwarded-For`. See [Limit sign-ins by address](#limit-sign-ins-by-address-optional) before you put a proxy in front of it.

The generated certificate names the origin from the first start. If you set `PORTSNPLUGS_ORIGIN` after the first start, remove `/data/tls` from the data volume and restart to generate a certificate for the new name.

## Machine access

Machine access is off by default. To enable it, set `PORTSNPLUGS_MACHINE_API=1` in the hub service environment in your Compose file, set `PORTSNPLUGS_ORIGIN` to the exact HTTPS origin, and recreate the hub with the [serving command](#serving-command). The origin must match the client's hostname and port. Machine clients use the existing HTTPS listener over an operator-authorized network path.

```sh
serving_compose up -d hub
```

Each client verifies the configured hostname and certificate. Use a certificate issued for the origin, or share the generated public leaf certificate over a trusted operator channel and use it as the client's sole trust file for that origin. OpenSSL-based clients such as Python's SSL module and OpenSSL-backed curl can trust the generated leaf directly. An issued certificate is required for clients that refuse leaf trust anchors. Keep the leaf out of shared system trust.

Use the interactive Compose helper from [Start](#start) and substitute your site file and operator label as needed. Issue a separate credential for each client. The default and maximum lifetime is 30 days. The ID shown by `list` identifies the credential to rotate or revoke.

```sh
hub_compose exec hub python -m hub.cli --site /app/fixtures/generic/site.json machine-credentials issue agent-client --operator operator
hub_compose exec hub python -m hub.cli --site /app/fixtures/generic/site.json machine-credentials list
```

Set `CLIENT_ID` to the public ID from the list. Rotate and revoke are separate operations.

```sh
hub_compose exec hub python -m hub.cli --site /app/fixtures/generic/site.json machine-credentials rotate "$CLIENT_ID" --operator operator --expires-days 14
hub_compose exec hub python -m hub.cli --site /app/fixtures/generic/site.json machine-credentials revoke "$CLIENT_ID" --operator operator
```

Issue and rotate require a terminal and display the complete credential once after the change commits. Transfer it directly to the client's protected credential store or trusted header injector. Keep it out of command arguments, environment variables, logs, prompts, and deployment files. Send it in the `Authorization: Bearer <credential>` header over verified HTTPS. Rotation replaces the secret for the same public ID, and rotation and revocation take effect on the next request. Rotating a revoked public ID reactivates it with a new secret. The previous secret stays invalid. After restoring a backup, issue new credentials for clients.

Check the clock on the Docker host before you issue or rotate a credential, because the clock sets the end time. If the clock was ahead and is then set back, a credential issued or rotated on the wrong clock keeps working and ends late by the size of the error. That has no fixed limit. Until then, anyone who has a copy can read inventory and cached readings. The hub does not find or shorten these credentials. After you correct the clock, replace them:

Coordinate with other operators so only one person changes machine credentials from the first `list` through the final check. If someone else changes a credential during recovery, stop and start again with a fresh list. Have each client ready to replace its secret before you rotate its ID. The old secret stops working before you can deliver the new one.

1. Run `list` as shown above. Its times are in UTC. Skip every entry whose `revoked_at` is not `null`. Rotating a revoked credential reactivates it.
2. If you know the clock was only ahead, and you know a time when it was still right before the error began, select every remaining entry whose `issued_at` is at or after that time. Do not use a time after the correction, because that misses credentials issued early in the error. Otherwise select every remaining entry. Include expired entries. A date in the past does not prove the clock was right.
3. For each selected ID, confirm that the client should still have access. If so, run `rotate` for the approved lifetime and give the client the new secret. Otherwise run `revoke`. The old secret stops working on the next request.
4. Run `list` again. Each rotated credential must show the time you rotated it in `issued_at`, and each one you ended must have a `revoked_at` time.

This can include credentials issued on a correct clock. Rotating them also requires updating their clients. A credential issued while the clock was behind ends early, and its `issued_at` can appear to predate the error. Rotate it to give it a full lifetime.

A clock that is behind is a separate risk, for example when the host starts with an old date. While the clock reads earlier than a credential's stored end, even an expired credential works again with its current secret unless you revoked it, however long ago it expired. This can persist across restarts. Anyone with that secret can read inventory and cached readings during that time. Revoke credentials you no longer need, including expired ones.

The hub writes one sanitized access record per authorized machine request to the container log. Each record contains the public client ID, route template, and final HTTP status. While machine access is enabled, the hub suppresses ordinary HTTP access logging for both browser and machine requests. View the container log with the Compose helper.

```sh
hub_compose logs --no-log-prefix hub
```

The five GET routes are `/api/machine/v1/networking`, `/api/machine/v1/power`, `/api/machine/v1/nodes`, `/api/machine/v1/nodes/{node_id}`, and `/api/machine/v1/sources`. They return cached inventory and readings with freshness and identity status. Ports and outlets use opaque inventory component IDs across lists and links. Link endpoints contain asset references and component IDs, with no component labels. The response withholds stored binding identities and device keys, and omits all port and outlet labels, including serial numbers or addresses copied into labels by discovery.

## Certificate

On first start the hub generates a self-signed server certificate and key in `/data/tls` (`cert.pem` and `key.pem`), valid for 825 days. The certificate's subject alternative name is the host name or IP address in `PORTSNPLUGS_ORIGIN`, or `localhost` when the origin is unset. Browsers do not trust it, so each browser shows a warning until you accept a certificate exception for this site.

Accept the exception in each browser for this site only. Do not import the generated certificate into a browser or system trust store as a certificate authority. For a page browsers open without an exception, use a certificate issued for the name or address the browser uses.

The hub leaves HTTP Strict Transport Security (HSTS) off so browsers can use the per-site exception for the generated certificate. Its browser policy restricts scripts, network requests, images, and fonts to the hub's own origin and prevents other pages from framing the dashboard.

Browsers revalidate the dashboard HTML on navigation. Bundled assets with content hashes can stay cached across upgrades, and the new HTML points to new filenames when the asset content changes. An unknown page displays a 404 with a link back to the dashboard. API, sign-in, and asset errors retain their existing response formats.

To regenerate the pair, remove `/data/tls` and restart. To use a certificate issued for the access name, place `cert.pem` and `key.pem` in `/data/tls`, or set the two absolute host file paths and enable the serving override. It mounts the files read-only at `/data/tls/cert.pem` and `/data/tls/key.pem`. UID 10001 must be able to read both files. When `/data/tls` exists, the hub uses that pair and refuses to start if it cannot load it.

```sh
export PORTSNPLUGS_TLS_CERT=/srv/portsnplugs/tls/cert.pem
export PORTSNPLUGS_TLS_KEY=/srv/portsnplugs/tls/key.pem
PORTSNPLUGS_SERVING_OVERRIDE=deploy/compose.tls.yaml
```

Then define `serving_compose` as shown under [Serving command](#serving-command) and recreate the hub.

```sh
serving_compose up -d --wait --pull never hub
```

## Serving command

`serving_compose` runs Compose with every file the running hub needs. It adds the certificate override when `PORTSNPLUGS_SERVING_OVERRIDE` is set and the [SNMPv3 key](#snmpv3-key) mount when `PORTSNPLUGS_SNMPV3_KEY_DIR` is set. A site can use both. Define `hub_compose` as shown under [Start](#start) first.

```sh
serving_compose() {
    if [ -n "${PORTSNPLUGS_SNMPV3_KEY_DIR:-}" ]; then
        set -- -f deploy/compose.snmpv3.yaml "$@"
    fi
    if [ -n "${PORTSNPLUGS_SERVING_OVERRIDE:-}" ]; then
        set -- -f "$PORTSNPLUGS_SERVING_OVERRIDE" "$@"
    fi
    hub_compose "$@"
}
```

Set the same variables in every shell that starts, recreates or upgrades the hub. If one is missing, the hub starts without that mount. Keep both files out of `hub_compose`, because the backup and restore commands use it and must not mount the key.

## Back up

A backup is a full, unencrypted SQLite file. It contains inventory, audit records, accounts and password hashes, stored session records, attempt counters, and reader credentials when configured. SNMPv3 credentials in it are encrypted, and the [key](#snmpv3-key) is not in the backup. Keep the copy of the key apart from the backups. Restore clears sessions and invalidates remembered browsers. A backup can contain client addresses if the [address limit](#limit-sign-ins-by-address-optional) is or was on. The backup covers the database alone. Keep the site configuration and any custom TLS files in protected storage separately. Keep every copy out of source control. The [Settings inventory export](#move-inventory-to-an-empty-site) carries inventory and link evidence.

Create separate directories on local storage. The files are mode `0600`, and the directories are mode `0700` and owned by UID 10001. A root-only parent prevents other host accounts, including accounts using UID 10001, from reaching the files. Run the Compose examples under the account that operates the service.

```sh
sudo install -d -m 0700 -o root -g root /srv/portsnplugs-backups
sudo install -d -m 0700 -o 10001 -g 10001 /srv/portsnplugs-backups/manual /srv/portsnplugs-backups/nightly
export PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/manual
backup_compose() { hub_compose -f deploy/compose.backup.yaml "$@"; }
backup_compose run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json backup --directory /backups
```

Use the project name, database volume, and site settings of the deployment. If you use a separate shared image or site override, include it in `hub_compose` before the maintenance overrides. Adjust the site path in these commands if yours differs. Only `serving_compose` adds the certificate override and the SNMPv3 key, in the upgrade and restore steps.

The one-off runs without networking and prints the container path after the backup is durable. Find the file of the same name in the selected host directory. It snapshots the running or stopped hub and preserves the source schema.

### Nightly backup

To opt in, run this in a nightly job under the same Compose account, from the same checkout, with the same project name and shared settings. Include the `hub_compose` and `backup_compose` definitions above. Use the nightly folder for rotation and the manual folder for on-demand, pre-upgrade, and pre-restore copies. A successful nightly backup keeps the seven newest managed copies, including the new one.

```sh
export PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/nightly
backup_compose run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json backup --directory /backups --keep 7
```

## Upgrade

Earlier versions could write a stored SNMP community or BMC account to the container log when its saved row was damaged. Before upgrading, count such entries, and search any copies of the log you keep.

```sh
hub_compose logs --no-log-prefix hub | grep -cE 'validation errors? for (Bmc)?Credential'
```

Check for errors from Compose or grep before using the count. If either reports an error, resolve it and repeat the check before upgrading. A zero count means only that the available log contains no matching validation error headers. The search cannot find entries that were removed, rotated out of this log, or saved without those headers.

A positive count does not identify the affected sources. Use the timing of failed Discover or Enable requests to identify them where possible. Treat the logs as sensitive. Change each potentially exposed SNMP community or BMC password on the device, then enter the replacement in **Sources**. If you cannot narrow down the affected sources, rotate the credentials for all sources that could have been affected.

Use this procedure on the running project before every upgrade, including moves between published and locally built images. Pulling the deployed tag first can move it to a different image. The upgrade keeps a local rollback tag for the running image and backs up the volume before replacing the service or building or pulling the deployed image. Starting a newer hub can migrate the volume.

The retired `edge` tag and images already pulled from it retain their contents. If your copied Compose file still uses `edge`, use this procedure to move to `latest` once available, to a stable version, or to a [verified digest](#verify-an-image). Keep the running service and its deployed image in place until the procedure captures the rollback image and backs up the volume.

For rollback to a plain-capable version, restore the pre-upgrade backup to a fresh project and volume as in [Restore](#restore), with the retained image selected for both the restore and the recovered hub. Do not use the in-place replacement for rollback. Its backup of the stopped volume refuses a schema newer than the retained image. The restore command uses the migrations in the selected image. An older image without the plain restore command needs a separate operator-managed volume rollback.

Images built before `be169a4` refuse schema-008 data. From `be169a4` through `8cb4d10`, an Audit page containing a new account action returns HTTP 503. From the Audit history merge `7bd7779` through `78e84352`, the Audit page shows **Event unavailable** for each unknown action and still displays the supported events on the same page.

For the first upgrade from an image that lacks the plain backup command, obtain a plain-capable image published under its own immutable digest. Set `PORTSNPLUGS_FIRST_BACKUP_IMAGE` to that full repository and digest reference. The procedure pulls that separate reference and selects it through a temporary Compose file containing only the hub image setting. The backup command uses it on the original project and volume. Keep the deployed reference and service in place through the backup. On later upgrades, leave `PORTSNPLUGS_FIRST_BACKUP_IMAGE` unset to back up with the image that is actually running.

Set `UPGRADE_FROM` to `local` for a local build or `registry` to pull the image configured in Compose. Define `serving_compose` with the site's settings as shown under [Serving command](#serving-command). Replace any earlier definition you saved, because it accepts only one override and would leave out the SNMPv3 key.

```sh
UPGRADE_FROM=registry
(
set -eu
RUNNING_CONTAINER=$(serving_compose ps -q hub)
test -n "$RUNNING_CONTAINER"
RUNNING_IMAGE=$(docker inspect --format '{{.Image}}' "$RUNNING_CONTAINER")
ROLLBACK_IMAGE="portsnplugs:rollback-${RUNNING_IMAGE#sha256:}"
docker image tag "$RUNNING_IMAGE" "$ROLLBACK_IMAGE"
test "$(docker image inspect --format '{{.Id}}' "$ROLLBACK_IMAGE")" = "$RUNNING_IMAGE"
printf 'Rollback image %s (%s)\n' "$ROLLBACK_IMAGE" "$RUNNING_IMAGE"
BACKUP_IMAGE="$ROLLBACK_IMAGE"
if [ -n "${PORTSNPLUGS_FIRST_BACKUP_IMAGE:-}" ]; then
    printf '%s\n' "$PORTSNPLUGS_FIRST_BACKUP_IMAGE" | grep -Eq '^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$'
    docker pull "$PORTSNPLUGS_FIRST_BACKUP_IMAGE"
    BACKUP_IMAGE="$PORTSNPLUGS_FIRST_BACKUP_IMAGE"
fi
BACKUP_OVERRIDE=$(mktemp)
trap 'rm -f "$BACKUP_OVERRIDE"' EXIT
printf 'services:\n  hub:\n    image: "%s"\n' "$BACKUP_IMAGE" > "$BACKUP_OVERRIDE"
export PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/manual
backup_compose -f "$BACKUP_OVERRIDE" run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json backup --directory /backups
case "$UPGRADE_FROM" in
    registry) serving_compose pull hub ;;
    local) docker build --build-arg "VCS_REF=$(git rev-parse HEAD)" --file deploy/Dockerfile --tag "$(hub_compose config --images)" . ;;
    *) exit 2 ;;
esac
serving_compose up -d --wait --pull never hub
)
```

## Restore

Select the backup file by its absolute host path. Generic installs share the same site ID and profile, so confirm the path identifies the intended source. Restore to a fresh Compose project and volume by default. Use the same site settings as the source. If the source still runs on this machine, configure a different host port and update the HTTPS origin for the recovered service before starting it.

Use the image and site configuration selected by `hub_compose`. Define `serving_compose` as shown under [Serving command](#serving-command) for the final start. If you use a custom certificate or SNMPv3, set their variables before starting the recovered hub. The restore command itself never mounts the SNMPv3 key.

```sh
(
set -eu
PROJECT=portsnplugs-restored
export PORTSNPLUGS_RESTORE_FILE=/srv/portsnplugs-backups/manual/portsnplugs-selected.db
hub_compose -f deploy/compose.restore.yaml run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json restore --artifact /restore/backup.db --operator recovery
serving_compose up -d --wait --pull never hub
)
```

To replace a database in place, use the original project. Stop every process that can write to that volume, including other maintenance processes and older hub images. Verify they have stopped. The following sequence verifies that the hub is stopped, makes a backup of that same stopped volume in the manual folder, and proceeds only if it succeeds. Keep the recovery file you selected separate from this new backup.

```sh
(
set -eu
serving_compose stop hub
RUNNING_CONTAINER=$(serving_compose ps -q --status running hub)
test -z "$RUNNING_CONTAINER"
export PORTSNPLUGS_BACKUP_DIR=/srv/portsnplugs-backups/manual
backup_compose run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json backup --directory /backups
export PORTSNPLUGS_RESTORE_FILE=/srv/portsnplugs-backups/manual/portsnplugs-selected.db
hub_compose -f deploy/compose.restore.yaml run --rm --no-deps -T --pull never hub python -m hub.cli --site /app/fixtures/generic/site.json restore --artifact /restore/backup.db --operator recovery --replace
serving_compose up -d --wait --pull never hub
)
```

Replace the example filename with the actual backup basename in either procedure. Restore refuses a busy volume or a volume with SQLite sidecars or interrupted staging. A backup or current hub startup waits while restore holds the volume lock. Restore preserves account passwords, roles, enabled state, and attempt counters from the selected backup, including the current personal password-check window. A backup made before username groups existed restores with every group's allowance unused. It also preserves stored reader settings and credentials. Every SNMPv3 source stays paused after a restore, as described under [After a restore](#after-a-restore). Restore clears sessions and every browser's remembered sign-in status. Sign in again with the password in effect when the backup was taken. Restore keeps the target's own TLS files and records the operation in Audit.

## Local build

For an empty volume, define `hub_compose` as shown under Start, then build the configured image from a checkout and start it without pulling.

```sh
docker build --build-arg "VCS_REF=$(git rev-parse HEAD)" --file deploy/Dockerfile --tag "$(hub_compose config --images)" .
hub_compose up -d --wait --pull never
```

For an existing volume, use [Upgrade](#upgrade) to switch in either direction between local and published images.

## Offer the Corresponding Source

For a publicly reachable deployment, make the complete Corresponding Source for the running build available to users at no charge through the About region's **Source code** link. Include any modifications and the preferred source and scripts needed to generate, install, run, and modify the covered build. The About region is also visible on setup and sign-in. See sections 1, 6(d), and 13 of the [GNU Affero General Public License](../LICENSE).

Official releases display their stable version tag and link to the immutable upstream build commit. A clean build using `VCS_REF` as above displays the first 12 characters of that revision and links to the full commit. A build without version or revision metadata displays **Development build**. Its default **Upstream source** link identifies the project home. That home page and an upstream commit that omits your modifications are insufficient source offers for a modified build. Publish the complete source for a dirty build or unpublished revision before making it publicly reachable.

For a fork or an offer hosted elsewhere, add `--build-arg "SOURCE_URL=https://source.example.test/portsnplugs/build-42"` to the [local build](#local-build) command, substituting your public HTTPS URL without credentials. `SOURCE_URL`, `VCS_REF`, and the release tag input `APP_VERSION` are build inputs. Rebuild the image to change the offer. Compose environment variables, profile selection, image aliases, and volume restores leave the embedded values intact.

The [release source index](RELEASE-SOURCE.md) records the checked source of each published image digest, including its Debian packages, Python runtime, dependencies and browser code.

## Not yet documented

Seed from a file and live-site snapshot import commands are not yet documented for this install.

## Packaged sites

The test suite runs these synthetic sites. See [Engineering checks](ENGINEERING.md).

| Fixture | Site | Inventory and wiring |
| --- | --- | --- |
| `dual` | Dual Feed Demo (`demo-dual`) | Synthetic dual-feed node, inventory-only node, switch, PDUs, UPS, and packaged observations |
| `minimal` | Workshop Demo (`demo`) | One switch, one PDU, single-PSU workstation, verified demo links, and an unmapped outlet. No UPS or metrics backend. |
| `training` | Training Inventory (`training-inventory`) | Three switches, three PDUs, one UPS, and five nodes. The inventory has no wiring or bound readers. |

See the [fixture provenance](../fixtures/README.md).

## Source qualification

All packaged payload bytes are synthetic. The switch exercises captured-snapshot semantics with fixture data. Qualification of a live adapter requires the operator's separate commissioning checks.

| Source | Synthetic fixture | Captured snapshot | Live qualification |
| --- | --- | --- | --- |
| Switch | Synthetic Dell OS9 tables served by isolated net-snmp agents over SNMP v2c and SNMPv3 | Manual switch snapshot import exercised with synthetic data | Pending commissioning on the operator's switch, including bridge identity, read-only permissions, forwarding tables, and VLAN port attribution |
| PDU | Synthetic Sentry3 and Sentry4 SNMP walks | No device capture | Pending commissioning on the operator's PDU. The packaged suite uses isolated net-snmp agents. |
| UPS | Synthetic state, charge, load, and runtime | No device capture | Pending separate commissioning with NUT. The sequence exercises synthetic NUT servers. |
| Metrics | Synthetic host metrics response | No device capture | Pending separate commissioning |
| BMC | Synthetic Redfish HTTPS responses and an isolated suite-17 IPMI 2.0 peer | No device capture | Pending separate commissioning for the operator's BMCs |

## Removed staff profile

The staff Unix socket and SSH-forward profile is removed. It has no upgrade path; start a new install with this guide.
