# Engineering checks

Ports and Plugs supports packaged fixture transports and transport-free live sites, with named accounts on a local volume. The locked toolchains require Python 3.13, Node 22 or later, and npm. The maintainer sequence also requires Docker with Compose 2.24.4 or later and installs the locked Chromium and Firefox browser builds.

Use `scripts/check` for the same locked installs, file size check, lint, type checks, generated API comparison, Bash statement check, and hub tests as the maintainer sequence. The portable pull request workflow invokes that runner. See the [contributor guide](../CONTRIBUTING.md) for source prerequisites and when to run the maintainer sequence on contributions.

Run the worker checks and merge gate as Switchboard commit and merge jobs with the commands in the [project block](../AGENTS.md). The gate is always the full sequence, on the merge tree of one pull request or of a train of two to four. Use a single token for the job purpose, such as `issue-2-portable-checks`. The run verifies there are no gitlinks in its clean checkout before building. The project block also says when a `local` job is still used. Give each `local` job that runs the sequence a fresh absolute `--run` directory.

The full sequence checks dependency advisories, installs the Python and web lockfiles, builds the image, checks its pinned build inputs and replays the publish workflow's promotion step against a local registry, extracts its assets for the browser harness, checks committed file sizes, checks hub and web lint and types, and checks generated API types. It then runs the hub tests, Chromium UI tests, the excluded control browser and packaged isolation cases, staged demo upgrade and startup cases, the generic HTTPS container cases, the packaged Firefox setup and sign-in smoke case, the shipped-file deploy case on host port 8443, the authenticated demo browser check, packaged recovery, the Compose inventory export and seed round trip, the packaged live snapshot check, the readers cases against Debian's NUT and net-snmp servers, the staged portability cases, and the deployment guide smoke checks. The migration and staged upgrade tests load legacy volumes from `fixtures/compat/`. The summary records the exact revision, tree, time, exit codes, and each suite's final count. Compare the first line with the revision and tree recorded at submission.

Before approving a migration that adds a SQLite trigger or constraint, check production writes, compatibility fixture SQL, and test setup SQL against the proposed schema. If test setup needs to change, preserve the behavioral assertions it enables.

When stopping another process, signal only a child you started and have not yet reaped, or that child's process group while the child remains unreaped. Apply this rule in tests too. A saved process number, a process listing or a working directory alone cannot establish ownership. Signal zero can check for absence but cannot establish ownership. State which processes cleanup cannot reach.

## Sequence run layout

- **Run directory.** Pass a fresh absolute path with `scripts/sequence --run <directory>`. When the worker provides `RUN_QUEUE_OUT` and the invocation omits `--run`, the default is `$RUN_QUEUE_OUT/sequence`. The sequence rejects relative paths and uses `mkdir` to create the directory, so the parent must exist and the run directory must be new.
- **Queue shim.** The sequence uses the executable absolute `RUN_QUEUE_BIN` supplied by the worker for its job membership check, plan, and steps. On macOS, an unset variable selects the existing agent-workflow wrapper in the user's checkout.
- **Run root.** Each step writes `<step>.log` for output and `<step>.time` for `time -p` timing directly under the run root. Steps can also place artifact files and directories there, such as `browser/`, `osv/`, `image-inputs/`, `base-image-*/`, `container-*/`, `portability-*/`, `published-sources/`, `readers*/`, `image-id`, `api.generated.ts`, and `schema.json`. The sequence uses one run directory without nested sequence runs.
- **Registered-job work directory.** When the run uses the worker's default layout, the venv, downloaded browsers, pytest working files, downloaded scanner and parser, synthetic release-check working files, Go caches, downloaded component sources, and temporary image archives live in a private work directory beside `out/`. Logs, timings, reports, and the summary stay under `out/sequence/`. The wrapper removes that work directory on normal exit and catchable termination.
- **Summary header.** Before any step, `summary.txt` starts with `revision <commit> tree <tree>` for the checkout the run builds. The second line is `load <uptime output>`.
- **First steps.** The full sequence and every `--case` start with `checkout`. A run that reaches its first step records a `checkout exit=… wall=…` row in `summary.txt` and writes regular `checkout.log` and `checkout.time` files at the run root. Selections that use host Python run `host-python` next and require CPython 3.13. The step tries `python3.13` on the job's `PATH` first, then `python3`. It records the chosen absolute path and version or stops the run before installs, Docker or case work. Both command names use the chosen interpreter for the rest of the sequence, including when creating the run's virtual environment.
- **Step rows.** Each step appends `<step> exit=<rc> wall=<s>s last=<last line of the log>` to `summary.txt`, followed by its timing lines.
- **Completion.** The `EXIT` trap appends exactly two final lines to `summary.txt`, first `steps: <completed>/<total> completed`, then `result: ok` or `result: failed`. A run is finished when the summary ends with a `result:` line. It passed only when the result is `ok` and the completed count equals the total. A run killed before the trap executes, such as by `SIGKILL` or host loss, has no `result:` line and is unfinished.
- **Deployment cleanup.** The sequence sweeps the deploy case's Compose project on exit once dispatch enters the `deploy` phase, including partial startup before the case records `deploy-started`. It checks port 8443 after the deploy case reaches that marker.
- **Stage receipts.** The workflow's `scripts/lead-stage` writes a separate receipt directory for job results. It holds `<job id>.json`, `<job id>.json.err`, and its own `summary.txt`. The receipt summary starts with the workflow checkout's revision and tree, records a successful job as `job <id> passed exit 0`, and ends with `stage result <rc> members <n>`. The receipt has no sequence step logs or `steps:` and `result:` lines.

The synthetic control browser and packaged isolation steps write to `control-browser/`, `control-baseline/`, and `control-stock-*` under the run root. The synthetic browser build uses `control-static/`. `control-browser` needs the browser build from `control-browser-build`, the Chromium installed by `browser-install`, and `openssl` on the host for its loopback certificate. `control-containment` needs the staged image, that Chromium, and Docker with Compose.

Update this section in the same pull request whenever `scripts/sequence` changes these conventions.

When a change adds a sequence step, state in this guide any file, variable or service the step needs beyond the locked installs. If the step runs counted cases, add it to `CASE_PHASES` in `scripts/sequence_evidence.py` so that readback refuses a log with no passing count. Before submitting a merge gate, compare the `full` row of `scripts/sequence --list-cases` in the merge checkout with the one on `origin/master`, and supply what each added step needs.

## Worker selection

The Worker run entry in the [project block](../AGENTS.md) gives the rule, the cases for each kind of change and the steps left to the merge gate. Its first two rows follow what the tests cover:

- `docs-smoke` reads the deployment, engineering and contributor guides, and no sequence step reads `AGENTS.md`. `README.md` is outside that row because the image build also checks its license grant.
- Hub test files import helpers from each other, so a changed test file runs the whole hub suite through `portable-checks`. Shared helpers such as `hub/tests/browser.py`, `hub/tests/support.py` and `hub/tests/sim/` are outside that row because the Chromium or Docker steps also use them.

For any other change, add to `portable-checks` the cases below that run what changed. [Focused checks](#focused-checks) describes each one.

| Changed | Packaged and browser cases |
| --- | --- |
| `web/src` and `web/e2e` | The `browser-*` cases for the screens that changed. Several browser specs open each page and no focused case runs the whole Chromium suite, so the gate covers the rest. |
| Hub runtime code | The `browser-*` cases for the screens that show the change, and the packaged case for its area: `container-*` for serving, setup and sign-in, `readers-*` for readers, `backup-compose` for backup and restore, `export-compose` for export, `live-snapshot` for the live profile, and `machine-lifecycle` or `machine-serving` for machine access |
| `deploy/compose*.yaml` | `deploy` and the `container-*` cases, `backup-compose` for the maintenance overrides, `readers-switch-v3` for the SNMPv3 key override, and `docs-smoke`, which runs the guide's commands with these files |
| `deploy/Dockerfile`, dependency locks, base image and Debian pins, notices | `image-metadata`, `image-inputs`, `dependency-licenses` and `dependency-advisories`, `image-inputs-reproduce` for a changed image input, and `published-sources` when a shipped component changes |
| `scripts/check_published_source.py` and the source manifests | `published-sources` |
| `scripts/check_release_source.py` and `docs/RELEASE-SOURCE.md` | `published-source-policy` |
| `.github/workflows/release-image.yml` | `image-workflow` and `image-promotion` |
| Release check code, policy or cases | `release-check` |
| Database migrations and the sample sites in `fixtures/` | `demo-runtime`, `profile-demo` and the `portability-*` cases |
| Synthetic operator controls | `control-tests` and `control-containment` |
| `README.md` | `docs-smoke` and `image-metadata` |
| A packaged test, its helpers or its Compose file under `deploy/tests/` | Each case that runs it |

Update both tables in the same pull request as any change to the cases or coverage they rely on.

## Worker capabilities and job evidence

The serving image builds explicitly for `linux/arm64`. The full sequence checks that image at its serving UID, exports and checks both platform license reports, builds the final `linux/amd64` image and runs the same notice checks on it, and builds and executes the uncached `linux/amd64` runtime stage. The worker's Docker Engine and Buildx builder need those build and execution capabilities. Image promotion also needs Docker API 1.48 or later and a saved image with the OCI index and blobs used by the registry replay. The Playwright phases install and launch the locked Chromium headless shell and Firefox. The worker also needs host port 8443 free for the synthetic deployment.

Use `scripts/sequence --list-cases` to obtain the full plan and focused case list for task review. Its columns are case name, ordered phases, and required capabilities. The full sequence uses the `full` row. The other rows correspond to `--case` values and include their prerequisite phases.

When changing worker prerequisites or probe coverage, trace the selected sequence phases into their nested runners and cases. Distinguish commands run on the worker host from commands run inside containers.

The read-only `.switchboard/probe` reports observations in `out/probe/capabilities.tsv` as a Switchboard `probe` job. It checks the host platform, job toolchain, host `shasum`, Docker and builder facts, browser prerequisites, and the current port listener state. It reports the locked Chromium headless shell and Firefox versions and build revisions from `web/playwright-browsers.tsv`. The web dependency phase compares those pins with the package's browser manifest after the locked npm install. The `gitleaks-archive` row covers the cached scanner archive that `release-check` needs. It is `available` when the file matches the pinned SHA-256, `missing` when there is no file, `incompatible` when the digest is wrong, and `unverified` when the probe has no Python 3.13 or cannot read the file. The probe never downloads it. The probe runs `go version` without `HOME` and `XDG_CONFIG_HOME`, because Go otherwise writes usage files under the user's configuration directory and has no environment variable that turns this off. Go skips its default per-user settings file, but an explicit `GOENV` path can still affect the `go` row. Use the probe results to select candidates for the full jobs. Actual builds and execution establish platform support, browser launches and use of the port.

Retrieve a commit or merge job's `job.json` and `out/sequence/` with `run-queue artifacts`. Run `python3.13 scripts/sequence_evidence.py` with the job and sequence paths and the expected revision and tree from the project block's Accepting a result entry. For a merge job include the submitted base and merge inputs. Use the `--case` value for a focused job. The verifier checks the successful job, exact sequence identity, ordered phase evidence, and required reports. For a `local` job, provide the saved `run-queue result` receipt with `--local-result` and the local sequence directory with `--run`. To measure the default layout locally, provide the complete output root with `--out`. Switchboard caps that tree at 1 GiB of regular files and 100 MiB compressed.

## Browser suite cleanup

`hub/tests/browser.py` runs the Chromium suite in its own session and process group. The synthetic control browser runner, `hub/tests/operator_controls/browser.py`, uses the same launch and cleanup with a 110-second suite limit. After the suite's time limit, a signal to the runner, or the launcher's own exit, every process in that group is gone, or the last line says some may still be running and the run exits nonzero. Chromium has its own group and normally exits with Playwright, so a frozen Chromium may be left running. A job's stop signals reach only the runner on the Mac worker and in a direct run, so the suite is also left running when the runner is frozen, gets SIGKILL, or reaches the sequence step's own limit.

The runner watches the launcher with `WNOWAIT`, which leaves it unreaped and reserves its group number until the last real signal is sent. In `hub/tests/test_browser_runner.py`, each fake suite process holds a connection to the test. End of file on it shows the process is gone, and closing it makes the process exit, so no case signals a recorded process ID.

## Focused checks

Use `--case` for a focused run with the same cleanliness rules. The sequence builds and installs the prerequisites of its selected case.

- Check source dependencies, web lint and types, and the generated API with `source-check`, `web-checks`, and `api-contract`.
- Check host Python selection and early failure with `sequence-python`. The controls run the actual sequence with an isolated `PATH`, synthetic step dispatcher and Docker double.
- Check worker routing, the probe, evidence validation, and both archive limits with `sequence-validation`.
- Use `portable-checks` to run all the portable source phases through the sequence, with the checkout check and locked installs.
- Run the hub workspace's lint or type checks with `hub-lint` or `hub-types`.
- Use `file-sizes` to find files over the release check's size limit before they merge. It runs the release check's own history and gap code on `HEAD`'s full history, and refuses a shallow clone. The release check adds up to 76 bytes to each file before it compares the size, so a file slightly under the limit can be refused. Each commit that adds or restores a large file needs its own `oversize` gap row. An npm lockfile without a row passes with a reminder. Run the check before the first push. A release reads every branch and pull request on GitHub, so a large version that was pushed needs an owner-accepted row even if a later commit shrinks the file. The check reads the release check's `unresolved-gap` lines. It fails when their number or field count is unexpected, but a format change that keeps both can still hide an oversized file. Run `hub/tests/test_file_sizes.py` whenever that report format changes.
- Use `bash-statements` to check Bash source with the pinned parser and its fixture controls. The check discovers regular Git files with an absolute Bash shebang, `/usr/bin/env bash`, or `/usr/bin/env -S bash`, including nonignored untracked files in a working-tree run. Handle each `[[ ]]` or `(( ))` status explicitly in a condition, an AND or OR list that consumes it, or as the direct final statement of a function. The check excludes POSIX shell files, symlinks, gitlinks, comments, heredoc bodies, quoted scripts and runtime-generated code. POSIX `test` and `[ ]`, arithmetic expansions, and arithmetic `for` headers are outside its rule. It requires curl and HTTPS access to GitHub release assets.
- Claim the Docker resource for `container-setup-firefox`, which installs the locked Firefox build and verifies first-account setup, sign-in, and session restoration after reloading the packaged HTTPS site.
- Run `release-check` with a cached, pinned Gitleaks archive. It checks synthetic Git histories, both scan passes, owner term dispositions, receipts, and the documented push block.
- Check the Python runtime and development lockfiles and the npm lockfile against live OSV with `dependency-advisories`. Run the offline policy tests with `dependency-advisories-policy`.
- Check the GitHub Actions image workflow with `image-workflow`. It parses the workflow and replays its steps against a synthetic registry, attestation store and verifier, from staging by digest through attestation, verification and promotion. Claim the Docker resource for `image-metadata`, which builds the staged image and inspects its OCI revision, source, and license labels. Every sequence selection that builds the image checks those labels.
- Claim Docker resources for `dependency-licenses`. It builds the final ARM64 and AMD64 images and checks the installed notices and project license as each image's serving user. It compares each image's Debian, CPython and pip notices and its ordered layers with the committed base-image inventory, and compares the exported ARM64 and AMD64 reports with the committed audit. The full sequence runs these checks too. Run the offline policy tests with `dependency-license-policy`.
- Check the source manifests, the resolver, the release source check and the digest records offline with `published-source-policy`. The full hub suite runs the same two files.
- Generate the source manifests with `published-sources`, as [Refresh the source manifests](#refresh-the-source-manifests) describes. It downloads roughly 1 GB from the public registries, so only this case runs it.
- Check the runtime policy probe with `runtime-policy`. It runs the probe's host mode against a synthetic container and requires a named failure, and no success line, for a missing, ambiguous or malformed serving-process result and for each invalid `/tmp` size, mode or mount flag, and for a writable SNMPv3 key mount.
- Claim the Docker resource for `image-inputs`, which checks the pinned base digests, the frozen Debian sources and package pins, and the hashed runtime lock offline, compares the staged image's installed versions with the pins, builds the runtime stage for `linux/amd64` without cache, and requires build refusals for an unavailable base digest, a nonexistent Debian version, a mismatched wheel hash and a lock without hashes. Claim it for `image-promotion`, which runs the workflow's promotion step against a registry on an ephemeral loopback port and requires a digest mismatch without `--prefer-index=false`. Both need Docker Hub, `snapshot.debian.org` and PyPI.
- Run `image-inputs-reproduce` as a focused job on a pushed head that changes image inputs. It runs `scripts/image-inputs check`, which re-derives the base platform manifests, the Debian transaction on both architectures and the hashed lock from the recorded digests and snapshot date, and fails on any difference. It stays out of the full sequence because it depends on those services' current content.
- Check seed, reads and refresh with `seed-atomic`, `read-navigation`, `refresh-attribution`, `refresh-metric-identity`, `refresh-identity-history`, `refresh-age`, `refresh-clock-rollback`, `refresh-loss`, `refresh-generation`, `refresh-storage`, `demo-guard`, `demo-settings`, and `demo-volume-switch`.
- Check dashboard observations with `dashboard-control-reads` and `browser-control-reads`. The hub case exercises strict v1 fixture and snapshot inputs, mapped live port and outlet states from injected synthetic readers, and the machine API field allowlists. The browser case checks observation times and quality beside administrative and outlet states on Networking, Power, and linked Node detail. It covers pending and failed reloads with retained values, including unavailable states with a dated source sample.
- Check reader sources with `reader-config`, `reader-schedule`, `reader-identity`, `reader-bounds`, `reader-egress`, `reader-discovery`, `reader-restore`, and `reader-site-file`, and the NUT reader with `nut-read`, `nut-commands`, and `nut-malformed`. These cases run the hub's NUT simulator (`hub/tests/sim/nut.py`) on loopback ephemeral ports and drive the scheduler with a test clock. `nut-commands` runs the whole NUT file and fails unless its simulators received only the lines `LIST VAR <configured UPS name>` and `LOGOUT`, in that order for a completed exchange. Check the upgrade from a v4 fixture volume with `schema-upgrade-reader`. Claim the Docker resource for `readers-nut`, which builds a Debian `nut-server` test image serving `fixtures/nut/synthetic.dev` through `dummy-ups` with no `upsd.users` entry, then adds, discovers and enables a UPS source by name in the staged image on an internal Compose network with no published hub port. It needs a Debian package mirror to build that image. `reader-discovery` also checks that an unreadable community or BMC credential reports `credential_unavailable`, sends nothing, keeps its stored bytes and stays out of replies, logs and the audit record.
- Check the hub with `p2-hub`, `auth-reads`, `auth-boundary`, `auth-limit`, `auth-audit-bound`, `auth-availability`, `auth-known-browser`, `auth-known-browser-restart`, `auth-epochs`, `auth-reset-race`, `edit-permissions`, `read-thread`, `edit-demotion`, `edit-revision`, `edit-audit`, `edit-retirement`, `edit-seed`, `binding-suspension`, and `schema-upgrade`.
- Check the mounted synthetic operator-control contract with `control-authority`, `control-handoff`, `control-recovery`, and `control-observations`. These cases use independent in-process peer and custody fixtures, a disposable extension schema, and the stock application and audit storage. The extension snapshots are test inputs only. `control-browser` builds a separate entry and exercises cross-document observation and outcome handling on a disposable loopback HTTPS server. Claim the Docker resource for `control-containment`, which checks the packaged application and web artifacts, including signed-in reads and route refusals. Claim Docker for the focused `control-baseline` comparison of stock artifacts against the pinned implementation base for issue #78. The full sequence uses the ongoing isolation check with the stock contract from its own revision. In both packaged profiles that check also compares the initialized database catalog with the shipped migrations and inspects every served file. It does not detect a control route added under another prefix. `control-tests` runs the mounted and browser checks together. Hardware, production control commissioning, and live qualification are outside these checks.
- Check the readiness route with `readiness-hub`. Claim the Docker resource for `container-readiness`, which checks the staged health command and HTTPS readiness on a disposable volume before invalidation, after invalidation, and after repair.
- Check browser response headers, shell validators, asset caching, and document 404s with `browser-http-hub`. Claim the Docker resource for `container-browser-http` and `container-browser-upgrade`. The HTTP case checks the packaged HTTPS responses, opens every screen with synthetic data, exercises dialogs and inventory preview, and verifies Chromium refuses to frame the shell. It checks the packaged version, source offer, and keyboard focus on setup, sign-in, and editor routes. `profile-demo` also checks the source offer on a narrow viewer's node detail. The upgrade case preserves the origin and volume while replacing the container with a second Vite build. Chromium trusts the case certificate by its public key, revalidates a warm shell, and displays the replacement version and source offer on ordinary navigation. An independent HTTPS client checks the old validator against both builds. `container-setup` also checks the enforcing policy through web setup and sign-in. `browser-signin` verifies the development fallback from a source-only build. `container-mode` verifies that the synthetic build's stable tag and source override are in the hashed web entry.
- The `reader-schedule` cases also cover shared polling and commissioning admission across binding generations, transport cleanup, stale results, the Enable write limit, readiness isolation and shutdown drain.
- Check the Sentry reader with `pdu-read`, `snmp-client`, `reader-mapping`, `reader-secrets`, and `reader-discovery`. `schema-upgrade-reader` covers upgrades from v4 and v6. Claim the Docker resource for `readers-pdu`, which commissions both Sentry generations against Debian net-snmp agents on an internal Compose network, checks the unsupported agent, and compares an independent client's walk of the simulator with the fixture. The test image build needs a Debian package mirror.
- Check the Dell OS9 switch reader with `switch-read` and `switch-same-sample`. The wire tests cover bridge identity, Ethernet port discovery, forwarding tables, VLAN attribution, and row limits. The sample check compares stored samples from one synthetic switch through the live reader and the offline snapshot import. Claim the Docker resource for `readers-switch`, which commissions an isolated Debian net-snmp switch and links a discovered port to a new node through the staged image's authenticated API. The test image build needs a Debian package mirror.
- Check the SNMPv3 client with `snmpv3-client`. It runs `hub/readers/usm.py` against known answers from RFC 3414 and Net-SNMP and against the synthetic peer in `hub/tests/sim/usm.py`, which has its own keys and codec. The cases cover untrusted and unmatched replies, time Reports, the engine time window, salts, limits, cancellation and the read-only check. Expired waits use a loop clock that moves only when no datagram is waiting. Claim the Docker resource for `readers-snmpv3`, which reads three isolated Debian net-snmp agents that share an engine ID and report boot counts 7, 8 and 3. The staged image's client must match a v2c read, time out on each wrong passphrase, accept the higher boot count, report `engine_time` for the lower one and read that agent from a new process. The client keeps one time record per engine ID for the life of the hub process, and only a signed reply matched to its request changes it. The test image build needs a Debian package mirror.
- Check SNMPv3 switch sources with `snmpv3-source`. A stored credential holds a username and two derived keys, encrypted with AES-256-GCM under a key file that a live site reads once at startup. The encryption binds the site, source and engine ID. The cases search replies, logs, the database and its write-ahead log, a backup and an export for the synthetic secrets, with a stored v2c community as the control. They also cover the key file rules, one credential type per adapter, unreadable rows, the restore pause, nonces and the engine time record. Every case uses its own temporary key directory. The API reports `credential_available` only for sources whose credential needs the key file and gives null for the others. Claim the Docker resource for `readers-switch-v3`, which commissions a net-snmp switch with `deploy/compose.snmpv3.yaml` in the staged image and restarts the hub without the key and then with it. It then checks a backup, restores it to a fresh volume and enables the paused source. The test agent logs the source address of each request, so the case checks that no read was sent while the key was missing or the source was paused. The test image build needs a Debian package mirror.
- Check BMC source storage and credential handling with `bmc-schema`, `bmc-config` and `bmc-secrets`. `backup-credentials` and `reader-restore` exercise preservation of both protocol pairs and dispatch eligibility through the protected SQLite backup and restore. Use `redfish-trust`, `redfish-commands`, `redfish-read` and `bmc-node` for pinning, read-only HTTPS, identity and node projection. `browser-bmc` exercises certificate confirmation, retained readings with their mismatch marks and IPMI chassis health. Claim the Docker resource for `readers-redfish`, which enrolls a synthetic Redfish source in the staged image, checks the authenticated viewer observation and records traffic on an internal Compose network.
- Use `ipmi-commands`, `ipmi-session`, `ipmi-bounds`, and `ipmi-read` for the fixed device exchange, suite and role checks, input limits, identity authentication and chassis status. The focused `ipmi-qualification` case builds the pinned independent go-ipmi peer with Go 1.24 or later and checks one complete User/suite-17 read on loopback. Use `bmc-detect` for Auto selection and protocol continuity, and `bmc-generation` for edits or deletions during an IPMI read. Claim the Docker resource for `readers-bmc`, which commissions Redfish-only, IPMI-only and dual synthetic peers on the internal Compose network. It checks fresh viewer samples and the independent peer's decoded negotiation and application events.
- Check first-account web setup with `setup-first`, `setup-code`, `setup-closed`, `setup-occupied`, `setup-race`, `setup-rotate`, and `setup-site`.
- Check account management with `accounts-hub` for the mounted API, CLI overlap, session and password rules, and a plain backup and restore. Use `browser-accounts` for editor management, personal account controls, reset delivery, and the last-editor refusal in Chromium.
- Check the address policy with `origin-any`, `origin-exact`, and `origin-mutation`. Check the HTTPS launcher with `serve-tls`, `serve-origin`, `serve-init`, `serve-interrupted`, and `serve-existing`, and the packaged generic site with `generic-site`.
- Check machine credential authorization, cached projection and disclosure after simulated device discovery with `machine-auth`, `machine-cache`, and `machine-cache-disclosure`. Claim the Docker resource for `machine-lifecycle` and `machine-serving`, which also verify terminal-only credential delivery and hostname and certificate verification against the staged image.
- Check the legacy database inputs and paths with `compat-fixtures`, `schema-rollback`, `audit-legacy`, and `restore-legacy`.
- Run Chromium cases with `browser-navigation`, `browser-loss`, `browser-edit`, `browser-stale`, `browser-focus`, and `browser-narrow`. Use `browser-theme-image` to check the sign-in theme in the staged image. For stale-update coverage, have two signed-in editors change different fields on the same item. After the first editor refreshes and resubmits the stale draft, verify both changes in the stored item. Exercise overlapping edits with a separate assertion that the stale draft requires explicit confirmation. A stale create can exercise the ETag rejection and retry.
- Check the Sources page with `browser-readers`. It exercises reader commissioning, viewer and fixture behavior, stale reader-source drafts, and write-only SNMP community entry in Chromium. The SNMPv3 cases commission a switch from the form, remove the key file, restore a backup and enable the paused source. They also check that a passphrase never leaves its own dialog and that each save sends the credential as omitted, null or a full replacement. The switch case confirms the bridge MAC address and checks observed port data through the authenticated Networking API. The live cases run the hub and device simulators on separate loopback ephemeral ports. Outside Linux, the browser restore fixture bypasses the local mount check only during backup and restore. The Compose recovery case exercises the Linux check.
- Claim the Docker resource for the staged image and Compose cases `demo-runtime` and `profile-demo`. Claim it for the generic container cases `container-start`, `container-tls`, `container-address`, `container-mode`, `container-setup`, and `container-sign-in-limit`, which start `deploy/compose.yaml` with `deploy/tests/compose.test.yaml` on a fresh volume, check the generated certificate's end-entity server profile, the generated and mounted certificates, both address modes and a fixed origin's refusal of loopback and other Hosts, build the image from a context whose generic site file has mode `0600`, and run web setup in Chromium with the newest setup code from the container log. `container-sign-in-limit` checks the per-address limit over HTTPS from two containers on the hub's network, one of which is the trusted proxy. `container-setup` passes setup codes only on standard input, writes every hub log through `redact_codes`, and scans its artifacts and step log for the codes with `deploy/tests/scan-codes.py`. For a startup refusal case, use the packaged health check as a positive control. Within a case bound, observe either the expected process exit or unexpected readiness and fail on a timeout. Use the shared test cleanup to verify removal of the case's labeled containers, volumes, and networks and the sequence's staged image tag on success and failure.
- Claim the Docker resource for `deploy`, which starts `deploy/compose.yaml` as shipped with only the image replaced, on host port 8443, and completes web setup and sign-in in Chromium with a per-context certificate exception. It holds host port 8443 on every interface and cannot run beside another use of that port. The sequence removes any resource left in its Compose project and fails the run when it finds one; a hard kill of the sequence or an unavailable Docker daemon can still leave one for an operator to remove.
- Check SQLite backup and restore with `recovery-hub`, or select `backup-plain`, `backup-credentials`, `backup-schema`, `backup-rotation`, `backup-lock`, `backup-sync`, `restore-occupancy`, `recovery-reset`, `restore-schema`, `restore-wal`, `restore-volume-lock`, `restore-backup-lock`, or `restore-plain`. Check that a restore revokes remembered browsers with `auth-known-browser-restore`, and the migration of schema 7 sign-in attempts with `auth-attempt-migration`. Claim the Docker resource for `backup-compose`, which exercises the maintenance overrides, fresh and stopped-volume restore, and HTTPS sign-in after recovery.
- Check the editor audit API with `audit-hub`, `audit-access`, `audit-action`, or `audit-links`, and the Audit page with `browser-audit`. Check the sign-in page's refusal messages with `browser-signin`.
- Check inventory export with `inventory-export`. Claim the Docker resource for `export-compose`, which runs the fixture CLI's export and seed commands on two staged-image fixture volumes.
- Check site metadata, import limits, audit atomicity and the two export formats with `site-settings`, `site-import`, and `inventory-export`. `browser-settings` exercises site details and confirmation with a CLI-produced file. `container-start` qualifies the guide's web inventory export commands against the staged image.
- Check the redacted inventory validation responses with `inventory-validation`. Use `browser-inventory-feedback` to exercise editor row actions, focus after a row moves, save announcements, feedback on matching fields, and session expiry during inventory requests. The existing `browser-settings` and `browser-readers` cases also check expiry during inventory import and the reader asset picker.
- Check dashboard table names, screen titles, keyboard navigation to main content, and observation quality and times with `browser-readability`.
- Check the live profile with `live-profile`, `live-commission`, `live-drift-refusal`, `live-audit-failure`, `live-import`, `live-import-guard`, `live-read`, `live-read-guard`, `live-retire`, `live-transition`, `live-restore`, `live-no-refresh`, `live-audit`, and `live-public-data`. `live-no-refresh` checks that a live site with no enabled reader source dispatches no read. Check migration from a v3 fixture volume with `schema-upgrade-v3`. Claim the Docker resource for `live-snapshot`, which runs the staged-image CLI and authenticated API on an isolated volume.
- Claim the Docker resource for `portability-demo-dual`, `portability-demo-minimal`, `portability-demo-training`, `portability-site-mismatch`, and `portability-transport`. Check the deployment guide's commands and links with `docs-smoke`. It also runs the guide's serving, SNMPv3 key, backup, upgrade and restore commands in a scratch directory for a site with its own certificate and SNMPv3. `docker` is a double there that records each call's Compose files, and `sudo`, `install` and `chown` record the owner and keep the caller's. The test makes the existing synthetic key writable before repeating creation so that file permissions alone cannot cause the expected refusal. It also replaces a key and puts each of two keys back, and checks that a refused key command changes no key file and prints no key. The step needs `openssl` on the host. `readers-switch-v3` checks the resulting mounts with Docker Compose. It also starts the hub without the key mount, recreates it with the guide's options and requires a read with the saved credential.

Command examples in `docs/DEPLOYMENT.md`, `README.md` and `CONTRIBUTING.md` are complete shell commands in standalone top-level `sh` fences, one command per line, with a trailing backslash to continue a line. A fence opens with a line of exactly three backticks followed by `sh` at column one and closes with a line of exactly three backticks at column one. Any other line holding three or more consecutive backticks or tildes is a format error, including an indented, quoted, list-nested, tilde, longer, relabeled or decorated fence, and so is an unmatched opening or closing line. Inline code holds identifiers, arguments, paths, expressions and example values, never a complete command. `docs-smoke` checks these literal fence lines in all three files first, then the commands inside the `sh` fences and the inline code, and checks each rule with synthetic Markdown controls. It does not parse Markdown or read prose, so a reviewer reads the three documents for operator instructions outside this format.

Plan transport-free snapshot ingestion and network reader qualification as separate work slices with their own acceptance. For snapshot ingestion, start the packaged application on a fresh volume with an exported-format inventory seed. Verify zero reader bindings after import, establish the first binding through the approved commissioning command, and verify the imported observation through the authenticated API. Test re-enablement with an existing binding. Each network reader slice needs separate evidence for its transport, target identity, and effective read-only privileges before operator commissioning.

When a stored reading or approval is valid only while one database copy holds control, tie it to a value created anew each time a copy gains control, and compare that value on every read. The copy's own identifier is not enough, because the same copy can lose control and later get it back. Test a copy that returns as well as a new copy, with one read that starts before the return and finishes after it. Include a deliberate break that reuses the earlier value.

When a limit, expiry or time window depends on the clock, test several small clock corrections within one window as well as one correction of each size. Small corrections add up, so a bound that holds for one can fail after two. State the bound for their total.

To check advisories without installing the project, run `python3.13 scripts/check_dependency_advisories.py --run <new-absolute-directory>` from the checkout. The command needs curl and HTTPS access to GitHub release assets and `api.osv.dev`. The local sequence checks macOS arm64, and the read-only advisory workflow checks Linux amd64 and Linux arm64 on relevant pull request changes. See issue #39 for Linux qualification evidence. The advisory workflow reports its result independently of the portable source checks.

The check blocks published advisories at every severity, including unscored advisories. The sequence summary records the Pacific time of the validated live OSV response. The advisory run directory holds the scanner's JSON report, stderr, and raw exit code. An unavailable service or incomplete report fails the check.

Record exceptions in `scripts/dependency-advisories.toml`. Each entry in `exceptions` contains `ecosystem` (`PyPI` or `npm`), `package`, `advisory` (an ID or published alias), `reason`, and `expires` (an unquoted TOML date). Entries fail validation starting on the expiry date in Pacific time.

The image build reads pinned inputs: the base image digests in `deploy/Dockerfile`, the BuildKit image in `.github/workflows/release-image.yml`, the snapshot date in `deploy/debian/snapshot.sources`, the Debian versions in `deploy/debian/packages`, the hashed `hub/requirements.lock`, and the platform manifests and wheel sets in `deploy/image-inputs.json`. To update them, run `python3.13 scripts/image-inputs resolve --run <new-absolute-directory> --snapshot <stamp>` with a `snapshot.debian.org` stamp such as `20261214T000000Z`, and pass `--unconstrained` to move transitive Python versions. It writes the proposed files and their differences to the run directory. Copy the proposed files into one change, then run its worker cases, including `image-inputs-reproduce`, on its pushed head. The hosted pull request build covers the full `linux/amd64` image.

To update the committed API contract after changing a route, run `scripts/generate-api-types <python> <output-directory>` from the checkout root with the hub environment's Python and an existing directory, then copy `api.generated.ts` from that directory to `web/src/`. The script indents the generated types with tabs, which keeps the file under the release check's size limit. The sequence compares the result with the committed file.

## Dependency license audit

The [application license audit](DEPENDENCY-LICENSES.md) records the installed Python lock, embedded native components and production Vite contributors and their notices. The image checks its own platform's report against the committed audit during the build. The final-image check verifies the project license, installed notice bytes, browser notice, and the base-image inventories for [amd64](../deploy/licenses/base-image-amd64.json) and [arm64](../deploy/licenses/base-image-arm64.json). The staged registry check verifies the OCI license label before attestation.

When a dependency or build input changes, review the license terms and notice files from the exact wheel or registry archive. Update the [license policy](../deploy/licenses/policy.json) and [native provenance record](../deploy/licenses/NATIVE.md) for affected versions and platforms. Pin any additional notice by its source and SHA-256 digest. The gate compares offline against the reviewed audit after the usual locked package installation.

Submit the focused `dependency-license-reports` sequence case on the pushed checkout to regenerate both reports. The case uses the `dependency-license-report` Docker build target for `linux/amd64` and `linux/arm64`. It exports the files to `dependency-licenses/linux-amd64` and `dependency-licenses/linux-arm64` in the run directory. Review the rows and notice changes, then regenerate the audit from those two directories.

```sh
scripts/dependency-licenses render-audit --amd64 "$RUN/dependency-licenses/linux-amd64" --arm64 "$RUN/dependency-licenses/linux-arm64" > docs/DEPENDENCY-LICENSES.md
```

Set `RUN` to the absolute path of the completed report export. Run the change's worker cases, including `dependency-licenses`, on the pushed revision containing the updated audit.

When the base image or Debian pins change, review the [CPython provenance record](../deploy/licenses/CPYTHON.md) against the new release. Submit the focused `dependency-license-evidence` sequence case on a clean, pushed checkout with updated notices and application audit. It builds both final images and collects serving-UID notice evidence and ordered dpkg snapshots in `base-image-arm64` and `base-image-amd64` in the run directory. The `image-amd64` step needs the same registry, package and `snapshot.debian.org` access as `image`, and a Docker Engine that runs `linux/amd64` containers. The two `base-image-notices-*` steps run without network access and need temporary space in the work directory for one saved image. Keep the sequence summary and evidence files together. For each older package version that remains in a distributed layer, the evidence includes the earlier version's copyright and delegated texts from the layer view that installed it.

Read `REVISION` and `TREE` from the evidence run's summary. Set `EVIDENCE` to that run directory and `PROPOSED` to a new absolute directory. Generate the proposed inventory from both sets of evidence.

```sh
python3.13 -m deploy.tests.base_image_notices resolve --revision "$REVISION" --tree "$TREE" \
    --amd64 "$EVIDENCE/base-image-amd64" --arm64 "$EVIDENCE/base-image-arm64" --run "$PROPOSED"
```

Review the proposed `base-image-amd64.json` and `base-image-arm64.json` against the previous inventories and the exact release inputs. Copy both approved files into `deploy/licenses/` and rerun the change's worker cases, including `dependency-licenses`, on the pushed revision. Each file retains the schema and contains exactly one entry in `platforms` for the platform named by its filename.

### Refresh the source manifests

Three files in `deploy/licenses/` name the public source of each component in the image. A program writes `release-sources.json` and `release-sources-debian.json`. A person writes `release-sources-listed.json`. In each file, `rows` names a component and its sources, and `artifacts` gives the digest of each source.

The program finds the source of an ordinary component by one rule for its registry.

| Registry | Rule |
| --- | --- |
| Debian | Debian Snapshot has one `.dsc` for the exact source package and version, and every file it lists matches its SHA-256. |
| PyPI | PyPI has one source distribution for the exact version, and it matches PyPI's SHA-256, states that name and version, and holds a build file. |
| crates.io | The crate of the exact version matches the SHA-256 in the license audit. |
| npm | The image ships only the package's modules, and npm's record for the locked archive names a commit in a `github.com` repository whose `package.json` states that name and version. Publisher provenance, if present, must name the same repository. |

Any other component needs an entry in the list. A component without either is refused by name. An entry for a component whose rule works is refused too, so remove it.

After a dependency or base image changes, submit the focused `published-sources` case on the pushed head with `--backstop 6000 --quiet 5400`. The worker needs 3 GB of free disk and HTTPS access to the public registries. The job returns both outputs in `sequence/published-sources/`, and the totals or refusals in `sequence/published-sources.log`. To run the check directly, set `RUN` to a new absolute directory, and run:

```sh
python3.13 -m scripts.check_published_source --run "$RUN"
```

The check downloads every source without credentials, roughly 1 GB, and stops after 90 minutes. Each download attempt stops after 15 minutes, so each of the two 263 MB Rust archives needs about 300 KB/s. Copy both outputs into `deploy/licenses/` only after exit 0. Exit 1 means a source or entry was refused. Exit 2 means the check could not finish. Read the diagnostic and correct input or environment errors before retrying.

To add or update an entry:

1. Find the exact source. For GitHub, use `https://codeload.github.com/<owner>/<repository>/tar.gz/<commit>` with the full lowercase commit. No other GitHub address is accepted.
2. Start with an empty `pin`. The refusal shows the right `pin` and `platforms` before any download. They tie the entry to one version and, in `in`, to each wheel or package that holds the component and its platforms.
3. Compute the digest yourself. For a GitHub archive, record `commit`, and `tar` as the SHA-256 of the uncompressed archive. For any other file, `sha256` is the SHA-256 of the file. Enable `pipefail` first, and discard the result if any command fails.

   ```sh
   set -o pipefail
   curl -sSfL "$URL" | gunzip | shasum -a 256 || echo "Failed. Discard this digest."
   ```

4. In `from`, say how you confirmed the digest, such as a digest the publisher states, or Git's own archive of the commit.
5. If the component is a project file copy in the license audit, name the project address and that file, without a digest. No other entry may use the project address.
6. In `reason`, say why this is the source and why the rule does not find it. State any link you could not show.

The reviewer opens each new or changed source, repeats the digest and checks the reason. No program can tell that a listed source is the right one. The everyday gate checks only that each shipped component has one entry for its exact version. It does not read the sources.

## Release check

Use Python 3.13 and the platform's Gitleaks 8.30.1 tarball from the [Gitleaks release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1). Save the archive in scratch before running the check. Set `GITLEAKS_ARCHIVE` to its absolute path for the owner commands and pass `PORTSNPLUGS_GITLEAKS_ARCHIVE` with the same value in the environment of a `local` sequence job. Both entry points verify the platform's pinned SHA-256 before extraction, then verify the executable reports 8.30.1. An omitted archive argument selects the same platform archive under the `portsnplugs` directory in `$XDG_CACHE_HOME` or `$HOME/.cache`. Commit and merge jobs read it there, so each worker needs the archive in its own account's cache.

Pause agent pushes to the public repository and close the release pull request and any other open pull requests before taking the snapshot. GitHub can update pull request refs as branches move. Keep the pause through postflight. The coordinator approves the digest of a clean owner-mode receipt for the release pull request's merge commit. This procedure precedes the tag push, which starts the publishing workflow. Refs can change between preflight and the push. Postflight detects drift after publishing has started. A user with tag ruleset bypass can publish outside this procedure.

### Prepare the owner term file

```sh
set -eu
checks="$HOME/portsnplugs-checks/62"
umask 077
mkdir -p "$checks"
[ -f "$checks/owner-terms.txt" ] || { echo "create $checks/owner-terms.txt, one private literal per line" >&2; exit 2; }
chmod 600 "$checks/owner-terms.txt"
```

The term file and dispositions stay outside Git worktrees and have mode `0600`. Write one literal per line with at least three characters and no blank lines. The checker strips spaces, tabs, and carriage returns at line ends. It folds ASCII letter case for matching and hashes the stripped terms in order with LF separators. A change to the terms or their order requires another review. The check matches raw bytes, including content covered by an approved scanner gap.

### Check the source of the release

Run this check before pausing pushes. It needs these inputs:

- **A public commit.** The candidate commit must already be on public `master`, because the check downloads its archive without credentials.
- **A passing full sequence of the same tree.** Fetch the merge gate or another full sequence job with `run-queue artifacts <id> <directory>`, and set `SEQUENCE_JOB` to that directory. A gate counts when its merge tree equals the tree of the candidate commit. A gate with a failed step does not count, even if the step later passed alone. Submit a full sequence of the candidate commit instead.
- **A local annotated tag** at the clean candidate checkout. Set `VERSION` to its name and create it with `git tag -a "$VERSION" -m "$VERSION"`. The release check below uses the same tag. Do not push it yet.

Set `SOURCE_RUN` to a new absolute directory on a disk with 3 GB free, then run the check.

```sh
python3.13 -m scripts.check_release_source release --tag "$VERSION" --sequence "$SEQUENCE_JOB" --run "$SOURCE_RUN"
```

The check does the following in order:

1. It confirms the tag, the clean checkout and the full sequence. The sequence's notice and license steps tie the component inventories to the image.
2. It downloads the project archive of the tagged commit and compares its commit, paths, modes and contents with the tag. It then requires the archive of the first parent commit to fail the same check.
3. It downloads every component source again, as [Refresh the source manifests](#refresh-the-source-manifests) describes.
4. It checks each component of the new result and of the reviewed list. Each needs exactly one entry for its version, wheels and platforms. Each source needs a path, a fixed address and a SHA-256, and the first one must match a commit or SHA-256 in the license audit. The shadcn/ui entry must name a file in the project archive.
5. It compares both new files with the tagged ones byte for byte.

It stops after 90 minutes. `source-readiness.json` appears in `SOURCE_RUN` only after everything passes. Exit 1 means a source, the tag or the sequence was refused, and the output names each component and reason. Exit 2 means the check could not finish. Never use an earlier run or an ordinary gate in its place.

Before tagging, also confirm as a signed-out visitor that the [source page](RELEASE-SOURCE.md) and the three source files are readable at the candidate commit.

### Check the release candidate

Run from the checkout at the candidate commit. Set `VERSION` to the release tag name.

```sh
set -eu
umask 077
version="${VERSION:?set VERSION, for example v0.1.0}"
checks="$HOME/portsnplugs-checks/62"
checkout=$(git rev-parse --show-toplevel)
git -C "$checkout" rev-parse -q --verify "refs/tags/$version" >/dev/null || git -C "$checkout" tag -a "$version" -m "$version"
run=$(mktemp -d "$checks/$version.XXXXXX")
rc=0
perl -e 'alarm shift; exec @ARGV or die "exec: $!"' 1200 python3.13 "$checkout/scripts/release_check.py" check --tag "$version" --terms "$checks/owner-terms.txt" --dispositions "$checks/owner-dispositions.tsv" --run "$run" --scanner-archive "${GITLEAKS_ARCHIVE:?set GITLEAKS_ARCHIVE to the cached archive}" || rc=$?
echo "run $run"
if [ -f "$run/receipt.txt" ]; then shasum -a 256 "$run/receipt.txt"; fi
exit "$rc"
```

The check exits 0 for clean, 1 for findings, and 2 for an incomplete or refused run. Share the validated receipt and its digest with the coordinator. Keep the run path and the `private` directory local. That directory can contain paths, ref names, raw Git output and scanner diagnostics. The transient `release-check-` directory is removed after child processes are reaped. A hard kill can leave it behind.

Review `terms-private.tsv` when dispositions are missing or the term digest changes. Start `owner-dispositions.tsv` with the exact line from `terms-header.txt`. Add tab-separated rows with the kind and one-based term line, followed by the fields below and a class of `public-by-design`, `owner-accepted-exposure`, or `false-positive`.

| Kind | Fields after the term line | Scope |
| --- | --- | --- |
| `content` | Blob ID, path, introducing commit ID | The exact introduction |
| `content-reuse` | Blob ID, path | All introductions of those bytes at that path |
| `path` | Full path | The tree path |
| `ref` | Full ref name | The ref, including a candidate tag |
| `commit` | Commit ID | The commit object |
| `tag` | Tag object ID | The annotated tag object |
| `identity` | No additional fields | The term inside a parsed Git identity |

A name has object line zero. Other locations report their LF-delimited line in the raw object. The private location file gives the term line, kind, object, line, introducing commit, path or ref, and disposition status. Keep this file private even when it contains names that include the matched literal.

### Publish the approved tag

Push only a tag that passed [the source check](#check-the-source-of-the-release). Compare `tag_object`, `commit` and `tree` in `source-readiness.json` with the `candidate` and `revision` lines in `receipt.txt` before asking for approval. The image workflow starts on any `v*` tag. Nothing technical stops a tag that skipped the source check.

Run on macOS after the coordinator approves the receipt digest. Set `RUN` to the owner-local check directory and `RECEIPT_SHA256` to the approved digest. Git authenticates to the fixed HTTPS origin with the credential already stored in the macOS keychain.

```sh
set -eu
umask 077
run="${RUN:?set RUN to the check run directory}"
approved="${RECEIPT_SHA256:?set RECEIPT_SHA256 to the digest the coordinator approved}"
checkout=$(git rev-parse --show-toplevel)
dest=https://github.com/simonliu99/portsnplugs.git
perl -e 'alarm shift; exec @ARGV or die "exec: $!"' 300 python3.13 "$checkout/scripts/release_check.py" confirm --stage pre --run "$run" --receipt-sha256 "$approved"
[ "$(grep -c '' "$run/push-input.txt")" = 1 ] || { echo "push input has the wrong form" >&2; exit 2; }
handoff=$(cat "$run/push-input.txt")
printf '%s\n' "$handoff" | grep -Eqx 'tag v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4} object [0-9a-f]{40}' || { echo "push input has the wrong form" >&2; exit 2; }
version=${handoff#tag }; version=${version%% *}
tag_object=${handoff##* }
push_dir=$(mktemp -d)
trap 'rm -rf "$push_dir"' EXIT
trap 'rm -rf "$push_dir"; exit 2' HUP INT TERM
mkdir "$push_dir/home"
isolated() { perl -e 'alarm shift; exec @ARGV or die "exec: $!"' 300 env -i HOME="$push_dir/home" PATH="$PATH" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git "$@" || exit $?; }
isolated init -q --bare --template= "$push_dir/push.git"
isolated -C "$push_dir/push.git" fetch -q --no-tags "$checkout" "refs/tags/${version}:refs/tags/${version}"
[ "$(isolated -C "$push_dir/push.git" rev-parse "refs/tags/$version")" = "$tag_object" ] || { echo "local tag differs from the receipt" >&2; exit 2; }
isolated -C "$push_dir/push.git" remote add public "$dest"
config=$(isolated -C "$push_dir/push.git" config --list --show-scope) || { echo "push config has a non-local scope" >&2; exit 2; }
scopes=$(printf '%s\n' "$config" | cut -f1 | sort -u)
[ "$scopes" = local ] || { echo "push config has a non-local scope" >&2; exit 2; }
endpoint=$(isolated -C "$push_dir/push.git" remote get-url --push public)
[ "$endpoint" = "$dest" ] || { echo "push endpoint differs from the public repository" >&2; exit 2; }
isolated -c credential.helper= -c credential.https://github.com.helper=osxkeychain -c http.followRedirects=false -C "$push_dir/push.git" push --no-follow-tags public "${tag_object}:refs/tags/${version}"
perl -e 'alarm shift; exec @ARGV or die "exec: $!"' 300 python3.13 "$checkout/scripts/release_check.py" confirm --stage post --run "$run" --receipt-sha256 "$approved"
cat "$run/confirm.txt"
```

The temporary bare repository uses an empty Git configuration environment, disables HTTP redirects, and checks the effective HTTPS push URL before transfer. It fetches only the candidate tag from the local checkout, verifies the approved object ID, and supplies exactly that ID in the push refspec. The isolated Git function exits explicitly with Git's failure status so zsh runs the EXIT cleanup. The push uses Git's default TLS verification and refuses to replace a conflicting remote tag. An SSH workflow would require a separate review of the pinned GitHub host keys, strict host-key checking, fixed host, disabled proxies and ambient client configuration, and an explicit identity.

Retry a failed or interrupted push by rerunning the whole publish block. Preflight accepts its own existing line for the receipt and the same tag already at the destination. If postflight reports `readback-drift`, run a new check from the tagged commit. After the coordinator approves the new receipt, run both confirmation stages without pushing. A stale unpublished local tag can be recreated at current master after `tag-peel` or `head-not-master`. Stop for coordinator review if the same name is already published at another object or an endpoint guard refuses. If a snapshot drifts before publishing, take a new snapshot and obtain a new approval.

### Record the image digest

Wait for the image workflow to finish, then read the digest of the release tag from the registry. On a new branch from `master`, set `SOURCE_RUN` to the source check directory, `RUN` to the release check directory, `RECEIPT_SHA256` to its approved digest and `IMAGE_DIGEST` to the image digest.

```sh
python3.13 -m scripts.check_release_source record --readiness "$SOURCE_RUN/source-readiness.json" --release-check "$RUN" --receipt-sha256 "$RECEIPT_SHA256" --digest "$IMAGE_DIGEST"
```

The command refuses a record unless all of these hold:

- Both receipts name the same tag object, commit and tree.
- The source addresses, manifest digests and counts match the tagged commit.
- The release check has both confirmations, from before and after the push.
- The registry returns that manifest for the digest and for the release tag, with the right platform and commit.
- The build provenance is valid for that digest, commit and tag.

It adds one row to the [source page](RELEASE-SOURCE.md) and writes `docs/release-sources/<tag>.json`. A matching rerun changes nothing, and a conflicting record is refused. The revision under `sequence` can be a merge commit that exists only in the gate. Its tree is the tagged tree. Open a documentation pull request with the two files. After it merges, open every link in the new row as a signed-out visitor.

If the package is private, record the digest before making it public. If it is already public, people can pull the image before its row is merged. The source page tells them how to find the commit from the image itself, so check those instructions as a signed-out visitor before tagging. Keep the source of every digest that has been public. Take an older digest without a complete record to the owner before changing visibility.

### Records and coverage

The receipt uses ten LF-terminated lines in order.

| Line | Fields |
| --- | --- |
| `revision` | Commit and tree IDs, production or test mode |
| `candidate` | Tag name and object ID, or `none` for both, and whether the tag was already published |
| `remote` | Fixed HTTPS origin, snapshot ref count and canonical listing SHA-256 |
| `scanner` | Gitleaks version, archive SHA-256 and the four policy file SHA-256 values |
| `coverage` | Commits, annotated tags, trees, blobs, introductions, merge introductions, typed names, snapshot refs, exports, cleared gaps, approved local links and unresolved gaps |
| `canaries` | Expected and observed counts |
| `secrets` | Total findings, excepted, unexcepted, path-rule, name findings, unused exceptions and identity emails |
| `terms` | Owner or none, term lines, locations, dispositioned and undispositioned |
| `time` | Pacific timestamp with PST or PDT |
| `result` | Clean and exit 0, finding and exit 1, or incomplete with a reason code and exit 2 |

Counts are decimal with up to nine digits. Object IDs use 40 lowercase hex characters and digests use 64. The tag has three numeric components of one to four digits, prefixed with `v`. A clean receipt has zero unexcepted, path-rule, name and undispositioned term findings. Its canary counts both equal the export count and its ref counts match. It has zero unresolved gaps. A finding receipt has at least one of those findings. The secret finding total equals the sum of the excepted, unexcepted, path-rule and name counts. The term location total equals the sum of dispositioned and undispositioned counts.

Release acceptance requires the approved receipt SHA-256 and a `confirm.txt` with exactly two lines from that run. Both confirmation lines contain the stage, receipt SHA-256, tag object ID, `result ok exit 0` and a Pacific timestamp. The postflight line also records `case fresh` or `case published-before-check` and `drift 0`. The preflight writes the verified tag name and object as `tag <version> object <id>` in `push-input.txt`.

| Input | Coverage and evidence |
| --- | --- |
| Blobs and commits | A typed reachable-object inventory reconciles with the NUL-delimited combined diff walk. Synthetic controls cover merge-only additions, identical restored blobs and pull refs. |
| Trees and names | Visited trees reconcile with the inventory, with tests for empty subtrees, unsafe entries, and separate path and ref names. |
| Annotated tags | The snapshot's annotated tags and the candidate object are scanned. Preflight and postflight bind the tag, peeled commit, tree and exact ref listing to the approved receipt. |
| Whole-input scanning | Each wrapper at or below 99,000 bytes is one export. Each applicable pass must return its final-line canary. Synthetic long-span controls cover the pinned cross-line rules and long single-line findings. |
| Historical npm origins | The tree walk selects every version at `web/package-lock.json` across the checked ref snapshot, regardless of size. The checker classifies each distinct regular blob once and uses the combined-diff introductions for finding locations. |
| Path rules | Constructed basenames preserve the five path-rule classes. Path-only findings still apply when a content gap clears the bytes for scanning. |
| Terms | Owner literals match raw bytes of in-scope blobs, commits and tags, plus every typed name. Blob matches are expanded to each introduction. |
| Push isolation | The documented block is replayed in zsh against synthetic repositories to check endpoint and scope refusal, exact object transfer, cleanup and retry. |

A scanner gap needs a hand-reviewed row in `scripts/release-check-gaps.tsv` for the exact kind, object ID, introducing commit ID or `-` for a commit or tag object, and issue. The scanner gap kinds are `binary`, `lfs`, `gitlink`, and `oversize`. For an oversized npm lockfile, review the dependency versions, resolved origins and any URL userinfo before approving its `oversize` row.

A lockfile must be a regular blob containing strict UTF-8 JSON, an integer `lockfileVersion` of `3`, and a `packages` object with object values. Duplicate decoded keys, non-JSON numeric constants and non-Boolean package `link` flags make an input unsupported. Explicit `resolved` values require a string beginning with `https://registry.npmjs.org/` and no URL userinfo. Each nonroot package with `link: true` counts as one finding unless it qualifies under the reviewed historical exception. Other `resolved` fields remain independently subject to the registry check.

D62-3 approves one `local-link` entry in blob `5aa3494b2387fa4563382ee2e5b5dfa800ed73af`, introduced only at `web/package-lock.json` in `e77d56e4c3cc13ee919493df1f15250f08c6a754`. The exact `#62` disposition covers `node_modules/@simonliu99/core` with Boolean `link: true` and literal target `vendor/core`. An inherited merge preserves that introduction set. A copy, restoration or merge that selects the same bytes with a mode different from both parents adds an introduction and invalidates the exception. The receipt counts the approved link separately. Approve scanner size gaps independently for every introduction that needs one.

The empty package key may omit `resolved` as root metadata. D62-4 approves the seven exact omissions below. The local descriptor supplies the target for the reviewed link. The six bundled children belong to the explicitly resolved public-registry `@tailwindcss/oxide-wasm32-wasi` archive. Each child's exact fallback name and version also parse as a named registry version. The checker uses the reviewed blob and key pairs directly.

| Blob | Exact package key | Reviewed source |
| --- | --- | --- |
| `5aa3494b2387fa4563382ee2e5b5dfa800ed73af` | `vendor/core` | Concrete local descriptor |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/core` | `@emnapi/core@1.11.3` |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/runtime` | `@emnapi/runtime@1.11.3` |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@emnapi/wasi-threads` | `@emnapi/wasi-threads@1.2.3` |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@napi-rs/wasm-runtime` | `@napi-rs/wasm-runtime@1.2.2` |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/@tybys/wasm-util` | `@tybys/wasm-util@0.10.3` |
| `3ae81260316ddc549e4c878afd05a2128969bd86` | `node_modules/@tailwindcss/oxide-wasm32-wasi/node_modules/tslib` | `tslib@2.8.1` |

For every other nonroot non-link entry, omitting `resolved` makes the version unsupported. Changing the bytes, including formatting, requires explicit supported resolutions or a new owner-approved disposition and checker review for each retained omission in that blob. The receipt binds the checker to the reviewed revision and tree and binds the TSV to `gaps-sha256`.

The receipt counts each unresolved lockfile origin once per blob as an unexcepted finding. The owner's `private/findings.tsv` expands each origin to every introduction of that blob. Each `lockfile-origin` row carries the blob ID, introducing commit and path, with the usual owner-term path redaction. These rows use pass, line and column zero and a dash for the scanner rule. They omit the raw resolution value. Several origins at the same introduction can produce identical location rows.

An unreadable or unsupported lockfile version causes exit 2 with `lockfile-content`, including binary and LFS content and a symlink, directory or gitlink at the lockfile path. A scanner gap clears only the applicable export requirement. The owner term pass still scans raw in-scope object bytes covered by a gap. Missing Git objects retain their `missing-object` refusal.

The checker records gap counts before an unresolved binary, LFS or size gap blocks export preparation. Within that branch, `lockfile-content` takes precedence when pending, and the receipt records zero exports and canaries. When export can proceed, failures in either scanner pass or the owner term pass retain their own refusal reasons and the counts reached so far. After those passes finish, a pending `lockfile-content` takes precedence over a pending `gitlink`. Either takes precedence over findings. The historical gitlink at the path reviewed in issue #63 retains its exact scanner gap disposition.

Exceptions in `scripts/release-check-exceptions.tsv` bind a rule, object ID, line and column to a reviewed class. Path, ref and path-rule findings cannot use that file. Author, committer and tagger email matches inside parsed identity addresses are counted separately. The check excludes image layers, the registry, hosted logs and artifacts, historical gitlink target contents and encoded owner literals. A Gitleaks MIME skip refuses the release with `canary-missing`. That refusal has no gap row form. A scanner pin change requires review of the default rule families, path rules, archive detection and all archive pins.

### Scanner maintenance

The checker writes complete records to temporary files before replacing the destination. It starts each child in its own process session and defers interrupt handling until it registers the child. Cleanup signals the process group even if its leader has already exited.

The two Git `cat-file` batches and `diff-tree --stdin` read from private temporary files in the transient work directory. The checker rewinds each request before launch and closes its copy of the file after launch while the child drains the request through stdin.

The project configuration copies five path-scoped rules from Gitleaks 8.30.1. [Freemius](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml#L598), [Terraform](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml#L2333), [Kubernetes](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml#L2443), [NuGet](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml#L2665), [PKCS #12](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml#L2724)

The commit and tag identity check accounts for Gitleaks anchoring columns at the preceding newline for wrapped lines. Each synthetic case uses its own repository and run directory. The ignore-file control uses the real second-pass report to verify the fingerprint with the export root in the path before testing suppression. The MIME, inline allowance, and output isolation controls also run the real scanner.

### Refusal codes

| Area | Codes |
| --- | --- |
| Invocation and inputs | `usage`, `run-dir`, `checkout-dirty`, `platform`, `scanner-digest`, `scanner-version`, `exceptions-format`, `gaps-format` |
| Snapshot and objects | `endpoint`, `clone`, `snapshot-mismatch`, `shallow`, `grafts`, `replace-ref`, `ref-target`, `tag-target`, `missing-object`, `diff-framing`, `inventory-mismatch`, `tree-inventory-mismatch`, `unsafe-name`, `tree-mode` |
| Candidate | `tag-missing`, `tag-lightweight`, `tag-name`, `tag-peel`, `head-not-master`, `head-not-in-snapshot`, `tag-published-mismatch` |
| Scan | `binary`, `lfs`, `gitlink`, `oversize`, `lockfile-content`, `scanner-exit`, `scanner-report`, `unknown-export`, `canary-missing`, `canary-count`, `ambiguous-coordinates` |
| Owner data | `terms-format`, `terms-empty`, `terms-mode`, `terms-worktree`, `dispositions-missing`, `dispositions-format`, `terms-changed` |
| Process and output | `unsafe-output`, `interrupted`, `internal` |
| Confirm | `receipt-digest`, `receipt-format`, `receipt-invariant`, `receipt-not-release`, `remote`, `snapshot-hash`, `local-tag`, `confirm-exists`, `confirm-sequence`, `snapshot-drift`, `readback-tag`, `readback-drift` |
