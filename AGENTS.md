# Agent workflow

Shared rules and skills: the user-level install of `simonliu99/agent-workflow` (its README). This file holds only this project's block.

## This project

- **Project:** `simonliu99/portsnplugs`: Ports and Plugs, an agentless network and power inventory dashboard, one site per deployment. FastAPI modular monolith (`hub/`), React/TypeScript pages (`web/`) with local shadcn/ui components, SQLite on a local volume, one Compose deployment (`deploy/`), and synthetic sample sites and payloads (`fixtures/`). The owner decides licensing, public availability and image distribution.
- **Engineering rules:** `docs/ENGINEERING.md` specifies the validation sequence.
- **Records:** state file `~/Code/scratch/portsnplugs/state.md`, decisions `~/Code/scratch/portsnplugs/decisions.md`. Queue: this repository's issues. `docs/DEPLOYMENT.md` (when added) is the operator record. Records from before December 13, 2026 PST use an earlier tracker's issue and pull request numbers, which now name unrelated items here. In issues, pull requests and tracked documents, describe that work in words without its number.
- **Private data:** Use fully synthetic sites and payloads in `fixtures/`. Keep real site configuration, credentials, reader manifests, device captures, backups, raw administration notes and unsanitized lab addresses outside the repository and tracker. The operator commissions live adapters. Agents do not probe, poll or log in to lab devices or services.
- **PR check:** `gh pr view <n> --json headRefOid --jq .headRefOid`. **Merge steps:** `coordinator` skill, Integration.
- **Sequence:** `scripts/sequence`, run as Switchboard commit and merge jobs on a macOS worker. A worker runs its selection (Worker run) on its pushed head, one job per case. Add `--resource docker-dev` when `scripts/sequence --list-cases` lists `docker` for the case. A lead observing the job in its turn passes `--no-notify` in place of `--notify`.

  ```sh
  ~/Code/agent-workflow/scripts/run-queue submit --task sequence-step --project portsnplugs --purpose <purpose> --class focused --resource mac-heavy [--resource docker-dev] --os darwin --backstop <s> --quiet 600 --head <full sha> --issue simonliu99/portsnplugs#<n> --notify "$PASEO_AGENT_ID" -- scripts/sequence --case <name>
  ```

  Use a backstop of at least 600 seconds for the worker command because the quiet limit cannot exceed it. For example, use 600 for `docs-smoke` and 2400 for `portable-checks`.

  The integrator runs the full sequence on the merge tree of one pull request or one train (Shared gate). That run is the gate. It is submitted from the repository checkout, with a train's heads in order. The whole gate gets 3600 seconds, and each step keeps its own limit.

  ```sh
  ~/Code/agent-workflow/scripts/run-queue submit --task gate --project portsnplugs --purpose <purpose> --class gate --resource docker-dev --resource mac-heavy --os darwin --backstop 3600 --quiet 600 --base <master sha> --merge <head> [--merge <head>] --issue simonliu99/portsnplugs#<n> --notify coordinator:portsnplugs
  ```

- **Accepting a result:** before submitting the gate, the integrator reads a passing result for every worker check each pull request still needs on its current head. A queued or running job is not a pass. A check the owner waived is not needed. Accept a passing result only when the summary's first line names the job's revision and tree and both equal the expected ones. For a worker run, those are the pushed head and its tree. For the gate, Switchboard makes its own merge commit, so expect the revision the job records for the submitted base and heads, and the tree the integrator recorded for the same merges (a train's last merge). `docs/ENGINEERING.md`, Worker capabilities and job evidence, gives the check.
- **Local jobs:** a `local` job is only for a focused run on an uncommitted tree. This project names no run that must read the agents' Mac.
- **Probe jobs:** a deliberate break list, an old-revision check or a run that no registered task covers is a `probe` commit job on a pushed probe commit, naming no worker. The commit replaces `.switchboard/probe` on the agent's scratch branch and never merges. This repository is public, so the commit holds only project files, patches and expected assertions, never a private tool such as `break-runner`. Follow "Public repositories" in agent-workflow's `docs/agents.md` (Deliberate breaks). From the probe commit's checkout:

  ```sh
  ~/Code/agent-workflow/scripts/run-queue submit --task probe --project portsnplugs --purpose <purpose> --class focused --resource none --backstop <s> --quiet <s> --head --issue simonliu99/portsnplugs#<n> --notify "$PASEO_AGENT_ID"
  ```

- **Worker run:** before review, a worker runs the focused checks for what the pull request changes, at every risk tier. The full sequence runs at the gate, so an approved pull request goes to the gate without a full run of its own. A pull request runs the cases of every row it matches.

  | Changed paths | Worker cases |
  | --- | --- |
  | `AGENTS.md`, `CONTRIBUTING.md`, `docs/DEPLOYMENT.md` and `docs/ENGINEERING.md`, with no change to validation rules | `docs-smoke` |
  | `hub/tests/test_*.py`, except `test_dependency_*.py`, `test_portable_workflow.py` and `test_sequence_*.py` | `portable-checks` (file sizes, hub and web lint and types, generated API types, Bash statements and the whole hub suite) |
  | Any other path, a change to validation rules, or unknown impact | `portable-checks`, `docs-smoke` when a document it reads changes, and each packaged or browser case that runs what changed, including the reader case `readers-switch-v3` for SNMPv3 switch changes (`docs/ENGINEERING.md`, Worker selection) |

  A worker run leaves every sequence step outside its cases to the gate, including `file-sizes` when only `docs-smoke` runs. The first two rows never run `dependency-advisories`, `release-check`, `image-workflow`, `runtime-policy`, `image`, `image-metadata`, `image-amd64`, the four `dependency-licenses-*` steps, both `base-image-notices-*` steps, `image-inputs`, `image-promotion`, `assets`, `browser-install`, `browser`, `control-browser-build`, `control-browser`, `control-containment`, `demo`, both container steps, `firefox-install`, `deploy`, `authenticated-profiles`, `recovery`, `export`, `live`, the seven reader steps or `portability`, so only the gate runs them for those changes.
- **Shared gate:** two to four approved pull requests that are ready together may share one gate as a train (`coordinator` skill, `trains.md`), never a release pull request. The coordinator picks the members and order, submits the one gate job and merges. A member's lead hands back its reviewed head and worker evidence without running its own gate. A pull request ready alone is gated at once and does not wait for a train. The recovery run in `trains.md` step 5 uses the gate command with `--task sequence --head <master sha>` in place of `--task gate`, `--base` and `--merge`.
- **Job progress:** `scripts/sequence` (first code task) declares its steps through `run-queue plan` and `run-queue step` and records each suite's last line and case counts in its summary.
- **Integration branch:** `master`.
- **Coordinator ops:** `<scratch root>/ops/<coordinator id>/`. **Scratch root:** `~/Code/scratch/portsnplugs`. **Paseo project:** `portsnplugs`, on the Mac daemon.
- **Hosts:** one Mac runs development, the Paseo daemon and every agent. Switchboard jobs, Docker included, run on macbook-pro, the only worker that lists this project's tasks. The lab jump host is the operator's; no agent has access to it.
- **Risk tiers:** high: authentication, sessions, roles, CSRF and origin checks, the reader manifest, secrets handling, reader target binding and identity verification, enforcement of scoped read-only reader permissions, backup and restore, the network exposure of the deployment (ports, sockets, Compose networks); medium: inventory mutations, migrations, the audit record, observation freshness and attribution, the API contract, `scripts/sequence`, Compose packaging; low: read-only pages, styles, docs, records and fixtures.
- **Review profile:** default.
- **Issue domains:** `hub`, `api`, `auth`, `inventory`, `readers`, `web`, `fixtures`, `deploy`, `backup`, `docs`, `scripts`.
- **Cross-repository:** `simonliu99/switchboard` and `simonliu99/agent-workflow` own the job queue and `scripts/run-queue`.
- **Aggregate facts at integration:** each suite's case counts from the sequence summary.
