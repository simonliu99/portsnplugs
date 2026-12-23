# Contributing to Ports and Plugs

## Set up a source checkout

The migration and recovery tests load [checked-in legacy databases](fixtures/compat/README.md) and work from a fresh or shallow clone.

To validate source changes, install Bash, Git, Perl, curl, Python 3.13 with venv and pip, and Node.js 22 or later with npm. Use a clone with full history, because the file size check reads every version. From the checkout root, run the portable checks. They install the locked dependencies and run the file size check, lint, type checks, generated API verification, a Bash statement check, and hub tests. The Bash check needs HTTPS access to GitHub release assets to download its pinned parser.

```sh
scripts/check
```

Install the web dependencies from the npm lockfile.

```sh
npm --prefix web ci
```

To add shadcn/ui source to `src/components/ui`, run the shadcn CLI from `web/` with the component name, such as `button`.

```sh
cd web
npx shadcn@4.24.1 add button
```

Import UI primitives through `@/components/ui` and keep Radix imports inside that layer. The [upstream license](web/src/components/ui/LICENSE-shadcn-ui.md) lives with the component source.

## Develop and submit a change

1. Find or open an issue describing the change, then work on a branch from `master`.
2. Use the [deployment guide](docs/DEPLOYMENT.md#start) to start the application. See [Engineering checks](docs/ENGINEERING.md) for the packaged synthetic-site cases.
3. See [Engineering checks](docs/ENGINEERING.md) for the maintainer sequence and its focused cases. The [project block](AGENTS.md) lists the focused cases to run for a change before the merge gate runs the full sequence. The full sequence requires Docker with Compose 2.24.4 or later and installs Chromium and Firefox for browser validation.
4. Open a pull request that links the issue and records the checks you ran.

Use fully invented sites and payloads for fixtures. Keep real site configuration, identifiers, device captures, credentials, and backups outside the repository and tracker. Record fixture provenance in [the fixture guide](fixtures/README.md).

When changing dependencies that ship in the image or browser bundle, update the [dependency license audit](docs/ENGINEERING.md#dependency-license-audit) and preserve the upstream notices for both Linux platforms.

## Run maintainer checks on contributions

The local gate runs checkout code and package hooks on the worker host. A maintainer may run it only after reviewing and explicitly trusting the exact contributor commit to be executed, including workflow, build and dependency inputs and tests. Review and establish trust again when the commit changes. Apply the same rule to contributor commits included in the merge-tree gate. When two to four pull requests share that gate, the rule covers the contributor commits of each one. Use the hosted pull request checks for submissions awaiting that trust decision.
