# Contributing to Ports and Plugs

## Set up a source checkout

The migration and recovery tests load [checked-in legacy databases](fixtures/compat/README.md) and work from a fresh or shallow clone.

You need Python 3.13, Node.js 22 or later with npm, Docker with Compose 2.24.4 or later, and Chromium for browser validation.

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
3. Follow [Engineering checks](docs/ENGINEERING.md) for focused cases and the full validation sequence.
4. Open a pull request that links the issue and records the checks you ran.

Use fully invented sites and payloads for fixtures. Keep real site configuration, identifiers, device captures, credentials, and backups outside the repository and tracker. Record fixture provenance in [the fixture guide](fixtures/README.md).
