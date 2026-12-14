# Contributing to Ports and Plugs

## Set up a source checkout

Use a full Git clone. The migration and recovery tests use earlier revisions to build legacy volumes, so keep the repository history available locally.

You need Python 3.13, Node.js 22 or later with npm, Docker with Compose 2.24.4 or later, and Chromium for browser validation.

The web package uses `@simonliu99/core` from `web/vendor/core`. Core v0.5.3 is pinned at `92a6ae5ea37cf71ca4566729957319725d25f042`. Core is private and unlicensed. Obtain authorized access to that checkout and its packaged assets from the owner.

```sh
git submodule update --init --recursive
scripts/check-core
```

The check verifies the Core commit, the CSS and React distribution, and the DM Sans and DM Mono fonts. The image build copies the Core checkout into its build context and installs web dependencies using the npm lockfile.

## Develop and submit a change

1. Find or open an issue describing the change, then work on a branch from `master`.
2. Use the [deployment guide](docs/DEPLOYMENT.md#stage-the-image) to build the image. Follow the [loopback demo](docs/DEPLOYMENT.md#loopback-demo) to try the application with synthetic inventory.
3. Follow [Engineering checks](docs/ENGINEERING.md) for focused cases and the full validation sequence.
4. Open a pull request that links the issue and records the checks you ran.

Use fully invented sites and payloads for fixtures. Keep real site configuration, identifiers, device captures, credentials, and backups outside the repository and tracker. Record fixture provenance in [the fixture guide](fixtures/README.md).
