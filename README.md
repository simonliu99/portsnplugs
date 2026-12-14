# Ports and Plugs

Ports and Plugs is a network and power inventory dashboard. The offline fixture application serves Networking, Power, Nodes, and Sources from one process. Viewers can read inventory. Editors can maintain assets, components, and verified links and review the audit log.

[Stage the image](docs/DEPLOYMENT.md#stage-the-image) and follow the [loopback demo](docs/DEPLOYMENT.md#loopback-demo) to initialize a volume, seed sample inventory, create named accounts, and sign in. The same image serves the [staff Unix socket](docs/DEPLOYMENT.md#staff-unix-socket-on-linux) and all three [packaged sites](docs/DEPLOYMENT.md#packaged-sites).

See the guide for [inventory editing](docs/DEPLOYMENT.md#seed-and-edit-inventory), [encrypted backup and restore](docs/DEPLOYMENT.md#back-up-and-restore), and [account and reader recovery](docs/DEPLOYMENT.md#recover-access-and-readers). Staff browser and TrueNAS qualification are [pending owner checks](docs/DEPLOYMENT.md#owner-qualification).

To build from source, you need access to the pinned Core submodule. See the setup steps in the [contributor guide](CONTRIBUTING.md) and the validation sequence in [Engineering checks](docs/ENGINEERING.md).
