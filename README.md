# Ports and Plugs

Ports and Plugs is a network and power inventory dashboard. One HTTPS container serves Networking, Power, Nodes, and Sources. Viewers can read inventory. Editors can maintain assets, components, and verified links and review the audit log.

[Start the container](docs/DEPLOYMENT.md#start) from the published image with the generic Compose file, create the first account, and fill the inventory in the browser. The test suite runs three [packaged synthetic sites](docs/DEPLOYMENT.md#packaged-sites). TrueNAS installation and browser sign-in are [pending owner checks](docs/DEPLOYMENT.md#owner-qualification).

See the [contributor guide](CONTRIBUTING.md) for source setup and [Engineering checks](docs/ENGINEERING.md) for validation.
