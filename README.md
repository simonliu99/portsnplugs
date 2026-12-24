# Ports and Plugs

Ports and Plugs is a network and power inventory dashboard. One HTTPS container serves Networking, Power, Nodes, and Sources. Viewers can read inventory. Editors can maintain assets, components, and verified links and review the audit log.

[Start the container](docs/DEPLOYMENT.md#start) from the published image with the generic Compose file, create the first account, and fill the inventory in the browser. The test suite runs three [packaged synthetic sites](docs/DEPLOYMENT.md#packaged-sites).

See the [contributor guide](CONTRIBUTING.md) for source setup and [Engineering checks](docs/ENGINEERING.md) for validation.

## License

Copyright (C) 2026 Simon Liu

SPDX-License-Identifier: AGPL-3.0-or-later

Ports and Plugs is licensed under the [GNU Affero General Public License, version 3](LICENSE), or any later version. See the [dependency license audit](docs/DEPENDENCY-LICENSES.md) for third-party terms.

The [release source index](docs/RELEASE-SOURCE.md) lists the source of everything in each published image. For hosted builds, see [Offer the Corresponding Source](docs/DEPLOYMENT.md#offer-the-corresponding-source).
