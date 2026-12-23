# Synthetic SNMP walks

The values are invented. The Sentry3 and Sentry4 walks each contain 16 outlets across two units with two infeeds or cords each. Both units deliberately report `AA1` with opposite states to exercise unit selection. This collision does not represent a device capture. The dual-MIB walk is a test construction with different serials and opposite states. The generic walk serves only a system object.

Server Technology publishes its MIBs on the [MIB and OID downloads page](https://www.servertech.com/support/sentry-mib-oid-tree-downloads). The numeric definitions below were verified against the vendor-authored text hosted by LibreNMS. The fixture contains the resulting numeric OIDs and synthetic values.

| Module | LAST-UPDATED | SHA-256 | Source |
| --- | --- | --- | --- |
| Sentry4-MIB | 202303101100Z | `e7a0e7d8f377f6e2c1f60b57ab5429439d34282493f3d383b8ca04e86ae77f50` | [LibreNMS Sentry4-MIB copy](https://raw.githubusercontent.com/librenms/librenms/master/mibs/sentry/Sentry4-MIB) |
| Sentry3-MIB | 201601251630Z | `a0fea51c4958e4a5e56ba91b0b51c4b040d66f2dd29f111e087180ace60a0992` | [LibreNMS Sentry3-MIB copy](https://raw.githubusercontent.com/librenms/librenms/master/mibs/sentry/Sentry3-MIB) |

| Object | Assignment | Column OID |
| --- | --- | --- |
| `st4UnitProductSN` | `::= { st4UnitConfigEntry 4 }` | `1.3.6.1.4.1.1718.4.1.2.2.1.4` |
| `st4OutletID` | `::= { st4OutletConfigEntry 2 }` | `1.3.6.1.4.1.1718.4.1.8.2.1.2` |
| `st4OutletState` | `::= { st4OutletMonitorEntry 1 }` | `1.3.6.1.4.1.1718.4.1.8.3.1.1` |
| `towerProductSN` | `::= { towerEntry 6 }` | `1.3.6.1.4.1.1718.3.2.1.1.6` |
| `outletID` | `::= { outletEntry 2 }` | `1.3.6.1.4.1.1718.3.2.3.1.2` |
| `outletStatus` | `::= { outletEntry 5 }` | `1.3.6.1.4.1.1718.3.2.3.1.5` |

Sentry4 appends the unit index to the serial column and the unit, cord, and outlet indexes to the outlet columns. Its state values are 0 for unknown, 1 for on, and 2 for off. Sentry3 uses the tower index for serials and tower, infeed, and outlet indexes for outlets. Its state values are 0 for off and 1 for on. Pending and error states remain unset in the reading.

## Dell OS9 switch

`hub.tests.sim.switch_table` generates `switch.walk` and the corresponding synthetic offline snapshot. The walk includes Ethernet and non-Ethernet interfaces, duplicate interface names, both forwarding databases, and VLAN bitmaps with a mixture of standard VLAN IDs and local indexes. The snapshot contains the expected speed, VLANs, and deduplicated MACs per Ethernet port.

| Object | Assignment | OID | Source |
| --- | --- | --- | --- |
| `ifType` | `ifEntry 3` | `1.3.6.1.2.1.2.2.1.3` | [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html) |
| `ifName` | `ifXEntry 1` | `1.3.6.1.2.1.31.1.1.1.1` | [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html) |
| `ifHighSpeed` | `ifXEntry 15` | `1.3.6.1.2.1.31.1.1.1.15` | [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html) |
| `dot1dBaseBridgeAddress.0` | `dot1dBase 1`, scalar instance 0 | `1.3.6.1.2.1.17.1.1.0` | [RFC 4188](https://www.rfc-editor.org/rfc/rfc4188.html) |
| `dot1dBasePortIfIndex` | `dot1dBasePortEntry 2` | `1.3.6.1.2.1.17.1.4.1.2` | [RFC 4188](https://www.rfc-editor.org/rfc/rfc4188.html) |
| `dot1dTpFdbPort` | `dot1dTpFdbEntry 2` | `1.3.6.1.2.1.17.4.3.1.2` | [RFC 4188](https://www.rfc-editor.org/rfc/rfc4188.html) |
| `dot1dTpFdbStatus` | `dot1dTpFdbEntry 3` | `1.3.6.1.2.1.17.4.3.1.3` | [RFC 4188](https://www.rfc-editor.org/rfc/rfc4188.html) |
| `dot1qTpFdbPort` | `dot1qTpFdbEntry 2` | `1.3.6.1.2.1.17.7.1.2.2.1.2` | [RFC 4363](https://www.rfc-editor.org/rfc/rfc4363.html) |
| `dot1qTpFdbStatus` | `dot1qTpFdbEntry 3` | `1.3.6.1.2.1.17.7.1.2.2.1.3` | [RFC 4363](https://www.rfc-editor.org/rfc/rfc4363.html) |
| `dot1qVlanCurrentEgressPorts.0` | `dot1qVlanCurrentEntry 4`, time mark 0 | `1.3.6.1.2.1.17.7.1.4.2.1.4.0` | [RFC 4363](https://www.rfc-editor.org/rfc/rfc4363.html) |
| `dot1qVlanStaticEgressPorts` | `dot1qVlanStaticEntry 2` | `1.3.6.1.2.1.17.7.1.4.3.1.2` | [RFC 4363](https://www.rfc-editor.org/rfc/rfc4363.html) |

Interface rows use an `ifIndex` and the bridge mapping uses a bridge-port index. BRIDGE-MIB forwarding rows use six MAC octets. Q-BRIDGE-MIB adds the forwarding database ID before the MAC octets. Both status columns use `learned(3)` for dynamically learned rows. Current and static egress `PortList` values place the first port in the high bit of the first octet.

## SNMPv3 messages

`usm-net-snmp.json` holds one SNMPv3 Get recorded on loopback between Apple's Net-SNMP 5.6.2.1 `snmpget` and `snmpd`, using HMAC-SHA-1-96 and AES-128-CFB. The engine ID, username, passphrases and value are invented. `first_request` carries boot count and time 0, `report` is the agent's signed time Report, `request` is the resend and `response` is its answer.
