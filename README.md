# PMFP LUA Dissector

A simple yet useful Wireshark Lua dissector for the Performance Measurement Function Protocol (PMFP) (Ref. 3GPP TS 24.193 V19.6.0).

## Overview

PMFP, defined in [3GPP TS 24.193](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=3607), is the protocol used by the Performance Measurement Function (PMF) in the UE and in the UPF for 5G Access Traffic Steering, Switching and Splitting (ATSSS) over a Multi-Access PDU session (MA-PDU). It is used for RTT and packet loss rate measurements, access availability reports, UE assistance data and traffic duplication suspend/resume.

Wireshark ships no native dissector for it, so PMFP packets normally show up only as generic UDP or Ethernet payload (see [screenshot folder](screenshots)). This dissector decodes the PMFP header and the Information Elements (IEs) of each message.

## Features

- Decodes all PMFP messages: Echo request, Echo response, Access report, Acknowledgement, UAD provisioning, UAD provisioning complete, UAT command, UAT complete, PLR count request, PLR count response, PLR report request, PLR report response, TDS request, TDS response, TDR request, and TDR response.
- Decodes all PMFP information elements: Message type, EPTI (Extended Procedure Transaction Identity), Access availability state, Request identity, Padding, DL distribution information, Additional measurement indication, Counting result, and Traffic type.
- Supports both PMFP message transports defined in TS 24.193 clause 5.4.2.1: UDP (IPv4, IPv6 or IPv4v6 PDU sessions), and 802.3 with EtherType 0xC35A (Ethernet PDU sessions).

## Installation

1. Copy `pmfp.lua` into your Wireshark personal (or global) Lua plugins folder:

   | OS | Path |
   |---|---|
   | Linux (per-user) | `~/.local/lib/wireshark/plugins/` |
   | Linux (system-wide, Ubuntu/Debian) | `/usr/lib/x86_64-linux-gnu/wireshark/plugins/` |
   | macOS | `~/.config/wireshark/plugins/` |
   | Windows | `%APPDATA%\Wireshark\plugins\` |

   (You can check the exact plugin folder for your system under *Help > About Wireshark > Folders* in the Wireshark UI.)

2. Restart Wireshark, or reload Lua plugins via *Analyze > Reload Lua Plugins* (Ctrl+Shift+L).

## Usage

### PMFP over UDP

PMFP has no well-known UDP port: the UPF ports (*PMF 3GPP port* and *PMF non-3GPP port*) are provided to the UE by the 5G core network in the measurement assistance information, and the UE chooses its own port when the MA PDU session is established. For this reason the dissector is not bound to any default port.

To decode PMFP over UDP:
1. Select a UDP packet in Wireshark.
2. Open *Analyze > Decode As…*.
3. Add an entry for the UDP port used for PMFP and select **PMFP** as the protocol.
4. Repeat for other UDP ports, and press **Save** to keep the setting for future captures.

### PMFP over Ethernet

No configuration is needed: frames with EtherType 0xC35A (3GPP IEEE MAC based protocol family envelope) are decoded automatically.

### Display filters

Many fields are filterable, for example:

| Filter | Meaning |
|---|---|
| `pmfp` | All PMFP messages |
| `pmfp.type == 1` | Echo requests |
| `pmfp.epti == 0x00a3` | Request and response of a given transaction |
| `pmfp.a3a == 1` | Access reports with 3GPP access available |
| `pmfp.counting_result` | PLR report responses |
| `pmfp && _ws.col.info contains "Malformed"` | Malformed messages |

## License

Distributed under the MIT License — see [LICENSE](LICENSE).

## Contributing

Bug reports and pull requests are welcome.
