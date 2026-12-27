# Network Forensics: The Lucky Turkey Traffic Analysis

Hands-on Wireshark packet-capture investigation of the **"Lucky Turkey"** traffic analysis exercise (`2026-11-10-traffic-analysis-exercise.pcap`). The goal of this lab was to independently verify infection indicators, map host/user identity across network protocols, document the NetSupport RAT command-and-control (C2) start time, and build a repeatable forensic workflow rather than relying on assumptions.

![NetSupport RAT Traffic Analysis](Assets/Turkey-Traffic-Analysis.png)

## Executive Summary

| Forensic Field | Verified Value | Primary Source / Protocol |
| :--- | :--- | :--- |
| **NetSupport RAT Start Time** | `2026-11-10 13:22:07` *(verify display timezone: local vs. UTC)* | HTTP `POST` (`http.request`, Packet 24675) |
| **Infected IP Address** | `10.11.10.147` | DHCP lease & Ethernet/IP headers |
| **Infected MAC Address** | `00:12:f0:e5:17:43` *(Intel OUI)* | DHCP lease & Ethernet II frame |
| **Host Name** | `DESKTOP-5OMVI3L` | LLMNR broadcast query & Kerberos context |
| **User Account** | `edward.winslow` | Kerberos `AS-REQ` (`CNameString`) |
| **C2 Infrastructure** | `93.152.209.36:443` (`/fakeurl.htm`) | HTTP `POST` beacon payload |

## Key Indicators of Compromise (IOCs)

- **C2 IP / Port:** `93.152.209.36:443`
- **C2 URI:** `POST http://93.152.209.36/fakeurl.htm`
- **User-Agent:** `NetSupport Manager/1.3`
- **Beacon Payload Signature:** `CMD=POLL`, `INFO= 1`, `ACK=1` (`application/x-www-form-urlencoded`)
- **Related Lure / Staging Artifacts:** `5555.mp4`, `96.62.224.200`, `vericheckusgo[.]com`

## Investigation Methodology (What & Why)

### 1. DHCP Lease Mapping (IP & MAC Verification)
- **What I did:** Filtered traffic with `dhcp` and inspected the `DHCP Offer` / `ACK` lease exchange tied to transaction ID `0xe71d2d19`.
- **Why I did it:** Dynamic IP addresses change over time, so tying `10.11.10.147` back to hardware address `00:12:f0:e5:17:43` anchors the victim machine at the data-link layer before correlating alerts.

![Infected MAC and IP](Assets/infected-mac-and-ip.png)

### 2. Host Name Identification (LLMNR & Cross-Checks)
- **What I did:** Filtered for `llmnr` (and cross-checked client context in Kerberos) to confirm the Windows workstation name `DESKTOP-5OMVI3L`.
- **Why I did it:** Analysts need human-readable asset names to pivot into inventory, EDR, and isolation workflows—and double-checking prevents misreading `0` vs. `O` in monospace fonts.

![Host Name Verification](Assets/Host-Name.png)

### 3. User Account Attribution (Kerberos)
- **What I did:** Filtered authentication traffic using `kerberos.CNameString && !(kerberos.CNameString matches "\\$$")` and inspected the `AS-REQ` exchange (`Packet 902`) to confirm `edward.winslow`.
- **Why I did it:** Excluding `$`-suffixed machine accounts isolates human logon sessions, helping responders judge insider risk, phishing targeting, and lateral movement scope.

![User Account Verification](Assets/User.png)

### 4. Malware Identification (NetSupport RAT Fingerprint)
- **What I did:** Filtered with `http.request`, selected the initial `POST` to `93.152.209.36/fakeurl.htm`, and expanded the HTTP layer and hex/ASCII pane.
- **Why I did it:** Legitimate remote-administration tools (like NetSupport Manager) are frequently abused as RATs. Confirming `User-Agent: NetSupport Manager/1.3`, `CMD=POLL`, and cleartext HTTP over port `443` separates true C2 from benign browsing.

![NetSupport RAT Traffic Analysis](Assets/Turkey-Traffic-Analysis.png)

### 5. Infection Start Time & Cadence
- **What I did:** Sorted by the **Time** column in the `http.request` view and located the earliest `POST` beacon to `93.152.209.36` at `2026-11-10 13:22:07.728744`, then verified repeating follow-up beacons (`24678`, `24682`, `24845`, …).
- **Why I did it:** Establishing `T0` defines the SIEM/proxy hunting window, firewall block timeline, and scope of post-exploitation activity.

![NetSupport RAT Start Time](Assets/Time-Turkey-Analysis.png)

## Defensive Caveats & SOC Notes

- **Spoofing & NAT:** MAC addresses and `User-Agent` strings can be spoofed, and NAT/proxies can obscure internal hosts in external logs. Always corroborate PCAP findings with host telemetry (process tree, binary path, scheduled tasks/services).
- **Timezone Discipline:** Always record whether Wireshark timestamps are displayed in local time or UTC so timeline correlation stays accurate.
- **Repo Hygiene:** Keep raw `.pcap` files, archives, and any exported/carved malware objects out of Git commits.
