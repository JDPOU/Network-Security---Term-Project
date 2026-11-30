# Lightweight Mini Network Intrusion Detection System (Mini NIDS)

**Course:** CYBS 4473 – Network Security  
**Instructor:** Dr. Chenggang Wang  
**Track:** Track C (Network Defense & Monitoring) — Idea 5 (Lightweight NIDS)  
**Team Members:** Robert (Proposal & Design), Ian (Implementation), Justen (Evaluation & Reporting)

## Overview

This is a lightweight Network Intrusion Detection System (NIDS) prototype, written in Python, that monitors traffic in an isolated virtual lab. It captures live packets and detects three network attack patterns. Every alert it sends is authenticated with HMAC-SHA256. A live console dashboard shows the alerts, and they are stored in a tamper-evident SQLite database that uses a SHA-256 hash chain.

## Repository Structure

| File | Purpose |
|---|---|
| `sensor.py` | Captures live IP traffic with Scapy `sniff()`, applies the ICMP sweep, TCP port scan and TCP SYN flood rules, and sends structured alerts (`TIME`, `SRC_IP`, `EVENT`, `REASON`) over UDP, signed with HMAC-SHA256. |
| `collector.py` | Listens on UDP `5000` and checks each HMAC in constant time. Dropped forgeries are counted. Verified alerts are added to a SHA-256 hash chain in `nids_alerts.db`, and a live dashboard is redrawn. |
| `verify_logs.py` | Audits `nids_alerts.db` from row 1 onward: it recomputes every hash, checks the links between rows and looks for gaps in the row IDs, so it can find edited or deleted records. |
| `nids_common.py` | Shared helpers: loading the HMAC key from a file and the record-hash function, so that all three scripts use the same ones. |
| `.gitignore` | Keeps `*.db`, `nids.key` and Python bytecode out of Git. |

## Detection Capabilities & Security Features

1. **ICMP Ping Sweeps** – flags ICMP Echo Requests (`type == 8`), at most one alert per source every 5 s.
2. **TCP Port Scans** – flags a source that sends pure `SYN` packets to **15+ unique destination ports within 60 s**, at most one alert per source every 30 s.
3. **TCP Connection Floods** – a sliding 5-second `collections.deque` per (source, destination port) flags **50+ SYNs to the same port within 5 s**, at most one alert every 10 s. A scan touches many ports and a flood hammers one port, so an nmap scan does not set off the flood rule and an hping3 flood does not set off the scan rule.
4. **Alert Authentication (HMAC-SHA256)** – the collector stores or displays an alert only if its HMAC matches. The shared key comes from `nids.key` and is never hard-coded.
5. **Tamper-Evident Logging (Hash Chaining)** – each row's `previous_hash` is the `current_hash` of the row before it, starting from a 64-zero genesis hash. `current_hash = SHA256(time|src_ip|event|reason|previous_hash)`.

## Lab Setup

The prototype runs on an isolated VirtualBox **Internal Network** with two VMs: a defender (`DebianServer`, Debian 12) and an attacker (`Kali Linux`). Never run the attack commands against the campus network or any system the team does not control.

On DebianServer:

```bash
sudo apt update
sudo apt install python3 python3-scapy sqlite3 -y
git clone <this-repo> && cd <repo>

# Create the shared HMAC key (once). Never commit it.
python3 -c "import secrets; print(secrets.token_hex(32))" > nids.key
chmod 600 nids.key
```

On Kali: `nmap`, `hping3` and `curl` come preinstalled.

## Running

```bash
# Terminal 1 – collector dashboard
python3 collector.py              # add --no-clear for plain scrolling log lines

# Terminal 2 – sensor (raw capture requires root)
sudo python3 sensor.py            # add -i enp0s3 to pick the lab interface

# Any time – audit the log
python3 verify_logs.py
python3 verify_logs.py --expect-head <Latest Chain Hash noted from dashboard>
```

The sensor ignores packets sent from its own IP, so the defender's own outbound traffic does not raise alerts.

## Demo / Test Commands (run from Kali)

| Scenario | Command | Expected |
|---|---|---|
| Port scan | `sudo nmap -sS -F <Debian_IP>` | 1 × TCP Port Scan |
| ICMP | `ping -c 4 <Debian_IP>` and `sudo nmap -sn -PE --disable-arp-ping <subnet>/24` | ICMP Sweep alert(s) |
| Flood | `sudo hping3 -S -p 80 -c 100 -i u10000 <Debian_IP>` | 1 × Connection Flood, no extra port-scan alert |
| Benign | `curl` ×10 to `python3 -m http.server 8080`, `nslookup` | 0 alerts |
| Spoofed alert | UDP to `:5000` with a fake HMAC | Rejected (Bad HMAC) +1, not stored |
| Log tampering | `sqlite3 nids_alerts.db "UPDATE alerts SET src_ip='8.8.8.8' WHERE id=1;"` | `TAMPERING DETECTED at ID 1` |
| Log deletion | `sqlite3 nids_alerts.db "DELETE FROM alerts WHERE id=2;"` | `ID GAP` + `CHAIN BROKEN at ID 3` |

## Known Limitations

- **Replay:** an attacker who captures a valid signed alert can resend it. HMAC proves who sent the alert, not that it is new. *Fix:* add a sequence number or nonce to the signed payload and have the collector reject numbers it has already seen.
- **Unkeyed chain:** anyone with write access to the database can rewrite every hash after the row they edited, and the audit will still pass. Deleting rows from the end of the log is also invisible. *Fix:* record the chain head somewhere else (`--expect-head`), or compute the chain with HMAC instead of plain SHA-256.
- **Evasion:** slow scans (fewer than 15 ports per 60 s), scans spread over many sources, and floods with spoofed random source addresses (`hping3 --rand-source`) all stay under the per-source thresholds.
- **No encryption or payload inspection:** alerts are authenticated but sent in cleartext, and encrypted application traffic cannot be inspected.
- **State growth:** the detection tables grow with the number of distinct sources.

## Credits

[Scapy](https://scapy.net) for packet capture and parsing. Python standard library `hmac`, `hashlib`, `sqlite3` and `socket`. Attack traffic generated with nmap and hping3 inside the lab only.
