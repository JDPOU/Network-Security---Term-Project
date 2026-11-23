# Lightweight Mini Network Intrusion Detection System (Mini NIDS)

**Course:** CYBS 4473 - Network Security  
**Instructor:** Dr. Chenggang Wang  
**Track:** Track C (Network Defense & Monitoring) — Idea 5 (Lightweight NIDS)  
**Team Members:** Robert (Proposal & Design), Ian (Implementation), Justen (Evaluation & Reporting)

---

## Overview

This repository contains a lightweight Network Intrusion Detection System (NIDS) prototype built in Python to monitor traffic inside an isolated virtual lab environment. The system captures live packets, detects three distinct network attack patterns, authenticates alert messages via SHA-256 HMAC, and displays real-time telemetry on a console dashboard while persisting alerts in a tamper-evident SQLite database using cryptographic hash chaining.

---

## Repository Structure

* **`sensor.py`**: Captures live IP traffic using Scapy (`sniff()`). Evaluates packets against custom detection rules for ICMP sweeps, TCP port scans, and TCP SYN connection floods, then transmits structured alert payloads (`TIME`, `SRC_IP`, `EVENT`, `REASON`) over UDP signed with a SHA-256 HMAC signature.
* **`collector.py`**: Listens on UDP port `5000` for incoming alerts. Verifies the SHA-256 HMAC signature using a shared secret key, updates a live terminal console dashboard with alert telemetry and security warnings, and persists verified alerts in SQLite (`nids_alerts.db`) linked via a SHA-256 hash chain.
* **`verify_logs.py`**: Performs a full-table forensic audit of `nids_alerts.db`, recalculating SHA-256 hashes from row 1 onward and verifying chain continuity to pinpoint any unauthorized modifications or deletions.
* **`.gitignore`**: Excludes local SQLite database files (`*.db`) and Python bytecode caches (`__pycache__/`, `*.pyc`) from version control.

---

## Detection Capabilities & Security Features

1. **ICMP Ping Sweeps**: Flags incoming ICMP Echo Requests (`type == 8`).
2. **TCP Port Scans**: Tracks unique destination ports targeted via TCP `SYN` packets per source IP and triggers an alert once `15` unique ports are reached.
3. **TCP Connection Floods**: Uses a sliding 5-second window (`collections.deque`) to detect high-rate TCP `SYN` bursts (`50+` SYN packets within `5` seconds) from a single source IP.
4. **Alert Authentication (SHA-256 HMAC)**: Prevents alert spoofing by requiring a valid cryptographic signature generated with a shared secret key (`SECRET_KEY`) before logging or displaying any alert.
5. **Tamper-Evident Logging (Hash Chaining)**: Links each SQLite record's `previous_hash` to the preceding entry's `current_hash` (starting from a 64-character `0` genesis hash) so any post-hoc database alteration breaks chain validation.

---

## Prerequisites & Lab Setup

The prototype runs inside an isolated VirtualBox **Internal Network** connecting a defender VM (`DebianServer`) and an attacker VM (`Kali Linux`).

Install required system packages on Debian 12 / Ubuntu:
```bash
sudo apt update
sudo apt install python3 python3-scapy sqlite3 -y
