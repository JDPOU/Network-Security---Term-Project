#!/usr/bin/env python3
"""
collector.py - Mini NIDS secure collector (CYBS 4473, Track C / Idea 5)

Listens on UDP port 5000 for alerts from sensor.py and:
  1. Verifies each alert's HMAC-SHA256 signature with the shared key
     (constant-time comparison). Unsigned, forged or garbled packets are
     dropped and counted, never stored.
  2. Stores every verified alert in SQLite (nids_alerts.db), linked into a
     SHA-256 hash chain: each row's previous_hash is the prior row's
     current_hash, starting from a 64-zero genesis hash.
  3. Redraws a live console dashboard with counters, recent alerts, the latest
     chain hash, and recent security / integrity warnings.

Use --no-clear to print plain log lines instead of redrawing the screen.
External code: Python standard library only (socket, hmac, hashlib, sqlite3).
"""

import argparse
import hashlib
import hmac
import socket
import sqlite3
import time
from collections import deque

from nids_common import GENESIS_HASH, compute_record_hash, load_secret_key

BIND_IP = "0.0.0.0"
PORT = 5000
DB_FILE = "nids_alerts.db"
FIELDS = ("TIME", "SRC_IP", "EVENT", "REASON")
EVENT_TYPES = ("TCP Port Scan", "ICMP Sweep", "Connection Flood")

SECRET_KEY = None


class Stats:
    def __init__(self):
        self.by_event = {e: 0 for e in EVENT_TYPES}
        self.authenticated = 0
        self.rejected_hmac = 0
        self.malformed = 0
        self.latest_hash = GENESIS_HASH
        self.recent_alerts = deque(maxlen=10)
        self.warnings = deque(maxlen=5)


def init_db(path):
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            event TEXT,
            reason TEXT,
            previous_hash TEXT,
            current_hash TEXT
        )
    """)
    conn.commit()
    return conn


def load_stats(conn):
    """Start the dashboard from what is already in the database."""
    stats = Stats()
    for event, count in conn.execute("SELECT event, COUNT(*) FROM alerts GROUP BY event"):
        stats.by_event[event] = count
        stats.authenticated += count
    rows = conn.execute(
        "SELECT id, timestamp, src_ip, event, reason, current_hash FROM alerts ORDER BY id DESC LIMIT 10"
    ).fetchall()
    for row in reversed(rows):
        stats.recent_alerts.append(row[:5])
    if rows:
        stats.latest_hash = rows[0][5]
    return stats


def verify_hmac(payload, received_signature):
    expected = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    # Compare as bytes: compare_digest raises TypeError on non-ASCII str, which
    # would let one crafted packet crash the collector.
    return hmac.compare_digest(expected.encode("ascii"), received_signature.strip().encode("utf-8"))


def parse_payload(payload):
    """Parse 'TIME: x, SRC_IP: y, EVENT: z, REASON: w' -> (x, y, z, w) or None."""
    parts = payload.split(", ", 3)  # maxsplit=3 so REASON may contain commas
    if len(parts) != 4:
        return None
    values = []
    for part, expected_key in zip(parts, FIELDS):
        key, sep, value = part.partition(": ")
        if key != expected_key or not sep:
            return None
        values.append(value)
    return tuple(values)


def append_to_chain(conn, t_stamp, s_ip, evt, rsn):
    row = conn.execute("SELECT current_hash FROM alerts ORDER BY id DESC LIMIT 1").fetchone()
    previous_hash = row[0] if row else GENESIS_HASH
    current_hash = compute_record_hash(t_stamp, s_ip, evt, rsn, previous_hash)
    cur = conn.execute(
        "INSERT INTO alerts (timestamp, src_ip, event, reason, previous_hash, current_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (t_stamp, s_ip, evt, rsn, previous_hash, current_hash),
    )
    conn.commit()
    return cur.lastrowid, current_hash


def warn(stats, message, plain):
    line = f"[!] {time.strftime('%H:%M:%S')} {message}"
    stats.warnings.append(line)
    if plain:
        print(f"[WARNING] {message}", flush=True)


def render(stats, plain):
    if plain:
        return
    w = 96
    out = ["\033[2J\033[H", "=" * w,
           f" MINI NIDS - SECURE COLLECTOR DASHBOARD      UDP :{PORT}      DB: {DB_FILE}",
           "=" * w,
           f" Authenticated Alerts : {stats.authenticated:<8} Rejected (Bad HMAC) : {stats.rejected_hmac}",
           f" TCP Port Scans       : {stats.by_event['TCP Port Scan']:<8} Malformed Packets   : {stats.malformed}",
           f" ICMP Sweeps          : {stats.by_event['ICMP Sweep']}",
           f" Conn Floods          : {stats.by_event['Connection Flood']}",
           f" Latest Chain Hash    : {stats.latest_hash}",
           "-" * w, " RECENT AUTHENTICATED ALERTS",
           f" {'ID':<5}{'TIME':<21}{'SRC_IP':<17}{'EVENT':<18}REASON"]
    if stats.recent_alerts:
        for rid, ts, ip, evt, rsn in stats.recent_alerts:
            out.append(f" {rid:<5}{ts:<21}{ip:<17}{evt:<18}{rsn}")
    else:
        out.append(" (none yet)")
    out += ["-" * w, " RECENT SECURITY / INTEGRITY WARNINGS"]
    out += [f" {line}" for line in stats.warnings] or [" (none)"]
    out.append("=" * w)
    print("\n".join(out), flush=True)


def handle_datagram(conn, stats, data, addr, plain):
    sender = f"{addr[0]}:{addr[1]}"
    try:
        payload, signature = data.decode("utf-8").rsplit("|", 1)
    except (UnicodeDecodeError, ValueError):
        stats.malformed += 1
        warn(stats, f"Malformed packet from {sender} (Dropped)", plain)
        return

    if not verify_hmac(payload, signature):
        stats.rejected_hmac += 1
        warn(stats, f"Invalid HMAC signature from {sender} (Dropped)", plain)
        return

    fields = parse_payload(payload)
    if fields is None:
        stats.malformed += 1
        warn(stats, f"Signed but unparseable alert from {sender} (Dropped)", plain)
        return

    t_stamp, s_ip, evt, rsn = fields
    try:
        row_id, current_hash = append_to_chain(conn, t_stamp, s_ip, evt, rsn)
    except sqlite3.Error as e:
        warn(stats, f"Database error, alert not stored: {e}", plain)
        return

    stats.authenticated += 1
    stats.by_event[evt] = stats.by_event.get(evt, 0) + 1
    stats.latest_hash = current_hash
    stats.recent_alerts.append((row_id, t_stamp, s_ip, evt, rsn))
    if plain:
        print(f"[LOGGED] #{row_id} {evt} from {s_ip} ({rsn}) hash={current_hash[:16]}...", flush=True)


def main():
    global SECRET_KEY, PORT, DB_FILE
    parser = argparse.ArgumentParser(description="Mini NIDS secure collector")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--db", default=DB_FILE)
    parser.add_argument("--no-clear", action="store_true", help="plain log output, no dashboard redraw")
    args = parser.parse_args()
    PORT, DB_FILE, plain = args.port, args.db, args.no_clear

    SECRET_KEY = load_secret_key()
    conn = init_db(DB_FILE)
    stats = load_stats(conn)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((BIND_IP, PORT))
    if plain:
        print(f"[*] Secure Collector active and logging to {DB_FILE} on UDP {PORT}...", flush=True)
    render(stats, plain)

    try:
        while True:
            data, addr = sock.recvfrom(4096)
            handle_datagram(conn, stats, data, addr, plain)
            render(stats, plain)
    except KeyboardInterrupt:
        print("\n[*] Collector stopped.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
