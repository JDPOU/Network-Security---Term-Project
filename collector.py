import socket
import hmac
import hashlib
import sqlite3
import os
import time
from collections import deque, Counter

IP = "0.0.0.0"
PORT = 5000
SECRET_KEY = b"nids_secret_key_2026"

# Initialize SQLite Database
conn = sqlite3.connect('nids_alerts.db')
cursor = conn.cursor()
cursor.execute('''
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        event TEXT,
        reason TEXT,
        previous_hash TEXT,
        current_hash TEXT
    )
''')
conn.commit()

# Dashboard State Tracking
stats = {
    "total_valid": 0,
    "rejected_hmac": 0,
    "malformed": 0,
    "last_hash": "0" * 64
}
event_counts = Counter()
recent_alerts = deque(maxlen=10)
security_warnings = deque(maxlen=3)

# Load existing database totals on startup so the dashboard reflects historical logs
cursor.execute("SELECT event, current_hash FROM alerts ORDER BY id ASC")
existing_rows = cursor.fetchall()
if existing_rows:
    stats["total_valid"] = len(existing_rows)
    for row in existing_rows:
        event_counts[row[0]] += 1
    stats["last_hash"] = existing_rows[-1][1]

def render_dashboard():
    # Clear terminal screen and move cursor to top-left
    print("\033[2J\033[H", end="")
    print("=" * 84)
    print(f"  MINI NIDS CENTRAL COLLECTOR DASHBOARD  |  Listening: {IP}:{PORT}  |  DB: SQLite")
    print("=" * 84)
    print(f"  Authenticated Alerts : {stats['total_valid']:<6} |  Rejected (Bad HMAC) : {stats['rejected_hmac']:<6} |  Malformed : {stats['malformed']}")
    print(f"  ICMP Sweeps          : {event_counts['ICMP Sweep']:<6} |  TCP Port Scans      : {event_counts['TCP Port Scan']:<6} |  Conn Floods : {event_counts['Connection Flood']}")
    print(f"  Latest Chain Hash    : {stats['last_hash'][:32]}...")
    print("-" * 84)
    print(f"  {'ID':<5} {'TIMESTAMP':<20} {'SOURCE IP':<16} {'EVENT TYPE':<18} {'REASON'}")
    print("-" * 84)

    if not recent_alerts:
        print("  [Waiting for incoming alerts from sensor...]")
    else:
        for alert in recent_alerts:
            print(f"  {alert['id']:<5} {alert['timestamp']:<20} {alert['src_ip']:<16} {alert['event']:<18} {alert['reason']}")

    print("-" * 84)
    if security_warnings:
        print("  RECENT SECURITY / INTEGRITY WARNINGS:")
        for warn in security_warnings:
            print(f"  [!] {warn}")
        print("-" * 84)
    print("  Press Ctrl+C to stop collector.")

def verify_hmac(payload, received_signature):
    expected_mac = hmac.new(SECRET_KEY, payload.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_mac, received_signature)

def parse_and_log(payload):
    try:
        parts = payload.split(', ')
        t_stamp = parts[0].split(': ', 1)[1]
        s_ip = parts[1].split(': ', 1)[1]
        evt = parts[2].split(': ', 1)[1]
        rsn = parts[3].split(': ', 1)[1]

        cursor.execute("SELECT current_hash FROM alerts ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        previous_hash = row[0] if row else "0" * 64

        record_data = f"{t_stamp}{s_ip}{evt}{rsn}{previous_hash}"
        current_hash = hashlib.sha256(record_data.encode('utf-8')).hexdigest()

        cursor.execute('''
            INSERT INTO alerts (timestamp, src_ip, event, reason, previous_hash, current_hash)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (t_stamp, s_ip, evt, rsn, previous_hash, current_hash))
        conn.commit()

        row_id = cursor.lastrowid
        stats["total_valid"] += 1
        stats["last_hash"] = current_hash
        event_counts[evt] += 1
        recent_alerts.append({
            "id": row_id,
            "timestamp": t_stamp,
            "src_ip": s_ip,
            "event": evt,
            "reason": rsn
        })
    except Exception as e:
        security_warnings.append(f"{time.strftime('%H:%M:%S')} - DB Logging Error: {e}")

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP, PORT))

render_dashboard()

try:
    while True:
        data, addr = sock.recvfrom(2048)
        try:
            payload, signature = data.decode('utf-8').rsplit('|', 1)
            if verify_hmac(payload, signature):
                parse_and_log(payload)
            else:
                stats["rejected_hmac"] += 1
                security_warnings.append(f"{time.strftime('%H:%M:%S')} - Invalid HMAC signature from {addr[0]} (Dropped)")
        except ValueError:
            stats["malformed"] += 1
            security_warnings.append(f"{time.strftime('%H:%M:%S')} - Malformed packet from {addr[0]} (Dropped)")
        
        render_dashboard()
except KeyboardInterrupt:
    print("\n[*] Collector shutting down cleanly.")
    conn.close()
