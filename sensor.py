#!/usr/bin/env python3
"""
sensor.py - Mini NIDS packet sensor (CYBS 4473, Track C / Idea 5)

Captures live IP traffic with Scapy, applies three detection rules, and sends
alerts to the collector over UDP, each signed with HMAC-SHA256.

Detection rules (all thresholds are per source IP):
  1. ICMP Sweep        - an ICMP Echo Request (type 8) is received.
  2. TCP Port Scan     - SYNs to SCAN_THRESHOLD or more *unique* destination
                         ports within SCAN_WINDOW seconds.
  3. Connection Flood  - FLOOD_THRESHOLD or more SYNs to the *same* destination
                         port within FLOOD_WINDOW seconds (sliding window kept
                         in a collections.deque).

Rules 2 and 3 look at different things on purpose: a scan touches many ports a
few times each, a flood hammers one port many times. That way an nmap scan does
not also raise a flood alert, and an hping3 flood does not raise a scan alert.

Every rule has a per-source cooldown so one attack burst produces one alert
instead of hundreds (which would also flood the collector and the log).

Alert wire format (UTF-8 over UDP):
    TIME: <ts>, SRC_IP: <ip>, EVENT: <name>, REASON: <text>|<hex HMAC-SHA256>

External code/tools: Scapy (https://scapy.net) for capture and parsing;
Python standard library hmac/hashlib/socket. Run as root (raw capture).
"""

import argparse
import hashlib
import hmac
import socket
import time
from collections import defaultdict, deque

from scapy.all import ICMP, IP, TCP, conf, get_if_addr, sniff

from nids_common import load_secret_key

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
COLLECTOR_IP = "127.0.0.1"   # collector runs on the same Debian VM by default
COLLECTOR_PORT = 5000

SCAN_THRESHOLD = 15          # unique ports ...
SCAN_WINDOW = 60.0           # ... within this many seconds
SCAN_COOLDOWN = 30.0         # at most one scan alert per source per 30 s

FLOOD_THRESHOLD = 50         # SYNs to one port ...
FLOOD_WINDOW = 5.0           # ... within this many seconds
FLOOD_COOLDOWN = 10.0        # at most one flood alert per source+port per 10 s

ICMP_COOLDOWN = 5.0          # at most one ICMP alert per source per 5 s

SECRET_KEY = None            # loaded from nids.key in main()
LOCAL_IPS = set()            # the sensor's own addresses; its outbound traffic is ignored

# ---------------------------------------------------------------------------
# Detection state
# ---------------------------------------------------------------------------
scan_tracker = defaultdict(dict)    # src_ip -> {dst_port: last time seen}
flood_tracker = defaultdict(deque)  # (src_ip, dst_port) -> deque of SYN times
last_alert = {}                     # (rule, key) -> time of last alert sent

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send_secure_alert(payload):
    """Sign the payload with HMAC-SHA256 and send it to the collector."""
    signature = hmac.new(SECRET_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    sock.sendto(f"{payload}|{signature}".encode("utf-8"), (COLLECTOR_IP, COLLECTOR_PORT))
    print(f"[*] Alert transmitted: {payload}")


def raise_alert(event, source_ip, reason, now):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    send_secure_alert(f"TIME: {timestamp}, SRC_IP: {source_ip}, EVENT: {event}, REASON: {reason}")


def cooldown_ok(rule, key, cooldown, now):
    """Return True (and record the alert) if this rule/key is not in cooldown."""
    last = last_alert.get((rule, key))
    if last is not None and now - last < cooldown:
        return False
    last_alert[(rule, key)] = now
    return True


def check_port_scan(source_ip, dst_port, now):
    ports = scan_tracker[source_ip]
    ports[dst_port] = now
    # Forget ports not touched within the window, so slow normal use over hours
    # does not add up to a "scan".
    for port in [p for p, seen in ports.items() if now - seen > SCAN_WINDOW]:
        del ports[port]
    if len(ports) >= SCAN_THRESHOLD and cooldown_ok("scan", source_ip, SCAN_COOLDOWN, now):
        raise_alert("TCP Port Scan", source_ip,
                    f"{len(ports)} unique ports targeted in {int(SCAN_WINDOW)}s", now)
        ports.clear()


def check_flood(source_ip, dst_port, now):
    window = flood_tracker[(source_ip, dst_port)]
    window.append(now)
    while window and now - window[0] > FLOOD_WINDOW:
        window.popleft()
    if len(window) >= FLOOD_THRESHOLD and cooldown_ok("flood", (source_ip, dst_port), FLOOD_COOLDOWN, now):
        raise_alert("Connection Flood", source_ip,
                    f"{len(window)} SYNs to port {dst_port} in {int(FLOOD_WINDOW)}s", now)
        window.clear()


def analyze_packet(packet):
    if not packet.haslayer(IP):
        return
    source_ip = packet[IP].src
    if source_ip in LOCAL_IPS:
        return  # ignore traffic this machine sends itself
    # Use the capture timestamp so windows reflect when packets actually arrived.
    now = float(getattr(packet, "time", time.time()))

    # Rule 1: ICMP Echo Request
    if packet.haslayer(ICMP) and packet[ICMP].type == 8:
        if cooldown_ok("icmp", source_ip, ICMP_COOLDOWN, now):
            raise_alert("ICMP Sweep", source_ip, "Ping detected", now)

    # Rules 2 and 3: pure SYN (connection attempt)
    elif packet.haslayer(TCP) and packet[TCP].flags == "S":
        dst_port = packet[TCP].dport
        check_port_scan(source_ip, dst_port, now)
        check_flood(source_ip, dst_port, now)


def main():
    global SECRET_KEY, COLLECTOR_IP, COLLECTOR_PORT
    parser = argparse.ArgumentParser(description="Mini NIDS sensor")
    parser.add_argument("-i", "--iface", help="interface to sniff (default: Scapy's default)")
    parser.add_argument("--collector", default=COLLECTOR_IP, help="collector IP")
    parser.add_argument("--port", type=int, default=COLLECTOR_PORT, help="collector UDP port")
    args = parser.parse_args()

    SECRET_KEY = load_secret_key()
    COLLECTOR_IP, COLLECTOR_PORT = args.collector, args.port
    iface = args.iface or conf.iface
    LOCAL_IPS.add(get_if_addr(iface))

    print(f"[*] Sensor initialized on {iface} (local IP {', '.join(LOCAL_IPS)}). "
          f"Sending HMAC-signed alerts to {COLLECTOR_IP}:{COLLECTOR_PORT}...")
    # filter="ip" so both ICMP and TCP reach the rules (filter="icmp" missed TCP).
    sniff(iface=iface, filter="ip", prn=analyze_packet, store=0)


if __name__ == "__main__":
    main()
