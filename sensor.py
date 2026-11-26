from scapy.all import sniff, IP, ICMP, TCP
from collections import defaultdict, deque
import socket
import time
import hmac
import hashlib

COLLECTOR_IP = "127.0.0.1"
COLLECTOR_PORT = 5000
SECRET_KEY = b"nids_secret_key_2026"  # Must match the collector

# 1. Port Scan Tracker (unique destination ports per source IP)
scan_tracker = defaultdict(set)
SCAN_THRESHOLD = 15

# 2. Connection Flood Tracker (SYN packet timestamps per source IP)
flood_tracker = defaultdict(deque)
FLOOD_THRESHOLD = 50   # 50 SYN packets...
FLOOD_WINDOW = 5.0     # ...within 5 seconds

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def send_secure_alert(payload):
    h = hmac.new(SECRET_KEY, payload.encode('utf-8'), hashlib.sha256)
    signature = h.hexdigest()
    secure_message = f"{payload}|{signature}"
    sock.sendto(secure_message.encode('utf-8'), (COLLECTOR_IP, COLLECTOR_PORT))
    print(f"[*] Alert transmitted: {payload}")

def analyze_packet(packet):
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        now = time.time()

        # Rule 1: Detect ICMP Sweeps
        if packet.haslayer(ICMP) and packet[ICMP].type == 8:
            payload = f"TIME: {timestamp}, SRC_IP: {source_ip}, EVENT: ICMP Sweep, REASON: Ping detected"
            send_secure_alert(payload)

        # Rules 2 & 3: Detect TCP Connection Floods and Port Scans
        elif packet.haslayer(TCP) and packet[TCP].flags == "S":
            dst_port = packet[TCP].dport

            # --- Rule 2: Connection Flood (High-rate SYN packets) ---
            timestamps = flood_tracker[source_ip]
            timestamps.append(now)

            # Remove timestamps older than FLOOD_WINDOW
            while timestamps and (now - timestamps[0]) > FLOOD_WINDOW:
                timestamps.popleft()

            if len(timestamps) >= FLOOD_THRESHOLD:
                payload = (
                    f"TIME: {timestamp}, SRC_IP: {source_ip}, "
                    f"EVENT: Connection Flood, REASON: {FLOOD_THRESHOLD}+ SYN packets in {int(FLOOD_WINDOW)}s"
                )
                send_secure_alert(payload)
                timestamps.clear()
                scan_tracker[source_ip].clear()  # Prevent duplicate scan alert during flood
                return

            # --- Rule 3: TCP Port Scan (Many unique ports) ---
            scan_tracker[source_ip].add(dst_port)
            if len(scan_tracker[source_ip]) >= SCAN_THRESHOLD:
                payload = (
                    f"TIME: {timestamp}, SRC_IP: {source_ip}, "
                    f"EVENT: TCP Port Scan, REASON: {SCAN_THRESHOLD}+ unique ports targeted"
                )
                send_secure_alert(payload)
                scan_tracker[source_ip].clear()

print("[*] Sensor initialized. Monitoring for ICMP Sweeps, Port Scans, and Connection Floods...")
sniff(filter="ip", prn=analyze_packet, store=0)
