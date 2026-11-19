from scapy.all import sniff, IP, ICMP, TCP
from collections import defaultdict
import socket
import time
import hmac
import hashlib

COLLECTOR_IP = "127.0.0.1" 
COLLECTOR_PORT = 5000
SECRET_KEY = b"nids_secret_key_2026" # Must match the collector!

# Track IPs and the unique ports they attempt to access
scan_tracker = defaultdict(set)
SCAN_THRESHOLD = 15 # Alert if a single IP hits 15+ unique ports
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

def send_secure_alert(payload):
    # Generate the SHA256 HMAC signature
    h = hmac.new(SECRET_KEY, payload.encode('utf-8'), hashlib.sha256)
    signature = h.hexdigest()

    # Combine and send
    secure_message = f"{payload}|{signature}"
    sock.sendto(secure_message.encode('utf-8'), (COLLECTOR_IP, COLLECTOR_PORT))
    print(f"[*] Alert transmitted: {payload}")

def analyze_packet(packet):
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

        # 1. Detect ICMP Sweeps
        if packet.haslayer(ICMP) and packet[ICMP].type == 8:
            payload = f"TIME: {timestamp}, SRC_IP: {source_ip}, EVENT: ICMP Sweep, REASON: Ping detected"
            send_secure_alert(payload)

        # 2. Detect TCP Port Scans
        elif packet.haslayer(TCP):
            # Check if it is a SYN packet (initiating a connection)
            if packet[TCP].flags == "S":
                dst_port = packet[TCP].dport
                scan_tracker[source_ip].add(dst_port)

                # Trigger alert if the threshold is met
                if len(scan_tracker[source_ip]) >= SCAN_THRESHOLD:
                    payload = f"TIME: {timestamp}, SRC_IP: {source_ip}, EVENT: TCP Port Scan, REASON: {SCAN_THRESHOLD}+ unique ports targeted"
                    send_secure_alert(payload)
                    
                    # Reset the tracker for this IP to prevent endless duplicate alerts
                    scan_tracker[source_ip].clear()

print("[*] Sensor initialized. Sniffing for TCP and ICMP traffic with HMAC enabled...")
# Changed the filter to "ip" so it catches both ICMP and TCP traffic
sniff(filter="ip", prn=analyze_packet, store=0)
