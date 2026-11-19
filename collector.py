import socket
import hmac
import hashlib
import sqlite3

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

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((IP, PORT))
print(f"[*] Secure Collector active and logging to SQLite on port {PORT}...")

def verify_hmac(payload, received_signature):
    expected_mac = hmac.new(SECRET_KEY, payload.encode('utf-8'), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_mac, received_signature)

def parse_and_log(payload):
    try:
        # Extract fields from the payload string
        parts = payload.split(', ')
        t_stamp = parts[0].split(': ', 1)[1]
        s_ip = parts[1].split(': ', 1)[1]
        evt = parts[2].split(': ', 1)[1]
        rsn = parts[3].split(': ', 1)[1]

        # Fetch the hash of the last entry (or use a genesis hash of 64 zeros)
        cursor.execute("SELECT current_hash FROM alerts ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        previous_hash = row[0] if row else "0" * 64

        # Calculate the new hash using the event data + previous hash
        record_data = f"{t_stamp}{s_ip}{evt}{rsn}{previous_hash}"
        current_hash = hashlib.sha256(record_data.encode('utf-8')).hexdigest()

        # Insert into database
        cursor.execute('''
            INSERT INTO alerts (timestamp, src_ip, event, reason, previous_hash, current_hash)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (t_stamp, s_ip, evt, rsn, previous_hash, current_hash))
        conn.commit()
        print(f"[LOGGED] {evt} from {s_ip}")
        
    except Exception as e:
        print(f"[DB ERROR] Failed to log alert: {e}")

while True:
    data, addr = sock.recvfrom(2048)
    try:
        payload, signature = data.decode('utf-8').rsplit('|', 1)
        if verify_hmac(payload, signature):
            parse_and_log(payload)
        else:
            print(f"[WARNING] Invalid HMAC from {addr}!")
    except ValueError:
         print(f"[WARNING] Malformed data from {addr}!")
