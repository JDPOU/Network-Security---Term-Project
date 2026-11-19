import sqlite3
import hashlib

def verify_chain():
    conn = sqlite3.connect('nids_alerts.db')
    cursor = conn.cursor()
    cursor.execute("SELECT id, timestamp, src_ip, event, reason, previous_hash, current_hash FROM alerts ORDER BY id ASC")
    rows = cursor.fetchall()

    if not rows:
        print("Database is empty.")
        return

    expected_previous = "0" * 64
    chain_intact = True

    for row in rows:
        row_id, t_stamp, s_ip, evt, rsn, prev_hash, stored_hash = row
        row_valid = True
        
        # 1. Check if the previous hash matches the chain
        if prev_hash != expected_previous:
            print(f"[!] CHAIN BROKEN at ID {row_id}: Previous hash mismatch!")
            print(f"    -> Expected Prev Hash : {expected_previous}")
            print(f"    -> Stored Prev Hash   : {prev_hash}")
            row_valid = False
            chain_intact = False
            
        # 2. Recalculate the current row's hash
        record_data = f"{t_stamp}{s_ip}{evt}{rsn}{prev_hash}"
        calculated_hash = hashlib.sha256(record_data.encode('utf-8')).hexdigest()
        
        # 3. Check if the data itself was altered
        if calculated_hash != stored_hash:
            print(f"[!] TAMPERING DETECTED at ID {row_id}: Payload signature mismatch!")
            print(f"    -> Compromised Data   : [Time: {t_stamp} | IP: {s_ip} | Event: {evt} | Reason: {rsn}]")
            print(f"    -> Calculated Hash    : {calculated_hash}")
            print(f"    -> Stored Hash        : {stored_hash}")
            row_valid = False
            chain_intact = False
            
            
        expected_previous = stored_hash

    print("-" * 60)
    if chain_intact:
        print("[SUCCESS] The entire log chain is valid and untampered.")
    else:
        print("[FAILED] Log integrity compromised. Review flagged records above.")

if __name__ == "__main__":
    verify_chain()
