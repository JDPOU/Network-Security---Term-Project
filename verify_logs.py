#!/usr/bin/env python3
"""
verify_logs.py - Forensic audit of the Mini NIDS hash-chained alert log.

Walks nids_alerts.db from row 1 and, for every row:
  * recomputes current_hash from the row's fields + previous_hash
    -> mismatch means the row's contents were modified  (TAMPERING DETECTED)
  * checks previous_hash equals the prior row's current_hash
    -> mismatch means a row was deleted or inserted     (CHAIN BROKEN)
  * checks the row ID follows the previous one
    -> a gap means rows were deleted                    (ID GAP)

A plain SHA-256 chain cannot show that rows were removed from the END of the
log, or that an attacker rewrote every hash after their edit. To catch those,
write down the "Latest Chain Hash" from the collector dashboard somewhere the
attacker can't reach, and pass it with --expect-head.

Exit code: 0 = intact, 1 = integrity failure, 2 = database missing/empty.
"""

import argparse
import os
import sqlite3
import sys

from nids_common import GENESIS_HASH, compute_record_hash


def verify_chain(db_path, expect_head=None):
    if not os.path.exists(db_path):
        print(f"Database not found: {db_path}")
        return 2
    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        "SELECT id, timestamp, src_ip, event, reason, previous_hash, current_hash "
        "FROM alerts ORDER BY id ASC"
    ).fetchall()
    conn.close()

    if not rows:
        print("Database is empty.")
        return 2

    expected_previous = GENESIS_HASH
    previous_id = 0
    chain_intact = True

    for row_id, t_stamp, s_ip, evt, rsn, prev_hash, stored_hash in rows:
        row_valid = True

        # 0. Row IDs should be consecutive (AUTOINCREMENT never reuses IDs).
        if row_id != previous_id + 1:
            missing = f"{previous_id + 1}" if row_id == previous_id + 2 else f"{previous_id + 1}-{row_id - 1}"
            print(f"[!] ID GAP before ID {row_id}: record(s) {missing} missing (deleted?)")
            row_valid = chain_intact = False

        # 1. Link to the previous row.
        if prev_hash != expected_previous:
            print(f"[!] CHAIN BROKEN at ID {row_id}: Previous hash mismatch!")
            print(f"    -> Expected Prev Hash : {expected_previous}")
            print(f"    -> Stored Prev Hash   : {prev_hash}")
            row_valid = chain_intact = False

        # 2. Recalculate this row's hash to detect edited contents.
        calculated_hash = compute_record_hash(t_stamp, s_ip, evt, rsn, prev_hash)
        if calculated_hash != stored_hash:
            print(f"[!] TAMPERING DETECTED at ID {row_id}: Payload signature mismatch!")
            print(f"    -> Compromised Data   : [Time: {t_stamp} | IP: {s_ip} | Event: {evt} | Reason: {rsn}]")
            print(f"    -> Calculated Hash    : {calculated_hash}")
            print(f"    -> Stored Hash        : {stored_hash}")
            row_valid = chain_intact = False

        if row_valid:
            print(f"[OK] Record ID {row_id} verified.")

        expected_previous = stored_hash
        previous_id = row_id

    head = rows[-1][6]
    print("-" * 60)
    print(f"Records checked : {len(rows)}")
    print(f"Chain head hash : {head}")
    if expect_head and head != expect_head.strip().lower():
        print("[!] HEAD MISMATCH: latest hash differs from the recorded value "
              "(records removed from the end, or the chain was rewritten).")
        chain_intact = False

    if chain_intact:
        print("[SUCCESS] The entire log chain is valid and untampered.")
        return 0
    print("[FAILED] Log integrity compromised. Review flagged records above.")
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Audit the Mini NIDS hash-chained log")
    parser.add_argument("--db", default="nids_alerts.db")
    parser.add_argument("--expect-head", help="chain head hash recorded earlier (from the dashboard)")
    args = parser.parse_args()
    sys.exit(verify_chain(args.db, args.expect_head))
