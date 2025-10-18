# src/bench_sha.py
import sys
import os
import time
import itertools
import argparse

# make project root importable
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.parser import parse_shadow_file
from src.verify_passlib import verify_hash

def load_charset(path="data/charset.txt"):
    with open(path, "r", encoding="utf-8") as f:
        return list(f.read().strip())

def human_time(sec: float) -> str:
    if sec < 60:
        return f"{sec:.1f}s"
    m = int(sec // 60)
    s = sec - m*60
    return f"{m}m{int(s)}s"

def crack_single_entry(entry, charset, max_len=3, report_every=1000):
    passwd_field = entry["passwd_field"]
    username = entry["username"]
    attempts = 0
    start = time.perf_counter()
    last_report_attempts = 0

    try:
        for L in range(1, max_len+1):
            for tup in itertools.product(charset, repeat=L):
                candidate = ''.join(tup)
                attempts += 1

                if verify_hash(passwd_field, candidate):
                    elapsed = time.perf_counter() - start
                    print(f"CRACKED: username={username} password=\"{candidate}\" attempts={attempts} time={elapsed:.3f}s length={L}")
                    return candidate, attempts, elapsed

                if attempts % report_every == 0:
                    elapsed = time.perf_counter() - start
                    aps = attempts / elapsed if elapsed > 0 else 0.0
                    tried_in_this_length = attempts - last_report_attempts
                    last_report_attempts = attempts
                    # estimate remaining for full keyspace of lengths 1..max_len
                    # compute total candidates for lengths up to max_len:
                    total = sum(len(charset)**i for i in range(1, max_len+1))
                    remaining = max(0, total - attempts)
                    eta = remaining / aps if aps > 0 else float('inf')
                    print(f"[L={L}] tried {attempts} candidates — {aps:.2f} attempts/s (elapsed {human_time(elapsed)}) ETA {human_time(eta)}")
    except KeyboardInterrupt:
        elapsed = time.perf_counter() - start
        aps = attempts / elapsed if elapsed > 0 else 0.0
        print("\nInterrupted by user.")
        print(f"Progress: attempts={attempts} elapsed={human_time(elapsed)} attempts/sec={aps:.2f}")
        return None, attempts, elapsed

    elapsed = time.perf_counter() - start
    print(f"NOT FOUND after {attempts} attempts (elapsed {elapsed:.3f}s)")
    return None, attempts, elapsed

def main():
    ap = argparse.ArgumentParser(description="Cheap SHA benchmark (self-contained).")
    ap.add_argument("--report-every", type=int, default=1000, help="how many attempts between progress reports")
    ap.add_argument("--max-len", type=int, default=3, help="maximum password length to try (default 3)")
    ap.add_argument("--entry-index", type=int, default=0, help="index in data/shadow_test to attack (default 0 = first)")
    args = ap.parse_args()

    entries = parse_shadow_file("data/shadow_test")
    if not entries:
        print("No entries found in data/shadow_test")
        return

    if args.entry_index < 0 or args.entry_index >= len(entries):
        print("entry-index out of range. Available entries:", len(entries))
        return

    entry = entries[args.entry_index]
    charset = load_charset()
    total_candidates = sum(len(charset)**i for i in range(1, args.max_len+1))
    print(f"Running cheap-SHA benchmark against {entry['username']}")
    print(f"Charset length: {len(charset)} trying lengths 1..{args.max_len} (total {total_candidates} candidates)")
    print(f"report_every={args.report_every}")

    candidate, attempts, elapsed = crack_single_entry(entry, charset, max_len=args.max_len, report_every=args.report_every)
    print("RESULT: attempts=", attempts, " elapsed(s)=", elapsed)
    if elapsed > 0:
        print("ATTEMPTS/sec =", attempts/elapsed)

if __name__ == '__main__':
    main()
