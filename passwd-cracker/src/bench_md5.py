# src/bench_md5.py
import sys, os, time, itertools
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.parser import parse_shadow_file
from src.verify_passlib import verify_hash

def load_charset(path="data/charset.txt"):
    with open(path, "r", encoding="utf-8") as f:
        return list(f.read().strip())

def crack_single_entry(entry, charset, max_len=3, report_every=50000):
    passwd_field = entry["passwd_field"]
    username = entry["username"]
    attempts = 0
    start = time.perf_counter()

    for L in range(1, max_len+1):
        for tup in itertools.product(charset, repeat=L):
            candidate = ''.join(tup)
            attempts += 1
            if verify_hash(passwd_field, candidate):
                elapsed = time.perf_counter() - start
                print(f"CRACKED: username={username} password='{candidate}' attempts={attempts} time={elapsed:.3f}s length={L}")
                return candidate, attempts, elapsed
            if attempts % report_every == 0:
                elapsed = time.perf_counter() - start
                print(f"[L={L}] tried {attempts} candidates — {attempts/elapsed:.2f} attempts/s (elapsed {elapsed:.2f}s)")
    elapsed = time.perf_counter() - start
    print(f"NOT FOUND after {attempts} attempts (elapsed {elapsed:.3f}s)")
    return None, attempts, elapsed

def main():
    entries = parse_shadow_file("data/shadow_test")
    if len(entries) < 3:
        print("Expecting at least 3 entries (sha256, sha512, md5) in data/shadow_test")
        return

    md5_entry = entries[2]
    charset = load_charset("data/charset.txt")
    print("Running MD5 benchmark (fast) against", md5_entry["username"])
    candidate, attempts, elapsed = crack_single_entry(md5_entry, charset, max_len=3, report_every=5000)
    print("RESULT: attempts=", attempts, " elapsed(s)=", elapsed)
    if elapsed > 0:
        print("ATTEMPTS/sec =", attempts/elapsed)

if __name__ == "__main__":
    main()
