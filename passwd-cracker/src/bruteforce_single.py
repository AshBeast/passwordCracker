# src/bruteforce_single.py
import time
import itertools
from src.parser import parse_shadow_file
from src.verify_passlib import verify_hash

def load_charset(path="data/charset.txt"):
    with open(path, "r", encoding="utf-8") as f:
        s = f.read().strip()
    return list(s)

def crack_single_entry(entry, charset, max_len=3, report_every=50000):
    passwd_field = entry["passwd_field"]
    username = entry["username"]
    attempts = 0
    start = time.perf_counter()

    # iterate lengths 1..max_len (you can change to only length=max_len if desired)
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
                print(f"tried {attempts} candidates so far (elapsed {elapsed:.2f}s)")
    elapsed = time.perf_counter() - start
    print(f"NOT FOUND after {attempts} attempts (elapsed {elapsed:.3f}s)")
    return None, attempts, elapsed

def main():
    entries = parse_shadow_file("data/shadow_test")
    if not entries:
        print("no entries found in data/shadow_test")
        return

    # choose the entry to attack (0 = first). Extend later for all entries.
    entry = entries[0]

    charset = load_charset("data/charset.txt")
    print(f"Loaded charset length={len(charset)}. Cracking up to length=3 (79^3 = {79**3} candidates).")

    candidate, attempts, elapsed = crack_single_entry(entry, charset, max_len=3, report_every=50000)
    if candidate:
        print("SUCCESS")
    else:
        print("FAILED to find a match")

if __name__ == "__main__":
    main()
