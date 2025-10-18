# src/bruteforce_mp.py
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import time
import itertools
from multiprocessing import Process, Queue
from src.parser import parse_shadow_file
from src.verify_passlib import verify_hash

def load_charset(path="data/charset.txt"):
    with open(path, "r", encoding="utf-8") as f:
        return list(f.read().strip())

def worker_loop(prefixes, entry, charset, max_len, report_every, q_out, worker_id):
    passwd_field = entry["passwd_field"]
    attempts = 0
    start = time.perf_counter()

    # For each prefix assigned to this worker, generate candidates that start with it
    for pref in prefixes:
        # lengths from 1..max_len
        for L in range(1, max_len+1):
            # If prefix length > L then skip (possible when using multi-char prefixes)
            if len(pref) > L:
                continue
            # remaining positions to fill
            rem = L - len(pref)
            if rem == 0:
                candidate = pref
                attempts += 1
                if verify_hash(passwd_field, candidate):
                    elapsed = time.perf_counter() - start
                    q_out.put(("FOUND", worker_id, candidate, attempts, elapsed))
                    return
                if attempts % report_every == 0:
                    q_out.put(("PROGRESS", worker_id, attempts, time.perf_counter() - start))
                continue

            # iterate product over remaining positions
            for tup in itertools.product(charset, repeat=rem):
                candidate = pref + ''.join(tup)
                attempts += 1
                if verify_hash(passwd_field, candidate):
                    elapsed = time.perf_counter() - start
                    q_out.put(("FOUND", worker_id, candidate, attempts, elapsed))
                    return
                if attempts % report_every == 0:
                    q_out.put(("PROGRESS", worker_id, attempts, time.perf_counter() - start))

    # finished without finding
    q_out.put(("DONE", worker_id, attempts, time.perf_counter() - start))

def partition_prefixes(charset, n_workers):
    # simple equal-ish split: split charset characters among workers
    per = len(charset) // n_workers
    parts = []
    for i in range(n_workers):
        start = i*per
        end = (i+1)*per if i < n_workers-1 else len(charset)
        parts.append(charset[start:end])
    return parts

def run_mp(entry_index=2, max_len=3, n_workers=4, report_every=50000):
    entries = parse_shadow_file("data/shadow_test")
    entry = entries[entry_index]
    charset = load_charset()

    prefixes_parts = partition_prefixes(charset, n_workers)

    q = Queue()
    procs = []
    start = time.perf_counter()
    for i in range(n_workers):
        # convert single-char prefixes to list of strings like ['A','B',...]
        prefixes = prefixes_parts[i]
        p = Process(target=worker_loop, args=(prefixes, entry, charset, max_len, report_every, q, i))
        p.start()
        procs.append(p)

    total_attempts = 0
    found = False
    found_info = None
    active = len(procs)
    last_report_time = time.perf_counter()
    while active > 0:
        msg = q.get()
        typ = msg[0]
        if typ == "PROGRESS":
            _, worker_id, attempts, elapsed = msg
            # aggregate (approx) - this is per-worker incremental info
            print(f"[worker {worker_id}] attempts={attempts} elapsed={elapsed:.2f}s")
        elif typ == "FOUND":
            _, worker_id, candidate, attempts, elapsed = msg
            total_time = time.perf_counter() - start
            print(f"FOUND by worker {worker_id}: {candidate} (worker attempts={attempts}) total_elapsed={total_time:.3f}s")
            found = True
            found_info = (candidate, attempts, total_time, worker_id)
            break
        elif typ == "DONE":
            _, worker_id, attempts, elapsed = msg
            print(f"worker {worker_id} DONE attempts={attempts} elapsed={elapsed:.2f}s")
            active -= 1

    # terminate all processes
    for p in procs:
        if p.is_alive():
            p.terminate()
        p.join()

    total_elapsed = time.perf_counter() - start
    if found:
        print("SUCCESS:", found_info)
    else:
        print("NOT FOUND (all workers done). total_elapsed=", total_elapsed)

if __name__ == "__main__":
    # usage: python -m src.bruteforce_mp [n_workers] [entry_index]
    import sys
    n_workers = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    entry_index = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    run_mp(entry_index=entry_index, max_len=3, n_workers=n_workers, report_every=50000)
