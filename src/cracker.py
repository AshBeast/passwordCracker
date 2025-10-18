#!/usr/bin/env python3
"""
cracker.py

Usage:
  python3 cracker.py <shadow_file> <username> <num_workers>

Features:
- Parallel brute force (3-char) using multiprocessing.Process workers.
- Live progress printed every second: attempts, attempts/sec, ETA.
- Clean shutdown on Ctrl+C.
- Writes CSV results_<username>_<workers>.csv
"""
from __future__ import annotations
import argparse
import os
import sys
import time
import math
import multiprocessing as mp
import signal
import re

# ------- charset / params -------
CHARSET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789"
    "@#%^&*()_+-=.,:;?"
)
CHARSET_SIZE = len(CHARSET)
PW_LEN = 3

# try optional libs
try:
    import crypt as _crypt
except Exception:
    _crypt = None

try:
    from passlib.context import CryptContext
    _PWD_CTX = CryptContext(schemes=["bcrypt", "sha512_crypt", "sha256_crypt", "md5_crypt"], deprecated="auto")
except Exception:
    _PWD_CTX = None

# ------- helpers -------
def parse_shadow(path, username):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts) >= 2 and parts[0] == username:
                fld = parts[1]
                if fld in ("", "!", "*"):
                    raise ValueError("no usable hash for user")
                return fld
    raise ValueError("username not found")

def idx_to_pass(idx, length=PW_LEN):
    base = CHARSET_SIZE
    out = []
    for _ in range(length):
        out.append(CHARSET[idx % base])
        idx //= base
    return "".join(reversed(out))

def verify_candidate(candidate, hash_field):
    if _crypt is not None:
        try:
            res = _crypt.crypt(candidate, hash_field)
            if res is not None and res == hash_field:
                return True
        except Exception:
            pass
    if _PWD_CTX is not None:
        try:
            return _PWD_CTX.verify(candidate, hash_field)
        except Exception:
            return False
    return False

# worker process
def worker_proc(start, end, hash_field, stop_event, attempts_val, winner_ns, flush_interval=2048):
    local = 0
    for i in range(start, end):
        if stop_event.is_set():
            break
        pw = idx_to_pass(i)
        try:
            ok = verify_candidate(pw, hash_field)
        except Exception:
            ok = False
        local += 1
        if ok:
            # publish local attempts and set winner
            with attempts_val.get_lock():
                attempts_val.value += local
            try:
                winner_ns.pw = pw
            except Exception:
                pass
            stop_event.set()
            return
        if local >= flush_interval:
            with attempts_val.get_lock():
                attempts_val.value += local
            local = 0
    if local:
        with attempts_val.get_lock():
            attempts_val.value += local

# monitor thread/process prints progress
def monitor_proc(total_space, attempts_val, stop_event, start_time, output_queue):
    prev = 0
    prev_t = start_time
    while not stop_event.is_set():
        time.sleep(1.0)
        now = time.time()
        with attempts_val.get_lock():
            cur = attempts_val.value
        dt = now - prev_t
        dcount = cur - prev
        if dt <= 0:
            aps = 0.0
        else:
            aps = dcount / dt
        elapsed = now - start_time
        overall_aps = cur / elapsed if elapsed > 0 else 0.0
        remaining = max(total_space - cur, 0)
        eta = remaining / overall_aps if overall_aps > 0 else float("inf")
        # print a compact progress line
        if math.isfinite(eta):
            eta_s = f"{int(eta)}s"
        else:
            eta_s = "inf"
        line = f"[progress] attempts={cur}/{total_space} elapsed={elapsed:.1f}s aps={overall_aps:.1f} recent={aps:.1f} ETA={eta_s}"
        output_queue.put(line)
        prev = cur
        prev_t = now
    # final print once more
    with attempts_val.get_lock():
        cur = attempts_val.value
    elapsed = time.time() - start_time
    overall_aps = cur / elapsed if elapsed > 0 else 0.0
    output_queue.put(f"[done] attempts={cur}/{total_space} elapsed={elapsed:.1f}s aps={overall_aps:.1f}")

def identify_scheme(hash_field):
    m = re.match(r"^\$([0-9abxy]{1,2})\$", hash_field)
    if m:
        tag = m.group(1)
        mapping = {"1": "md5_crypt", "5": "sha256_crypt", "6": "sha512_crypt", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "y": "yescrypt"}
        return mapping.get(tag, f"crypt_id_${tag}$")
    if _PWD_CTX is not None:
        try:
            s = _PWD_CTX.identify(hash_field)
            return s
        except Exception:
            pass
    return "unknown"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("shadow_file")
    ap.add_argument("username")
    ap.add_argument("workers", type=int)
    args = ap.parse_args()

    if not os.path.isfile(args.shadow_file):
        print("shadow file not found", file=sys.stderr); sys.exit(2)
    try:
        hash_field = parse_shadow(args.shadow_file, args.username)
    except Exception as e:
        print("Error:", e, file=sys.stderr); sys.exit(2)

    scheme = identify_scheme(hash_field)
    total_space = CHARSET_SIZE ** PW_LEN

    print(f"User={args.username} scheme={scheme} charset={CHARSET_SIZE} pwlen={PW_LEN} total={total_space} workers={args.workers}")

    ctx = mp.get_context()
    stop_event = ctx.Event()
    attempts_val = ctx.Value('L', 0)
    manager = ctx.Manager()
    winner_ns = manager.Namespace()
    winner_ns.pw = None
    output_q = manager.Queue()

    # split ranges
    base = total_space // args.workers
    rem = total_space % args.workers
    ranges = []
    s = 0
    for i in range(args.workers):
        chunk = base + (1 if i < rem else 0)
        e = s + chunk
        ranges.append((s, e))
        s = e

    procs = []
    # start workers
    for (st, en) in ranges:
        p = ctx.Process(target=worker_proc, args=(st, en, hash_field, stop_event, attempts_val, winner_ns))
        p.start()
        procs.append(p)

    # start monitor
    start_time = time.time()
    mon = ctx.Process(target=monitor_proc, args=(total_space, attempts_val, stop_event, start_time, output_q))
    mon.start()

    # setup signal handling to allow Ctrl+C to stop nicely
    def _sigint(signum, frame):
        print("\n[main] SIGINT received, stopping workers...", flush=True)
        stop_event.set()
    signal.signal(signal.SIGINT, _sigint)

    try:
        # print monitor messages as they come
        while True:
            try:
                line = output_q.get(timeout=0.5)
                print(line, flush=True)
            except Exception:
                pass
            # if stop_event set and all procs done -> break
            if stop_event.is_set() and not any(p.is_alive() for p in procs):
                break
            # if no procs alive, break
            if not any(p.is_alive() for p in procs) and not mon.is_alive():
                break
            # exit early if winner found
            if winner_ns.pw is not None:
                stop_event.set()
                # wait a moment for attempts to flush
                time.sleep(0.1)
                break
    finally:
        # ensure processes terminated
        stop_event.set()
        for p in procs:
            if p.is_alive():
                p.join(timeout=0.2)
                if p.is_alive():
                    p.terminate()
                    p.join()
        if mon.is_alive():
            mon.join(timeout=0.2)
            if mon.is_alive():
                mon.terminate()
                mon.join()

    elapsed = time.time() - start_time
    with attempts_val.get_lock():
        attempts = attempts_val.value
    found_pw = winner_ns.pw
    aps = attempts / elapsed if elapsed > 0 else 0.0

    print("\n=== RESULT ===")
    print("found:", bool(found_pw))
    print("password:", found_pw)
    print(f"attempts: {attempts}/{total_space}")
    print(f"elapsed: {elapsed:.3f} s  attempts/sec: {aps:.2f}")

    # append results to a single per-user CSV (header created only once)
    out_csv = f"results_{args.username}.csv"
    need_header = not os.path.exists(out_csv)

    with open(out_csv, "a", encoding="utf-8") as fh:
        if need_header:
            fh.write("workers,found,password,attempts,elapsed,attempts_per_sec,total_space\n")
        # format booleans as TRUE/FALSE and limits for numeric precision
        found_str = "TRUE" if found_pw else "FALSE"
        pw_str = found_pw if found_pw is not None else ""
        fh.write(f"{args.workers},{found_str},{pw_str},{attempts},{elapsed:.3f},{aps:.2f},{total_space}\n")

    print("wrote", out_csv)


if __name__ == "__main__":
    try:
        mp.set_start_method("spawn", force=False)
    except RuntimeError:
        pass
    main()
