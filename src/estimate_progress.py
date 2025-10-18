#!/usr/bin/env python3
# estimate_progress.py
# Usage: python3 estimate_progress.py <shadow_file> <username> [samples]
# Example: python3 estimate_progress.py shadow_copy test_sha256

import sys, subprocess, time, re

CHARSET_SIZE = 79
PW_LEN = 3
TOTAL_SPACE = CHARSET_SIZE ** PW_LEN

# small passlib fallback - only import if available
try:
    from passlib.context import CryptContext
    PWD_CTX = CryptContext(schemes=["bcrypt","sha512_crypt","sha256_crypt","md5_crypt"], deprecated="auto")
except Exception:
    PWD_CTX = None

def parse_shadow(shadow_path, username):
    with open(shadow_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.rstrip("\n").split(":")
            if len(parts)>=2 and parts[0]==username:
                fld = parts[1]
                if fld in ("", "!", "*"):
                    raise ValueError("no usable hash for user")
                return fld
    raise ValueError("username not found in shadow file")

def parse_time_hms(s):
    """
    Parse time strings like:
      - mm:ss
      - hh:mm:ss
      - dd-hh:mm:ss
      - and with fractional seconds in the last field, e.g. 00:00:00.36
    Returns total seconds as float.
    """
    s = (s or "").strip()
    if not s:
        return 0.0
    days = 0
    if "-" in s:
        d, rest = s.split("-", 1)
        try:
            days = int(d)
        except ValueError:
            days = 0
        s = rest
    parts = s.split(":")
    # last part may be float (seconds with fraction)
    try:
        if len(parts) == 3:
            h = int(parts[0])
            m = int(parts[1])
            sec = float(parts[2])
            total = h*3600 + m*60 + sec
        elif len(parts) == 2:
            m = int(parts[0])
            sec = float(parts[1])
            total = m*60 + sec
        else:
            # single number (could be fractional)
            total = float(parts[0])
    except Exception:
        # fallback: try to coerce any non-numeric parts by removing non-digits except dot
        cleaned = []
        for p in parts:
            cleaned_p = re.sub(r"[^0-9.]+", "", p)
            cleaned.append(cleaned_p if cleaned_p else "0")
        try:
            if len(cleaned) == 3:
                total = int(cleaned[0])*3600 + int(cleaned[1])*60 + float(cleaned[2])
            elif len(cleaned) == 2:
                total = int(cleaned[0])*60 + float(cleaned[1])
            else:
                total = float(cleaned[0])
        except Exception:
            return 0.0
    total += days * 86400
    return float(total)

def sum_cpu_seconds_for_cracker():
    try:
        p = subprocess.check_output(["pgrep","-f","cracker.py"])
    except subprocess.CalledProcessError:
        return [],0.0,0.0  # no processes
    pids = p.decode().strip().split()
    total_cpu = 0.0
    total_elapsed = 0.0
    for pid in pids:
        # ps TIME gives cumulative CPU time for the process (may include fractional seconds)
        try:
            out = subprocess.check_output(["ps","-p",pid,"-o","time="]).decode().strip()
        except subprocess.CalledProcessError:
            out = ""
        cpu_sec = parse_time_hms(out)
        total_cpu += cpu_sec
        # ps ELAPSED/ETIME gives wall elapsed for that pid (may be dd-HH:MM:SS)
        try:
            et = subprocess.check_output(["ps","-p",pid,"-o","etime="]).decode().strip()
        except subprocess.CalledProcessError:
            et = ""
        elapsed_sec = parse_time_hms(et)
        # take the max elapsed among processes as approximate run duration
        if elapsed_sec > total_elapsed:
            total_elapsed = elapsed_sec
    return pids, total_cpu, total_elapsed

def measure_verify_time(hash_field, samples=5):
    # quickly measure average verify time (wall seconds) using passlib verify if available
    if PWD_CTX is None:
        print("passlib not available; cannot measure verify time.", file=sys.stderr)
        return None
    # warmup
    try:
        PWD_CTX.verify("ABC", hash_field)
    except Exception:
        pass
    N = max(1, samples)
    t0 = time.perf_counter()
    succeeded = 0
    for _ in range(N):
        try:
            PWD_CTX.verify("ABC", hash_field)
            succeeded += 1
        except Exception:
            # if verification raises, still count time but it's likely unsupported
            pass
    t1 = time.perf_counter()
    avg = (t1 - t0) / N
    return avg, succeeded

def main():
    if len(sys.argv) < 3:
        print("Usage: python3 estimate_progress.py <shadow_file> <username> [samples]")
        sys.exit(1)
    shadow = sys.argv[1]
    user = sys.argv[2]
    samples = int(sys.argv[3]) if len(sys.argv) >= 4 else 5

    try:
        hash_field = parse_shadow(shadow, user)
    except Exception as e:
        print("ERROR reading shadow:", e)
        sys.exit(2)

    pids, total_cpu_sec, elapsed_wall = sum_cpu_seconds_for_cracker()
    if not pids:
        print("No running cracker.py processes found (pgrep -f cracker.py returned nothing).")
        print("If the run is under a different name, adapt the script or run pgrep -af python to locate it.")
        sys.exit(0)

    print("Found cracker.py PIDs:", " ".join(pids))
    print(f"Total cumulative CPU seconds (sum of TIME across PIDs): {total_cpu_sec:.1f}s")
    print(f"Approx wall elapsed (max ETIME among PIDs): {elapsed_wall:.1f}s")

    # measure average verify time
    v = measure_verify_time(hash_field, samples)
    if v is None:
        print("Could not measure verify time (passlib not available or unsupported hash).")
        print("You can still approximate progress by total_cpu_sec * (attempts/sec per cpu) if you know that number.")
        sys.exit(0)
    avg_verify, succ = v
    print(f"Measured avg verify wall-time over {samples} samples: {avg_verify:.4f}s (successes: {succ}/{samples})")

    # estimate attempts done
    # Using: attempts_done ≈ total_cpu_seconds / avg_verify_time
    if avg_verify <= 0:
        print("avg_verify is zero; cannot estimate.")
        sys.exit(0)
    attempts_done = total_cpu_sec / avg_verify
    if attempts_done > TOTAL_SPACE:
        attempts_done = TOTAL_SPACE
    pct = attempts_done / TOTAL_SPACE * 100.0

    print("\nESTIMATE:")
    print(f"Estimated attempts done: {int(attempts_done)} / {TOTAL_SPACE} ({pct:.2f}%)")

    # estimate remaining CPU seconds and wall time assuming busy_cores = total_cpu_sec / elapsed_wall
    busy_cores = 1
    if elapsed_wall > 0:
        busy_cores = max(1, int(round(total_cpu_sec / elapsed_wall)))
    remaining_attempts = TOTAL_SPACE - attempts_done
    remaining_cpu_sec = remaining_attempts * avg_verify
    est_wall_remaining = remaining_cpu_sec / busy_cores if busy_cores > 0 else float("inf")

    print(f"Estimated remaining attempts: {int(remaining_attempts)}")
    print(f"Estimated remaining CPU seconds: {remaining_cpu_sec:.1f}s")
    print(f"Estimated busy cores (approx): {busy_cores}")
    if est_wall_remaining < 1e9:
        print(f"Estimated wall time remaining (approx): {est_wall_remaining:.1f}s ({est_wall_remaining/60:.1f} min)")
    else:
        print("Estimated wall time remaining: unknown (division error)")

if __name__ == '__main__':
    main()
