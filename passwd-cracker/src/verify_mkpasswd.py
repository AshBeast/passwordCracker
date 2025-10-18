# src/verify_mkpasswd.py
import subprocess, shlex

# map friendly ids to mkpasswd method names you used earlier
METHOD_BY_TOKEN = {
    # if you used mkpasswd -m yescrypt -> token might be 'y' or other; to be safe,
    # prefer using your methods.csv metadata. If not available, try this fallback.
    '1': 'md5crypt',     # classic $1$
    '5': 'sha-256',      # $5$
    '6': 'sha-512',      # $6$
    # bcrypt tokens are like '2b' or '2y' — detect contains '2'
}

def verify_with_mkpasswd(method_name: str, salt: str, candidate: str, expected_passwd_field: str) -> bool:
    """
    Recompute using mkpasswd and compare the passwd_field.
    method_name = e.g. 'yescrypt', 'bcrypt', 'sha-256', 'sha-512', 'md5'
    """
    # build command similar to how you generated the test hashes
    # Using printf to supply password on stdin (-s) and fixed salt (-S)
    cmd = f"mkpasswd -m {shlex.quote(method_name)} -S {shlex.quote(salt)} -s"
    p = subprocess.Popen(cmd, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = p.communicate(candidate)
    if p.returncode != 0:
        raise RuntimeError(f"mkpasswd failed: {err.strip()}")
    # mkpasswd prints something like: $id$salt$hash
    produced = out.strip()
    return produced == expected_passwd_field
