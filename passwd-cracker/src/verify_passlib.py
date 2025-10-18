# src/verify_passlib.py
"""
Simple passlib-based verifier used for development/testing.
Tries to detect the hashing scheme from the passwd_field and verify a candidate.
Supported: sha256_crypt ($5$), sha512_crypt ($6$), md5_crypt ($1$), bcrypt ($2b$ / $2y$).
"""
from passlib.hash import sha256_crypt, sha512_crypt, md5_crypt, bcrypt as bcrypt_hash
from typing import Optional

ALGO_MAP = {
    '5': sha256_crypt,
    'sha-256': sha256_crypt,
    'sha256': sha256_crypt,
    '6': sha512_crypt,
    'sha-512': sha512_crypt,
    'sha512': sha512_crypt,
    '1': md5_crypt,
    'md5': md5_crypt,
    '2b': bcrypt_hash,
    '2y': bcrypt_hash,
    'bcrypt': bcrypt_hash,
}

def _detect_token(passwd_field: str) -> Optional[str]:
    if not passwd_field:
        return None
    if passwd_field.startswith('$'):
        parts = passwd_field.split('$')
        if len(parts) >= 2 and parts[1]:
            return parts[1]
    # fallback heuristics
    if passwd_field.startswith('$2'):
        # bcrypt-style starts with $2b$ or $2y$
        return passwd_field.split('$')[1]
    return None

def verify_hash(passwd_field: str, candidate: str) -> bool:
    """
    Return True if candidate matches passwd_field. Handles several common unix-style hashes.
    """
    if not passwd_field:
        return False

    token = _detect_token(passwd_field)
    if token:
        alg = ALGO_MAP.get(token)
        if alg:
            try:
                return alg.verify(candidate, passwd_field)
            except Exception:
                # fall through to trying other algos
                pass

    # fallback: try all known algorithms
    for name, alg in ALGO_MAP.items():
        try:
            if alg.verify(candidate, passwd_field):
                return True
        except Exception:
            continue

    return False
