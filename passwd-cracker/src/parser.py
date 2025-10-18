# src/parser.py
from typing import Dict, List

def parse_shadow_line(line: str) -> Dict:
    """
    Parse a simple shadow-like line into components.
    Expects format: username:passwd_field:... (we only use username & passwd_field)
    """
    parts = line.strip().split(':')
    if len(parts) < 2:
        raise ValueError("Malformed line (need at least two :-separated fields)")
    username = parts[0]
    passwd_field = parts[1]

    # passwd_field usually like: $id$salt$hash... or maybe other formats
    if passwd_field.startswith('$'):
        toks = passwd_field.split('$')
        # split results like ['', id, salt, rest...]
        if len(toks) >= 3:
            algo_id = toks[1]
            salt = toks[2]
            hash_tail = '$'.join(toks[3:]) if len(toks) > 3 else ''
        else:
            algo_id, salt, hash_tail = None, None, None
    else:
        algo_id, salt, hash_tail = None, None, passwd_field

    return {
        'username': username,
        'passwd_field': passwd_field,
        'algo_id': algo_id,
        'salt': salt,
        'hash_tail': hash_tail
    }

def parse_shadow_file(path: str) -> List[Dict]:
    with open(path, 'r', encoding='utf-8') as f:
        return [parse_shadow_line(l) for l in f if l.strip()]