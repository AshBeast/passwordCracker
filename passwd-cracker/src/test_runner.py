# src/test_runner.py
# Minimal test runner that uses package imports and passlib verifier.
from src.parser import parse_shadow_file
from src.verify_passlib import verify_hash

def main():
    entries = parse_shadow_file('data/shadow_test')
    if not entries:
        print("NO entries parsed")
        return

    # test the first entry (you can extend later)
    entry = entries[0]
    passwd_field = entry['passwd_field']
    candidate = 'aA!'  # same password used to generate test hashes

    ok = verify_hash(passwd_field, candidate)
    print("username:", entry['username'])
    print("passwd_field:", passwd_field)
    print("verified:", ok)

if __name__ == "__main__":
    main()
