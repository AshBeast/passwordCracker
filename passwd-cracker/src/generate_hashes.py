# src/generate_hashes.py
# Generates reproducible test entries (one per algorithm) into data/shadow_test
from passlib.hash import sha256_crypt, sha512_crypt, md5_crypt
import os

os.makedirs("data", exist_ok=True)

password = "aA!"   # chosen 3-char test password (document this in report)
out_lines = []

# SHA-256 ($5$)
h = sha256_crypt.using(salt="SALT2561", rounds=1000).hash(password)
out_lines.append(f"test_sha256:{h}:::::::\n")

# SHA-512 ($6$)
h = sha512_crypt.using(salt="SALT5121").hash(password)
out_lines.append(f"test_sha512:{h}:::::::\n")

# MD5 ($1$)
h = md5_crypt.using(salt="SALTMD51").hash(password)
out_lines.append(f"test_md5:{h}:::::::\n")

# Write file
with open("data/shadow_test", "w", encoding="utf-8") as f:
    f.writelines(out_lines)

print("WROTE data/shadow_test with entries for sha256, sha512, md5")
print("Preview:")
with open("data/shadow_test","r",encoding="utf-8") as f:
    for i,line in enumerate(f):
        print(i+1, line.strip())


s = open('src/generate_hashes.py').read()
s = s.replace("sha256_crypt.using(salt=\"SALT2561\").hash(password)",
              "sha256_crypt.using(salt=\"SALT2561\", rounds=1000).hash(password)")
open('src/generate_hashes.py','w').write(s)
print("patched src/generate_hashes.py (sha256 rounds=1000); backup at src/generate_hashes.py.bak")