"""Encrypt picks.json -> picks.enc using AES-256-GCM with the key in key.txt (base64url)."""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
src = sys.argv[1] if len(sys.argv) > 1 else 'picks.json'
keyfile = sys.argv[2] if len(sys.argv) > 2 else 'key.txt'
if not os.path.exists(keyfile):
    open(keyfile, 'w').write(base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('='))
k = open(keyfile).read().strip()
key = base64.urlsafe_b64decode(k + '=' * (-len(k) % 4))
iv = os.urandom(12)
pt = json.dumps(json.load(open(src)), separators=(',', ':')).encode()
ct = AESGCM(key).encrypt(iv, pt, None)
b = lambda x: base64.b64encode(x).decode()
json.dump({'v': 1, 'iv': b(iv), 'ct': b(ct)}, open('picks.enc', 'w'))
print('wrote picks.enc', len(ct), 'bytes')
