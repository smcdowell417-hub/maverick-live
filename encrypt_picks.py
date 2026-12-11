"""Encrypt picks.json -> picks.enc for Maverick Live (format v2).

Uses only the PUBLIC key in pubkey.json, so whoever runs this can lock picks
but can never unlock them. The matching private key lives only in Seth's link
(after the #) and is never stored in this repo or anywhere else.

Scheme: ephemeral ECDH P-256 -> HKDF-SHA256 (info "maverick-live v2") -> AES-256-GCM.
Usage: python3 encrypt_picks.py [picks.json]
"""
import base64, json, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

here = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, 'picks.json')
ub = lambda s: base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
pj = json.load(open(os.path.join(here, 'pubkey.json')))
recipient = ec.EllipticCurvePublicNumbers(int.from_bytes(ub(pj['x']), 'big'),
                                          int.from_bytes(ub(pj['y']), 'big'),
                                          ec.SECP256R1()).public_key()
eph = ec.generate_private_key(ec.SECP256R1())
z = eph.exchange(ec.ECDH(), recipient)
key = HKDF(hashes.SHA256(), 32, salt=b'\0' * 32, info=b'maverick-live v2').derive(z)
data = json.load(open(src))
assert isinstance(data.get('date'), str) and isinstance(data.get('picks'), list), 'picks.json needs date and picks'
iv = os.urandom(12)
ct = AESGCM(key).encrypt(iv, json.dumps(data, separators=(',', ':')).encode(), None)
epub = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
b = lambda x: base64.b64encode(x).decode()
json.dump({'v': 2, 'epk': b(epub), 'iv': b(iv), 'ct': b(ct)}, open(os.path.join(here, 'picks.enc'), 'w'))
print('wrote picks.enc:', len(data['picks']), 'picks for', data['date'])
