"""Cross-check the C++ crypto primitives against OpenSSL (cryptography) and hashlib."""
import ctypes, hashlib, hmac as pyhmac, os, random, sys
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.exceptions import InvalidTag

lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), "libstg_test.so"))
u8p = ctypes.c_char_p

V, Z, U64, U32, I = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_int
# Explicit prototypes: without them ctypes passes 32-bit ints where the C side reads size_t (stack garbage -> crash).
lib.t_sha256.argtypes = [V, Z, V]
lib.t_hmac.argtypes = [V, Z, V, Z, V]
lib.t_hkdf_expand.argtypes = [V, V, Z, V, Z]
lib.t_scrypt.argtypes = [V, Z, V, Z, U64, U32, U32, V, Z]; lib.t_scrypt.restype = I
for f in (lib.t_cc_seal, lib.t_gcm_seal): f.argtypes = [V, V, V, Z, V, Z, V, V]
for f in (lib.t_cc_open, lib.t_gcm_open): f.argtypes = [V, V, V, Z, V, Z, V, V]; f.restype = I
lib.t_poly1305.argtypes = [V, V, Z, V]
fails = 0
def check(name, ok):
    global fails
    if not ok:
        fails += 1
        print("FAIL", name)

rnd = random.Random(1234)
def rb(n): return bytes(rnd.getrandbits(8) for _ in range(n))

# SHA-256 / HMAC
for n in list(range(0, 200)) + [1000, 4096, 65537]:
    d = rb(n); out = ctypes.create_string_buffer(32)
    lib.t_sha256(d, n, out)
    check(f"sha256 len={n}", out.raw == hashlib.sha256(d).digest())
for kn in (0, 1, 31, 32, 63, 64, 65, 200):
    for mn in (0, 1, 55, 64, 100, 1000):
        k, m = rb(kn), rb(mn); out = ctypes.create_string_buffer(32)
        lib.t_hmac(k, kn, m, mn, out)
        check(f"hmac k={kn} m={mn}", out.raw == pyhmac.new(k, m, hashlib.sha256).digest())

# HKDF-Expand
for ol in (1, 8, 32, 33, 44, 64, 100):
    prk, info = rb(32), rb(rnd.randint(0, 50)); out = ctypes.create_string_buffer(ol)
    lib.t_hkdf_expand(prk, info, len(info), out, ol)
    ref = HKDFExpand(hashes.SHA256(), ol, info).derive(prk)
    check(f"hkdf ol={ol}", out.raw == ref)

# scrypt: RFC 7914 vector + the production parameters
out = ctypes.create_string_buffer(64)
lib.t_scrypt(b"", 0, b"", 0, 16, 1, 1, out, 64)
check("scrypt rfc7914 #1", out.raw.hex() == "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")
for (pw, salt, N, r, p, dl) in [(b"password", b"NaCl", 1024, 8, 16, 64), (b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, 64),
                                (b"hunter2 \xc3\xa9\xe2\x82\xac", rb(32), 32768, 8, 1, 32), (b"x", rb(32), 2, 1, 1, 17)]:
    o = ctypes.create_string_buffer(dl)
    check(f"scrypt call N={N}", lib.t_scrypt(pw, len(pw), salt, len(salt), N, r, p, o, dl) == 1)
    ref = hashlib.scrypt(pw, salt=salt, n=N, r=r, p=p, dklen=dl, maxmem=1 << 30)
    check(f"scrypt N={N} r={r} p={p}", o.raw == ref)

# Poly1305 one-shot
for n in list(range(0, 70)) + [127, 128, 129, 1000]:
    k, m = rb(32), rb(n); tag = ctypes.create_string_buffer(16)
    lib.t_poly1305(k, m, n, tag)
    check(f"poly1305 len={n}", tag.raw == Poly1305.generate_tag(k, m))

# AEADs, both directions + tamper detection
for name, seal, opn, Ref in (("chacha20poly1305", lib.t_cc_seal, lib.t_cc_open, ChaCha20Poly1305),
                             ("aes256gcm", lib.t_gcm_seal, lib.t_gcm_open, AESGCM)):
    for pl in list(range(0, 70)) + [255, 256, 1000, 4097]:
        for al in (0, 1, 5, 16, 33):
            key, nonce, aad, pt = rb(32), rb(12), rb(al), rb(pl)
            ct = ctypes.create_string_buffer(max(pl, 1)); tag = ctypes.create_string_buffer(16)
            seal(key, nonce, aad, al, pt, pl, ct, tag)
            ref = Ref(key).encrypt(nonce, pt, aad)
            check(f"{name} seal pl={pl} al={al}", ct.raw[:pl] + tag.raw == ref)
            back = ctypes.create_string_buffer(max(pl, 1))
            check(f"{name} open pl={pl} al={al}", opn(key, nonce, aad, al, ref[:pl], pl, ref[pl:], back) == 1 and back.raw[:pl] == pt)
            bad = bytearray(ref); bad[rnd.randrange(len(bad))] ^= 1 << rnd.randrange(8); bad = bytes(bad)
            check(f"{name} tamper pl={pl}", opn(key, nonce, aad, al, bad[:pl], pl, bad[pl:], back) == 0)

print("primitives:", "ALL PASS" if fails == 0 else f"{fails} FAILURES")
sys.exit(1 if fails else 0)
