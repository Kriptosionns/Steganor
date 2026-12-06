"""End-to-end tests of the Steganor engine on real photographs."""
import ctypes, os, sys, time
import numpy as np
from sklearn.datasets import load_sample_image

lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), "libstg_test.so"))
V, Z, U32, I = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int

class Cap(ctypes.Structure):
    _fields_ = [("eligible", ctypes.c_uint64), ("max_bytes", ctypes.c_uint64), ("rec_bytes", ctypes.c_uint64)]
class Stats(ctypes.Structure):
    _fields_ = [("k", ctypes.c_int32), ("compressed", ctypes.c_int32), ("container", ctypes.c_uint64),
                ("changed", ctypes.c_uint64), ("pool", ctypes.c_uint64), ("ratio", ctypes.c_double), ("psnr", ctypes.c_double)]
lib.stg_capacity.argtypes = [V, U32, U32, U32, V]; lib.stg_capacity.restype = I
lib.stg_embed.argtypes = [V, U32, U32, U32, V, Z, V, Z, I, I, V]; lib.stg_embed.restype = I
lib.stg_extract.argtypes = [V, U32, U32, U32, V, Z, V, V]; lib.stg_extract.restype = I
lib.stg_free.argtypes = [V]

def to_rgba(rgb):
    h, w, _ = rgb.shape
    a = np.empty((h, w, 4), np.uint8); a[..., :3] = rgb; a[..., 3] = 255
    return np.ascontiguousarray(a)

def capacity(img):
    c = Cap(); h, w, _ = img.shape
    rc = lib.stg_capacity(img.ctypes.data, w, h, w * 4, ctypes.byref(c)); return rc, c

def embed(img, msg, pw, cipher, compress=1):
    st = Stats(); h, w, _ = img.shape
    rc = lib.stg_embed(img.ctypes.data, w, h, w * 4, msg, len(msg), pw, len(pw), cipher, compress, ctypes.byref(st))
    return rc, st

def extract(img, pw):
    h, w, _ = img.shape
    out = ctypes.c_void_p(); n = ctypes.c_size_t()
    rc = lib.stg_extract(img.ctypes.data, w, h, w * 4, pw, len(pw), ctypes.byref(out), ctypes.byref(n))
    data = None
    if rc == 0:
        data = ctypes.string_at(out.value, n.value); lib.stg_free(out.value)
    return rc, data

fails = 0
def check(name, ok, extra=""):
    global fails
    print(("PASS " if ok else "FAIL ") + name + (f"  [{extra}]" if extra else ""))
    if not ok: fails += 1

china = to_rgba(load_sample_image("china.jpg")); flower = to_rgba(load_sample_image("flower.jpg"))
print("images:", china.shape, flower.shape)
rc, cap = capacity(china); print("china capacity:", rc, cap.eligible, cap.max_bytes, cap.rec_bytes)
rng = np.random.default_rng(7)
texts = {
    "short": "Halo dunia, ini rahasia 🔐 – Steganor".encode(),
    "medium": ("Pesan rahasia panjang. " * 40).encode(),
    "random-bytes": bytes(rng.integers(0, 256, 3000, dtype=np.uint8)),
}
for cipher, cname in ((1, "chacha20-poly1305"), (2, "aes-256-gcm"), (0, "none")):
    for tname, msg in texts.items():
        for base_name, base in (("china", china), ("flower", flower)):
            img = base.copy(); orig = base
            t0 = time.time(); rc, st = embed(img, msg, b"kata sandi \xc3\xa9 123", cipher); t_e = time.time() - t0
            ok = rc == 0
            if not ok:
                check(f"embed {cname}/{tname}/{base_name}", False, f"rc={rc}"); continue
            diff = img.astype(np.int16) - orig.astype(np.int16)
            nchg = int(np.count_nonzero(diff)); maxabs = int(np.abs(diff).max())
            alpha_same = bool((img[..., 3] == 255).all())
            stable = bool(((img[..., :3] >> 2) == (orig[..., :3] >> 2)).all())
            t0 = time.time(); rc2, data = extract(img, b"kata sandi \xc3\xa9 123"); t_d = time.time() - t0
            check(f"roundtrip {cname}/{tname}/{base_name}", rc2 == 0 and data == msg,
                  f"k={st.k} comp={st.compressed} cont={st.container}B changed={nchg} ({100*st.ratio:.4f}%) psnr={st.psnr:.1f}dB enc={t_e:.2f}s dec={t_d:.2f}s")
            check(f"  invariants {cname}/{tname}/{base_name}", nchg == st.changed and maxabs <= 1 and alpha_same and stable,
                  f"changed_matches={nchg == st.changed} max|d|={maxabs} high6_stable={stable}")

# Wrong password / no payload / tampering
img = china.copy(); msg = texts["medium"]; rc, st = embed(img, msg, b"benar", 1)
rc_w, d_w = extract(img, b"salah"); check("wrong password rejected", rc_w == 4 and d_w is None, f"rc={rc_w}")
rc_n, d_n = extract(china, b"benar"); check("clean image -> not found", rc_n == 4, f"rc={rc_n}")
# Same cover + same password + same message twice => different bits (random salt / +-1 choices), both decode
a = china.copy(); b = china.copy(); embed(a, msg, b"benar", 1); embed(b, msg, b"benar", 1)
check("two embeds differ", not np.array_equal(a, b)); check("both decode", extract(a, b"benar")[1] == msg and extract(b, b"benar")[1] == msg)
# Different cover => different salt => password alone cannot be reused to locate bits
c2 = flower.copy(); embed(c2, msg, b"benar", 1)
check("extract with swapped-cover password still fine", extract(c2, b"benar")[1] == msg)
# Corrupt one pixel LSB region heavily => authentication must fail, never wrong plaintext
bad = img.copy(); bad[:, :, :3] ^= (rng.integers(0, 2, bad[:, :, :3].shape, dtype=np.uint8))  # random LSB noise everywhere
rc_b, d_b = extract(bad, b"benar"); check("destroyed LSBs never yield plaintext", d_b is None, f"rc={rc_b}")
# Capacity / error paths
smooth = to_rgba(np.full((200, 200, 3), 128, np.uint8)); rc_s, _ = embed(smooth, b"x" * 10, b"p", 1)
check("flat image -> capacity error", rc_s == 3, f"rc={rc_s}")
tiny = china[:6, :6].copy(); check("tiny image -> arg error", embed(tiny, b"x", b"p", 1)[0] == 1)
big = rng.integers(0, 256, 700_000, dtype=np.uint8).tobytes(); check("oversize -> too large", embed(china.copy(), big, b"p", 1)[0] == 2)
check("empty password rejected", embed(china.copy(), b"x", b"", 1)[0] == 1)
# Non-contiguous stride (row padding) support
padded = np.zeros((china.shape[0], china.shape[1] * 4 + 16), np.uint8)
padded[:, :china.shape[1] * 4] = china.reshape(china.shape[0], -1)
h, w = china.shape[:2]; st = Stats()
msg2 = b"stride test"
rc = lib.stg_embed(padded.ctypes.data, w, h, w * 4 + 16, msg2, len(msg2), b"p", 1, 1, 1, ctypes.byref(st))
out = ctypes.c_void_p(); n = ctypes.c_size_t()
rc2 = lib.stg_extract(padded.ctypes.data, w, h, w * 4 + 16, b"p", 1, ctypes.byref(out), ctypes.byref(n))
check("padded stride roundtrip", rc == 0 and rc2 == 0 and ctypes.string_at(out.value, n.value) == msg2)

print("\nstego:", "ALL PASS" if fails == 0 else f"{fails} FAILURES"); sys.exit(1 if fails else 0)
