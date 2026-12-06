import ctypes, os, time, resource
import numpy as np
exec(open("test_stego.py").read().split("fails = 0")[0])   # reuse ctypes bindings + helpers
rng = np.random.default_rng(3)
h, w = 3000, 4000
yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
base = 110 + 60*np.sin(xx/310) + 50*np.cos(yy/190) + 25*np.sin((xx+yy)/47)
img = np.empty((h, w, 4), np.uint8); img[..., 3] = 255
for c in range(3):
    img[..., c] = np.clip(base + 18*np.sin(xx/(7+c)) * np.cos(yy/(9+c)) + rng.normal(0, 6, (h, w)), 0, 255).astype(np.uint8)
print("image %dx%d = %.1f MP" % (w, h, w*h/1e6))
t = time.time(); rc, cap = capacity(img); print("capacity rc=%d eligible=%d max=%d KB rec=%d KB  (%.2fs)" % (rc, cap.eligible, cap.max_bytes//1024, cap.rec_bytes//1024, time.time()-t))
for n in (200, 20_000, 200_000):
    msg = bytes(rng.integers(0, 256, n, dtype=np.uint8)); work = img.copy()
    t = time.time(); rc, st = embed(work, msg, b"pw-benchmark", 1, 0); te = time.time()-t
    t = time.time(); rc2, d = extract(work, b"pw-benchmark"); td = time.time()-t
    print("payload %7d B: embed rc=%d k=%d changed=%d (%.4f%%) psnr=%.1f  enc=%.2fs dec=%.2fs ok=%s" % (n, rc, st.k, st.changed, st.ratio*100, st.psnr, te, td, d == msg))
print("peak RSS: %.0f MB" % (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024))

# Baseline: how many samples does the ORIGINAL tool's scheme (LSB replacement in the roughest samples) change?
def baseline_changes(img, nbytes, rng):
    nbits = 32 + nbytes*8
    # replacement flips ~50% of the targeted LSBs on random data
    return nbits // 2
for n in (200, 20_000, 200_000):
    print("original-style replacement, %7d B  -> ~%d samples changed (all packed in the roughest %d samples)" % (n, baseline_changes(img, n, rng), 32+n*8))
