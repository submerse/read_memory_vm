#!/usr/bin/env python3
"""
find_eprocess.py — Find Fortnite's real CR3 via EPROCESS.ImageFileName scan.

Windows stores process info in EPROCESS structures in non-paged pool (always
in physical RAM). EPROCESS.ImageFileName is a 15-byte string.  The CR3 is at
EPROCESS+0x28 (DirectoryTableBase) — stable across all Win10 builds ≥ 1903.

Offsets tried:
  Win10 ≥ 1903: ImageFileName @ +0x5a8, UniqueProcessId @ +0x440
  Win10 < 1903:  ImageFileName @ +0x450, UniqueProcessId @ +0x2e0

Run: sudo python3 find_eprocess.py
"""
import struct, sys, os, time
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

RAM_SIZE = vm_mem.RAM_SIZE
BELOW    = vm_mem.BELOW_4G_SIZE
CHUNK    = 64 * 1024 * 1024   # 64 MB per chunk

# EPROCESS field offsets — (imgname_off, pid_off) pairs to try
OFFSETS = [
    (0x5a8, 0x440, "Win10 ≥1903"),
    (0x450, 0x2e0, "Win10 <1903"),
]

NEEDLE = b'FortniteClient\x00'   # EPROCESS.ImageFileName, 15 bytes
DTB_OFF = 0x28                   # always +0x28 from EPROCESS start

def validate_cr3(dtb):
    if not dtb or dtb & 0xFFF: return False  # must be 4KB aligned
    if dtb < 0x1000: return False
    pa = dtb if dtb < BELOW else dtb  # dtb IS the physical address
    try: return vm_mem._pa_to_offset(dtb) < RAM_SIZE
    except: return False

print(f"[*] Scanning {RAM_SIZE//1024//1024//1024}GB RAM for EPROCESS 'FortniteClient'…")
t0 = time.time()
results = []

for fo in range(0, RAM_SIZE, CHUNK):
    size = min(CHUNK, RAM_SIZE - fo)
    try: raw = vm_mem.read_phys(fo, size)
    except: continue
    if not raw: continue

    off = 0
    while True:
        idx = raw.find(NEEDLE, off)
        if idx < 0: break
        phys_img = fo + idx   # physical addr of ImageFileName

        for (img_off, pid_off, label) in OFFSETS:
            phys_ep = phys_img - img_off   # physical addr of EPROCESS start
            if phys_ep < 0:
                continue
            try:
                dtb_raw = vm_mem.read_phys(phys_ep + DTB_OFF, 8)
                pid_raw = vm_mem.read_phys(phys_ep + pid_off, 8)
            except:
                continue
            if not dtb_raw or not pid_raw: continue
            dtb, = struct.unpack('<Q', dtb_raw)
            pid, = struct.unpack('<Q', pid_raw)
            if not validate_cr3(dtb): continue
            print(f"[+] {label}: phys_EPROCESS={hex(phys_ep)}  PID={pid}  CR3={hex(dtb)}")
            results.append((pid, dtb, label))

        off = idx + 1

print(f"[*] Done in {time.time()-t0:.0f}s  —  {len(results)} hit(s)")

if not results:
    sys.exit("[!] FortniteClient not found in EPROCESS list. Is Fortnite running?")

# Prefer hits with non-zero PID and CR3 not on a 1GB boundary (those are likely false positives)
def score(r):
    pid, dtb, _ = r
    if pid == 0: return 0
    if dtb % (1 << 30) == 0: return 1  # round GB boundary → suspicious
    return 2
results.sort(key=score, reverse=True)
for pid, dtb, label in results:
    print(f"  PID={pid:6d}  CR3={hex(dtb):20s}  [{label}]")

best_dtb = results[0][1]
print(f"\n[*] Fortnite CR3 = {hex(best_dtb)}")

with open('/tmp/fortnite_cr3.txt', 'w') as f:
    f.write(f"{hex(best_dtb)}\n")
print("[*] Saved → /tmp/fortnite_cr3.txt")
print("[*] Now run: sudo python3 diag_cr3.py   (to verify regions)")
print("    Then:    sudo python3 health_check.py")
