#!/usr/bin/env python3
"""Read EPROCESS.UserDirectoryTableBase — corrected flat RAM offset version."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
vm_mem.auto_detect()

# find_eprocess.py reports the FLAT RAM OFFSET of EPROCESS, not the GPA.
# Pass it straight to read_phys() — do NOT call _pa_to_offset() on it.
EP_FLAT   = 0x278337080   # flat RAM offset of EPROCESS
DTB_OFF   = 0x028         # DirectoryTableBase (kernel CR3)
UDTP_OFF  = 0x388         # UserDirectoryTableBase (user CR3, Win10 ≥1903)
PID_OFF   = 0x440

def rp(flat_off, n=8):
    try:
        raw = vm_mem.read_phys(flat_off, n)
        if raw and len(raw) == n:
            return struct.unpack('<Q', raw)[0]
    except: pass
    return None

dtb  = rp(EP_FLAT + DTB_OFF)
udtp = rp(EP_FLAT + UDTP_OFF)
pid  = rp(EP_FLAT + PID_OFF)

print(f"PID                    = {pid}")
print(f"DirectoryTableBase     = {hex(dtb)  if dtb  else 'N/A'}")
print(f"UserDirectoryTableBase = {hex(udtp) if udtp else 'N/A'}")

# Decide which CR3 to use
target = None
for name, val in [("UserDirectoryTableBase", udtp), ("DirectoryTableBase", dtb)]:
    if val and (val & 0xFFF) == 0 and val > 0x1000:
        try:
            vm_mem._pa_to_offset(val)
            target = (name, val)
            break
        except: pass

if target:
    print(f"\n[*] Using {target[0]} = {hex(target[1])}")
    with open('/tmp/fortnite_cr3.txt', 'w') as f:
        f.write(f"{hex(target[1])}\n")
    print("[*] Saved → /tmp/fortnite_cr3.txt")
    print("    Run: sudo python3 diag_cr3.py")
else:
    print("\n[!] Neither CR3 looks valid. EPROCESS offset may be wrong.")
