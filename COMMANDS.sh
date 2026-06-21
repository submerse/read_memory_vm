#!/usr/bin/env bash
# ── Fortnite VM memory reader — quick reference commands ──────────────────────
# Run with:  bash COMMANDS.sh <command>
# Or copy-paste individual lines.

# 1. Find CR3 values + GWorld (run once per session, lobby is fine)
#    Saves: /tmp/fortnite_cr3.txt  /tmp/fortnite_module_cr3.txt  /tmp/fortnite_gworld.txt
sudo python3 find_gworld.py

# 2. Confirm health address (must be in active match, alive)
sudo python3 health_check.py

# 3. Find camera pitch + yaw (must be in active match, can move camera)
sudo python3 pitch_finder.py

# 4. Scan for yaw (backup / interactive approach)
sudo python3 cam_yaw_scan.py

# 5. Quick yaw scan (simple two-pass, fixed heap range)
sudo python3 quick_yaw.py

# ── Diagnostics ───────────────────────────────────────────────────────────────

# Show which 1GB VA regions the saved heap CR3 maps:
sudo python3 -c "
import sys; sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem; vm_mem.auto_detect()
cr3_file = '/tmp/fortnite_cr3.txt'
with open(cr3_file) as f: cr3 = int(f.read().strip(), 16)
print(f'CR3 = {hex(cr3)}')
pml4_pa = cr3 & 0x000FFFFFFFFFF000
def r(pa):
    try: return vm_mem._read_u64_pa(pa)
    except: return 0
count = 0
for i4 in range(256):
    e4 = r(pml4_pa + i4*8)
    if not (e4&1) or (e4&(1<<7)): continue
    pdpt_pa = e4 & 0x000FFFFFFFFFF000
    for i3 in range(512):
        e3 = r(pdpt_pa + i3*8)
        if not (e3&1): continue
        va = (i4<<39)|(i3<<30)
        print(f'  {hex(va)} - {hex(va + (1<<30))}')
        count += 1
print(f'Total: {count} mapped 1GB regions')
"

# Watch pitch+yaw live (after pitch_finder.py confirmed addresses):
sudo python3 -c "
import sys, struct, math, time
sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem; vm_mem.auto_detect()
with open('/tmp/fortnite_cr3.txt')   as f: cr3      = int(f.read().strip(), 16)
with open('/tmp/fortnite_pitch_va.txt') as f: pitch_va = int(f.read().strip(), 16)
yaw_va = pitch_va + 4
print(f'CR3={hex(cr3)}  pitch_va={hex(pitch_va)}  yaw_va={hex(yaw_va)}')
while True:
    time.sleep(0.25)
    raw = vm_mem.read_virt(cr3, pitch_va, 12)
    if raw and len(raw)==12:
        p,y,r = struct.unpack('<fff', raw)
        if all(math.isfinite(x) for x in (p,y,r)):
            print(f'  {time.strftime(\"%H:%M:%S\")}  pitch={p:+.1f}  yaw={y:+.1f}  roll={r:+.1f}')
"

# Confirm new CR3 without deleting saved file:
sudo python3 -c "
import sys; sys.path.insert(0, '/home/sub/claude/memory_reader')
import vm_mem; vm_mem.auto_detect()
with open('/tmp/fortnite_cr3.txt') as f: cr3 = int(f.read().strip(), 16)
probes = [0x7fe700000000 + i*0x10000000 for i in range(16)]
hits = sum(1 for va in probes if vm_mem.read_virt(cr3, va, 4) is not None)
print(f'CR3={hex(cr3)}  heap hits={hits}/16  {\"OK\" if hits>=8 else \"STALE\"}')"
