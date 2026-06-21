"""
find_process.py — Locate a Windows process by PID via physical memory scan.

Strategy:
  1. Scan guest physical memory (0 → scan_limit) for "System\0" — the
     ImageFileName of the always-present PID-4 System EPROCESS.
  2. Validate each hit as a real EPROCESS using field sanity checks.
  3. Walk EPROCESS.ActiveProcessLinks (a circular doubly-linked list) to
     find the target PID and return its DirectoryTableBase (CR3).

Windows 10/11 x64 EPROCESS offsets (stable from 1903 through 23H2):
  +0x028  DirectoryTableBase   (CR3 for this process)
  +0x440  UniqueProcessId
  +0x448  ActiveProcessLinks.Flink
  +0x450  ActiveProcessLinks.Blink
  +0x5A8  ImageFileName[15]    (null-terminated, 15 bytes max)

Run with: sudo python3 find_process.py [TARGET_PID]
"""

import sys
import struct
import vm_mem

# ── EPROCESS field offsets (Win10/11 x64) ────────────────────────────────────
OFF_DTB      = 0x028   # DirectoryTableBase  (CR3)
OFF_PID      = 0x440   # UniqueProcessId
OFF_FLINK    = 0x448   # ActiveProcessLinks.Flink
OFF_BLINK    = 0x450   # ActiveProcessLinks.Blink
OFF_NAME     = 0x5A8   # ImageFileName[15]

# When walking ActiveProcessLinks, Flink points INTO the next EPROCESS at
# offset OFF_FLINK.  Subtract OFF_FLINK to get the EPROCESS base.
LIST_ENTRY_OFF = OFF_FLINK

# ── Scan parameters ───────────────────────────────────────────────────────────
SCAN_LIMIT   = vm_mem.RAM_SIZE   # scan all physical RAM (16 GB — pool can be anywhere)
SYSTEM_PID   = 4

# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_kernel_ptr(v: int) -> bool:
    """Windows kernel pointers are in the canonical 0xFFFF... range."""
    return (v >> 48) == 0xFFFF

def _read_eprocess_fields(pa_base: int) -> dict | None:
    """
    Read key EPROCESS fields from a guest physical address.
    Returns a dict, or None if the read fails or values look bogus.
    """
    try:
        dtb   = vm_mem.read_u64(pa_base + OFF_DTB)
        pid   = vm_mem.read_u64(pa_base + OFF_PID)
        flink = vm_mem.read_u64(pa_base + OFF_FLINK)
        blink = vm_mem.read_u64(pa_base + OFF_BLINK)
        name  = vm_mem.read_phys(pa_base + OFF_NAME, 15).rstrip(b"\x00").decode("ascii", errors="replace")
    except Exception:
        return None

    # Basic sanity: pid should be small and 4-byte aligned; links kernel ptrs
    if pid > 0xFFFF or pid % 4 != 0:
        return None
    if not _is_kernel_ptr(flink) or not _is_kernel_ptr(blink):
        return None
    if dtb == 0 or dtb & 0xFFF:
        return None

    return {"dtb": dtb, "pid": pid, "flink": flink, "blink": blink, "name": name}


def _ka_to_pa(ka: int, system_cr3: int) -> int | None:
    """Translate a kernel virtual address to physical using the System CR3."""
    return vm_mem.va_to_pa(system_cr3, ka)


def find_system_eprocess() -> tuple[int, int] | None:
    """
    Scan physical memory for the System EPROCESS (PID 4, name "System").
    Returns (physical_address_of_eprocess, DirectoryTableBase) or None.
    """
    print("[*] Scanning physical memory for System EPROCESS (this may take ~30s)…")
    # System ImageFileName is exactly b"System\x00" padded with nulls
    hits = vm_mem.scan_phys(b"System\x00", start=0, end=SCAN_LIMIT)
    print(f"[*] Found {len(hits)} 'System\\0' candidate(s)")

    for hit_pa in hits:
        # hit_pa is where "System\0" starts, which is EPROCESS base + OFF_NAME
        ep_pa = hit_pa - OFF_NAME
        if ep_pa < 0:
            continue
        fields = _read_eprocess_fields(ep_pa)
        if fields is None:
            continue
        if fields["pid"] == SYSTEM_PID and fields["name"].startswith("System"):
            print(f"[+] System EPROCESS @ phys {hex(ep_pa)}")
            print(f"    PID={fields['pid']}  DTB(CR3)={hex(fields['dtb'])}  name='{fields['name']}'")
            return ep_pa, fields["dtb"]

    return None


def walk_process_list(system_ep_pa: int, system_cr3: int,
                      target_pid: int) -> dict | None:
    """
    Walk EPROCESS.ActiveProcessLinks starting from the System process.
    Translates Flink kernel VAs → physical addresses using System CR3.
    Returns the target process's fields dict, or None if not found.
    """
    print(f"[*] Walking EPROCESS list looking for PID {target_pid}…")

    # Read the Flink of System's ActiveProcessLinks to start walking
    current_flink_kva = vm_mem.read_u64(system_ep_pa + OFF_FLINK)
    start_kva         = current_flink_kva
    visited           = set()
    count             = 0

    while current_flink_kva not in visited:
        visited.add(current_flink_kva)
        count += 1

        # Flink points into the NEXT EPROCESS at offset OFF_FLINK
        ep_kva  = current_flink_kva - LIST_ENTRY_OFF
        ep_pa   = _ka_to_pa(ep_kva, system_cr3)
        if ep_pa is None:
            print(f"  [!] Page walk failed for KVA {hex(ep_kva)} — skipping")
            # try to advance via raw kernel VA read using System CR3
            next_kva = vm_mem.read_virt(system_cr3, current_flink_kva, 8)
            if next_kva is None:
                break
            current_flink_kva = struct.unpack("<Q", next_kva)[0]
            continue

        fields = _read_eprocess_fields(ep_pa)
        if fields is None:
            break

        if count <= 10 or fields["pid"] == target_pid:
            print(f"  [{count:4d}] PID={fields['pid']:6d}  DTB={hex(fields['dtb'])}  name='{fields['name']}'")

        if fields["pid"] == target_pid:
            print(f"\n[+] Found target PID {target_pid}!")
            print(f"    EPROCESS phys : {hex(ep_pa)}")
            print(f"    EPROCESS KVA  : {hex(ep_kva)}")
            print(f"    DirectoryTableBase (CR3): {hex(fields['dtb'])}")
            print(f"    ImageFileName : {fields['name']}")
            return fields

        current_flink_kva = fields["flink"]
        if current_flink_kva == start_kva:
            break   # completed the circle

    print(f"[!] PID {target_pid} not found after walking {count} processes")
    return None


def dump_all_processes(system_ep_pa: int, system_cr3: int) -> None:
    """Print all running processes found in the EPROCESS list."""
    print("\n[*] All processes in EPROCESS list:")
    print(f"  {'PID':>6}  {'DTB(CR3)':>18}  Name")
    print(f"  {'-'*6}  {'-'*18}  {'-'*20}")

    current_flink_kva = vm_mem.read_u64(system_ep_pa + OFF_FLINK)
    start_kva         = current_flink_kva
    visited           = set()

    # also print System itself
    sys_fields = _read_eprocess_fields(system_ep_pa)
    if sys_fields:
        print(f"  {sys_fields['pid']:>6}  {hex(sys_fields['dtb']):>18}  {sys_fields['name']}")

    while current_flink_kva not in visited:
        visited.add(current_flink_kva)
        ep_kva = current_flink_kva - LIST_ENTRY_OFF
        ep_pa  = _ka_to_pa(ep_kva, system_cr3)
        if ep_pa is None:
            break
        fields = _read_eprocess_fields(ep_pa)
        if fields is None:
            break
        print(f"  {fields['pid']:>6}  {hex(fields['dtb']):>18}  {fields['name']}")
        current_flink_kva = fields["flink"]
        if current_flink_kva == start_kva:
            break


if __name__ == "__main__":
    target_pid = int(sys.argv[1]) if len(sys.argv) > 1 else 16248

    result = find_system_eprocess()
    if result is None:
        print("[-] Could not find System EPROCESS. Is the VM running Windows?")
        sys.exit(1)

    system_ep_pa, system_cr3 = result

    # show all processes so the user can orient themselves
    dump_all_processes(system_ep_pa, system_cr3)

    # find target
    print()
    target = walk_process_list(system_ep_pa, system_cr3, target_pid)
    if target:
        print(f"\n[*] Use this CR3 in read_proc_mem.py:")
        print(f"    TARGET_CR3 = {hex(target['dtb'])}")
