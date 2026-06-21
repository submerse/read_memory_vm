"""
read_proc_mem.py — Read Windows process memory using a known CR3.

Once find_process.py gives you the target process's DirectoryTableBase
(CR3), use this script to:
  - Walk the process's PEB → PEB_LDR_DATA → InMemoryOrderModuleList
    to enumerate all loaded DLLs and their base addresses.
  - Scan any module's memory range for a byte pattern.
  - Dump raw bytes from any virtual address.

Set TARGET_CR3 below (output from find_process.py), then run:
    sudo python3 read_proc_mem.py

For entity list scanning: set the module name and offset, or provide a
scan pattern, once you know the game's specific offsets.
"""

import struct
import vm_mem

# ── Set this from find_process.py output ─────────────────────────────────────
TARGET_CR3 = 0x16175f000   # csgo.exe PID 9792

# ── PEB / LDR offsets (Win10/11 x64) ─────────────────────────────────────────
# KPROCESS.UserDirectoryTableBase for KPTI-shadow CR3 is at EPROCESS+0x388
# PEB is pointed to by EPROCESS+0x550 (via TEB in user space)
# Easier: read PEB pointer from the process's GS:[0x60] equivalent.
# We'll find PEB via the TEB or by known PEB location.

# PEB offsets (x64)
OFF_PEB_LDR            = 0x018   # PEB.Ldr → PEB_LDR_DATA*
OFF_LDR_INMEM_LIST     = 0x020   # PEB_LDR_DATA.InMemoryOrderModuleList.Flink
# LDR_DATA_TABLE_ENTRY offsets (InMemoryOrder version, i.e. after skipping 0x10)
OFF_LDR_FLINK          = 0x000   # InMemoryOrderLinks.Flink
OFF_LDR_BASE           = 0x030   # DllBase (entry_base = InMemoryFlink - 0x010)
OFF_LDR_SIZE           = 0x040   # SizeOfImage
OFF_LDR_FULLNAME_LEN   = 0x048   # FullDllName.Length
OFF_LDR_FULLNAME_BUF   = 0x050   # FullDllName.Buffer (ptr)
OFF_LDR_BASENAME_LEN   = 0x058   # BaseDllName.Length
OFF_LDR_BASENAME_BUF   = 0x060   # BaseDllName.Buffer (ptr)

# ── Helpers ───────────────────────────────────────────────────────────────────

def read64(va): return struct.unpack("<Q", vm_mem.read_virt(TARGET_CR3, va, 8))[0]
def read32(va): return struct.unpack("<I", vm_mem.read_virt(TARGET_CR3, va, 4))[0]


def find_peb() -> int | None:
    """
    Find the PEB for the target process using a PML4-guided scan.

    Strategy: walk the process's own PML4 table to find mapped user-space
    regions, then scan only those pages for the PEB signature
    (PEB+0x10 = ImageBaseAddress pointing to an MZ executable).

    User VA space on 48-bit Windows: 0x0000_0000_0000_0000 – 0x0000_7FFF_FFFF_FFFF
    PEB is typically near the top of user space in the 0x7FF_XXXX_XXXX range
    (12 hex digits, bit 47 = 0).

    NOTE: the original hardcoded range (0x7FF0000000000–0x7FFFFFFFFFFF) was
    wrong — 0x7FF0000000000 has 13 hex digits (52 bits), is ABOVE user space,
    and is larger than the end value, producing an empty range() with zero
    iterations. Fixed by using a PML4-guided walk instead.
    """
    cr3      = TARGET_CR3
    pml4_pa  = cr3 & 0x000FFFFFFFFFF000
    try:
        pml4_off = vm_mem._pa_to_offset(pml4_pa)
    except Exception:
        print("[-] Could not read PML4 — check TARGET_CR3")
        return None

    print("[*] PML4-guided PEB scan …")
    # User-space PML4 indices: 0 – 255 (VAs 0x0 – 0x7FFFFFFFFFFF)
    for pml4_idx in range(256):
        try:
            pml4e = vm_mem.read_u64(pml4_off + pml4_idx * 8)
        except Exception:
            continue
        if not (pml4e & 1):
            continue

        base_va  = pml4_idx << 39
        pdpt_pa  = pml4e & 0x000FFFFFFFFFF000
        try:
            pdpt_off = vm_mem._pa_to_offset(pdpt_pa)
        except Exception:
            continue

        for pdpt_idx in range(512):
            region_va = base_va | (pdpt_idx << 30)
            if region_va > 0x7FFFFFFFFFFF:
                break
            try:
                pdpte = vm_mem.read_u64(pdpt_off + pdpt_idx * 8)
            except Exception:
                continue
            if not (pdpte & 1):
                continue

            # Scan each 4 KB page in this 1 GB PDPT region
            for page_va in range(region_va, min(region_va + 0x40000000, 0x7FFFFFFFFFFF), 0x1000):
                try:
                    data = vm_mem.read_virt(cr3, page_va, 8)
                except Exception:
                    continue
                if data is None:
                    continue
                try:
                    # Try 32-bit PEB (ImageBaseAddress at +0x008, Ldr at +0x00C)
                    img32 = struct.unpack("<I", vm_mem.read_virt(cr3, page_va + 0x008, 4))[0]
                    if img32 > 0x10000:
                        mz = vm_mem.read_virt(cr3, img32, 2)
                        if mz == b"MZ":
                            ldr32 = struct.unpack("<I", vm_mem.read_virt(cr3, page_va + 0x00C, 4))[0]
                            if 0x10000 < ldr32 < 0x80000000:
                                print(f"[+] Found 32-bit PEB at {hex(page_va)}  (ImageBase={hex(img32)})")
                                return page_va, True
                    # Try 64-bit PEB (ImageBaseAddress at +0x010, Ldr at +0x018)
                    img64 = struct.unpack("<Q", vm_mem.read_virt(cr3, page_va + 0x010, 8))[0]
                    if img64 > 0x10000 and (img64 >> 48) == 0:
                        mz = vm_mem.read_virt(cr3, img64, 2)
                        if mz == b"MZ":
                            ldr64 = struct.unpack("<Q", vm_mem.read_virt(cr3, page_va + 0x018, 8))[0]
                            if (ldr64 >> 48) == 0 and ldr64 > 0x10000:
                                print(f"[+] Found 64-bit PEB at {hex(page_va)}  (ImageBase={hex(img64)})")
                                return page_va, False
                except Exception:
                    continue
    return None, False


def _read32(va): return struct.unpack("<I", vm_mem.read_virt(TARGET_CR3, va, 4))[0]


def find_peb32(image_base: int) -> int | None:
    """
    Scan the 32-bit user-space VA range for the WOW64 32-bit PEB.
    Looks for: Mutant==0xFFFFFFFF at +0x004, ImageBaseAddress==image_base at +0x008,
    and a valid 32-bit Ldr pointer at +0x00C.
    """
    cr3 = TARGET_CR3
    pml4_pa  = cr3 & 0x000FFFFFFFFFF000
    try:
        pml4_off = vm_mem._pa_to_offset(pml4_pa)
    except Exception:
        return None

    print(f"[*] Scanning 32-bit VA space for PEB32 (ImageBase={hex(image_base)}) …")
    for pml4_idx in range(256):
        try:
            pml4e = vm_mem.read_u64(pml4_off + pml4_idx * 8)
        except Exception:
            continue
        if not (pml4e & 1):
            continue

        base_va = pml4_idx << 39
        # Only scan below 4 GB (32-bit address space)
        if base_va >= 0x100000000:
            continue

        pdpt_pa = pml4e & 0x000FFFFFFFFFF000
        try:
            pdpt_off = vm_mem._pa_to_offset(pdpt_pa)
        except Exception:
            continue

        for pdpt_idx in range(512):
            region_va = base_va | (pdpt_idx << 30)
            if region_va >= 0x100000000:
                break
            try:
                pdpte = vm_mem.read_u64(pdpt_off + pdpt_idx * 8)
            except Exception:
                continue
            if not (pdpte & 1):
                continue

            end_va = min(region_va + 0x40000000, 0x100000000)
            for page_va in range(region_va, end_va, 0x1000):
                try:
                    data = vm_mem.read_virt(cr3, page_va, 0x10)
                    if data is None:
                        continue
                    mutant   = struct.unpack_from("<I", data, 0x004)[0]
                    img_base = struct.unpack_from("<I", data, 0x008)[0]
                    ldr      = struct.unpack_from("<I", data, 0x00C)[0]
                    if img_base == image_base and mutant == 0xFFFFFFFF and 0x10000 < ldr < 0xFFFFFFFF:
                        print(f"[+] Found PEB32 at {hex(page_va)}  Ldr={hex(ldr)}")
                        return page_va
                except Exception:
                    continue
    return None

def enum_modules(peb_va: int, is_wow64: bool = False) -> list[dict]:
    """
    Walk PEB_LDR_DATA.InMemoryOrderModuleList and return all loaded modules.
    Supports both 64-bit native and 32-bit WOW64 processes.
    """

    if is_wow64:
        # PEB32: Ldr at +0x00C (4-byte ptr)
        # PEB_LDR_DATA32: InMemoryOrderModuleList.Flink at +0x014 (4-byte ptr)
        # LDR_DATA_TABLE_ENTRY32: InMemoryOrderLinks at +0x008 from entry base
        #   DllBase      at entry_base+0x018
        #   SizeOfImage  at entry_base+0x020
        #   BaseDllName  at entry_base+0x02C  (Length u16, Buffer u32 at +0x030)
        ldr_va   = _read32(peb_va + 0x00C)
        head_va  = ldr_va + 0x014
        flink_va = _read32(head_va)

        modules  = []
        visited  = set()
        while flink_va != head_va and flink_va not in visited and flink_va > 0x1000:
            visited.add(flink_va)
            entry_va = flink_va - 0x008  # InMemoryOrderLinks is at entry+0x008
            try:
                base     = _read32(entry_va + 0x018)
                size     = _read32(entry_va + 0x020)
                name_len = struct.unpack("<H", vm_mem.read_virt(TARGET_CR3, entry_va + 0x02C, 2))[0]
                name_buf = _read32(entry_va + 0x030)
                name     = vm_mem.read_wstr(TARGET_CR3, name_buf, name_len // 2 + 1) if name_buf else ""
            except Exception:
                flink_va = _read32(flink_va)
                continue
            modules.append({"name": name, "base": base, "size": size})
            flink_va = _read32(flink_va)
        return modules

    else:
        # 64-bit native process
        ldr_va   = read64(peb_va + OFF_PEB_LDR)
        head_va  = ldr_va + OFF_LDR_INMEM_LIST
        flink_va = read64(head_va)

        modules  = []
        visited  = set()
        while flink_va != head_va and flink_va not in visited:
            visited.add(flink_va)
            entry_va = flink_va - 0x10
            try:
                base     = read64(entry_va + OFF_LDR_BASE)
                size     = read32(entry_va + OFF_LDR_SIZE)
                name_len = read32(entry_va + OFF_LDR_BASENAME_LEN) & 0xFFFF
                name_buf = read64(entry_va + OFF_LDR_BASENAME_BUF)
                name     = vm_mem.read_wstr(TARGET_CR3, name_buf, name_len // 2 + 1) if name_buf else ""
            except Exception:
                flink_va = read64(flink_va)
                continue
            modules.append({"name": name, "base": base, "size": size})
            flink_va = read64(flink_va)
        return modules


def scan_module(module: dict, pattern: bytes, max_hits: int = 20) -> list[int]:
    """
    Scan a module's entire virtual address range for a byte pattern.
    Returns list of VAs where pattern was found.
    """
    base  = module["base"]
    size  = module["size"]
    name  = module["name"]
    print(f"[*] Scanning {name} @ {hex(base)} size={hex(size)} for pattern {pattern.hex()} …")

    hits  = []
    chunk = 0x10000
    tail  = b""
    pos   = 0

    while pos < size:
        chunk_size = min(chunk, size - pos)
        data = vm_mem.read_virt(TARGET_CR3, base + pos, chunk_size)
        if data is None:
            pos += chunk_size
            tail = b""
            continue
        buf = tail + data
        off = 0
        while True:
            idx = buf.find(pattern, off)
            if idx == -1:
                break
            real_va = base + pos - len(tail) + idx
            hits.append(real_va)
            if len(hits) >= max_hits:
                return hits
            off = idx + 1
        tail = buf[-(len(pattern) - 1):] if len(pattern) > 1 else b""
        pos += chunk_size

    return hits


def dump_va(va: int, size: int = 0x100) -> None:
    """Hex dump of guest virtual memory."""
    data = vm_mem.read_virt(TARGET_CR3, va, size)
    if data is None:
        print(f"[-] VA {hex(va)} not mapped")
        return
    for i in range(0, len(data), 16):
        row = data[i:i+16]
        hex_part  = " ".join(f"{b:02x}" for b in row)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        print(f"  {va+i:016x}  {hex_part:<48}  {ascii_part}")


def dump_module(module: dict, out_dir: str = "/home/sub/claude/memory_reader") -> str | None:
    """
    Dump a loaded module from guest virtual memory to a file on the host.
    Reads page-by-page, skipping unmapped pages (fills with 0x00).
    Returns the output path, or None on failure.

    The dumped image is the runtime in-memory layout:
      - IAT entries are resolved (real addresses, not thunk stubs)
      - Any runtime self-modification / unpacking is captured
      - Section alignment is memory-alignment, not file-alignment

    Load in Ghidra as a PE binary at the base address shown by enum_modules().
    """
    import os
    base  = module["base"]
    size  = module["size"]
    name  = module["name"] or f"module_{hex(base)}"
    safe  = name.replace("\\", "_").replace("/", "_").replace(":", "")
    out   = os.path.join(out_dir, safe)

    print(f"[*] Dumping {name}  base={hex(base)}  size={hex(size)} → {out}")

    PAGE      = 0x1000
    chunk     = 0x10000   # read 64 KB at a time
    buf       = bytearray(size)
    bytes_ok  = 0

    pos = 0
    while pos < size:
        n    = min(chunk, size - pos)
        data = vm_mem.read_virt(TARGET_CR3, base + pos, n)
        if data is not None:
            buf[pos:pos + len(data)] = data
            bytes_ok += len(data)
        else:
            # page-by-page fallback to maximise coverage
            for page_off in range(0, n, PAGE):
                pg = vm_mem.read_virt(TARGET_CR3, base + pos + page_off, min(PAGE, n - page_off))
                if pg is not None:
                    buf[pos + page_off:pos + page_off + len(pg)] = pg
                    bytes_ok += len(pg)
        pos += n

    with open(out, "wb") as f:
        f.write(buf)

    pct = bytes_ok / size * 100
    print(f"[+] Wrote {hex(size)} bytes to {out}  ({pct:.1f}% mapped, rest zeroed)")
    return out


def follow_ptr_chain(base: int, offsets: list[int]) -> int | None:
    """
    Follow a pointer chain from a base address.
    e.g. follow_ptr_chain(module_base + 0x1234, [0x8, 0x10, 0x4])
    returns the final value after walking each offset.
    """
    addr = base
    for i, off in enumerate(offsets):
        val_bytes = vm_mem.read_virt(TARGET_CR3, addr + off, 8)
        if val_bytes is None:
            print(f"[-] Ptr chain failed at step {i}: VA {hex(addr + off)} not mapped")
            return None
        addr = struct.unpack("<Q", val_bytes)[0]
        if addr == 0:
            return None
    return addr


if __name__ == "__main__":
    if TARGET_CR3 == 0:
        print("[-] Set TARGET_CR3 first — run find_process.py to get it")
        raise SystemExit(1)

    print(f"[*] Target CR3 : {hex(TARGET_CR3)}")

    # ── 1. Find PEB and enumerate modules ─────────────────────────────────────
    peb, is_wow64 = find_peb()
    if peb is None:
        print("[-] Could not locate PEB. Try adjusting scan range.")
        raise SystemExit(1)

    modules = enum_modules(peb, is_wow64)

    # If wow64.dll is present this is a 32-bit WOW64 process —
    # the real modules (client.dll etc.) live in the 32-bit PEB, not here.
    is_wow64_process = any(m["name"].lower() == "wow64.dll" for m in modules)
    if is_wow64_process and not is_wow64:
        print("[*] WOW64 process detected — scanning 32-bit VA space for PEB32 …")
        # Try with the image base we already know; also try without restriction
        img_base64 = read64(peb + 0x010)
        peb32 = find_peb32(img_base64)
        if peb32:
            modules = enum_modules(peb32, is_wow64=True)
        else:
            print("[-] PEB32 not found")

    print(f"\n[*] Loaded modules ({len(modules)}):")
    print(f"  {'Base':>18}  {'Size':>10}  Name")
    for m in modules:
        print(f"  {hex(m['base']):>18}  {hex(m['size']):>10}  {m['name']}")

    # ── 2. Dump a module to disk for Ghidra ───────────────────────────────────
    # Set DUMP_MODULE to the name (or partial name) of the module you want.
    # Leave as None to skip.
    DUMP_MODULE = None   # e.g. "BattleRoyale.exe" or "client.dll"

    if DUMP_MODULE:
        target = next((m for m in modules if DUMP_MODULE.lower() in m["name"].lower()), None)
        if target:
            dump_module(target)
        else:
            print(f"[-] Module '{DUMP_MODULE}' not found in module list above")

    # ── 3. Example: find entity list via pointer chain ────────────────────────
    # Once you have offsets from Ghidra, plug them in here:
    #
    #   game = next(m for m in modules if "BattleRoyale" in m["name"])
    #   entity_list_va = follow_ptr_chain(game["base"], [0x1234, 0x8])
    #   if entity_list_va:
    #       dump_va(entity_list_va, 0x80)

    # ── 4. Raw hex dump example ───────────────────────────────────────────────
    # Uncomment to dump bytes at any known VA:
    # dump_va(0x140000000, 0x40)  # game exe base
