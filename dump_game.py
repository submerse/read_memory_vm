#!/usr/bin/env python3
"""
dump_game.py — scan physical RAM for PE images and dump them to disk.
Works without a page walk / CR3. Run as root: sudo python3 dump_game.py
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem

MIN_SIZE_MB = 10    # ignore tiny DLLs — set higher to find only the main exe
MAX_SIZE_MB = 500

def scan_pes():
    """Yield (flat_offset, size_of_image, name_hint) for every valid PE found in RAM."""
    print("[*] Scanning RAM for PE headers…", flush=True)
    chunk   = 0x400000   # 4 MB chunks
    ram_end = vm_mem.RAM_SIZE
    pos     = 0
    found   = 0

    while pos < ram_end:
        size = min(chunk, ram_end - pos)
        try:
            data = vm_mem.read_phys(pos, size)
        except Exception:
            pos += size
            continue

        off = 0
        while True:
            idx = data.find(b"MZ", off)
            if idx == -1:
                break
            # must be page-aligned
            abs_off = pos + idx
            if abs_off & 0xFFF:
                off = idx + 1
                continue
            # read enough for DOS header + optional header start
            hdr = data[idx:idx + 0x200] if idx + 0x200 <= len(data) else None
            if hdr is None:
                try:
                    hdr = vm_mem.read_phys(abs_off, 0x200)
                except Exception:
                    off = idx + 1
                    continue
            if len(hdr) < 0x40:
                off = idx + 1
                continue
            pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
            if pe_off + 0x100 > len(hdr):
                off = idx + 1
                continue
            if hdr[pe_off:pe_off+4] != b"PE\x00\x00":
                off = idx + 1
                continue
            machine    = struct.unpack_from("<H", hdr, pe_off + 4)[0]
            size_img   = struct.unpack_from("<I", hdr, pe_off + 0x50)[0]  # SizeOfImage
            if machine != 0x8664:  # AMD64 only
                off = idx + 1
                continue
            mb = size_img / (1024*1024)
            if mb < MIN_SIZE_MB or mb > MAX_SIZE_MB:
                off = idx + 1
                continue

            # try to extract module name from export directory
            name_hint = _get_module_name(hdr, abs_off, pe_off)
            found += 1
            print(f"  [{found}] flat={hex(abs_off)}  size={mb:.1f} MB  name={name_hint}")
            yield abs_off, size_img, name_hint
            off = idx + size_img  # skip past this image

        pos += size


def _get_module_name(hdr, base_flat, pe_off):
    try:
        opt_off      = pe_off + 0x18
        export_rva   = struct.unpack_from("<I", hdr, opt_off + 0x70 + 0x00)[0]
        if not export_rva:
            return "?"
        name_rva = struct.unpack_from("<I", vm_mem.read_phys(base_flat + export_rva + 0xC, 4), 0)[0]
        name_bytes = vm_mem.read_phys(base_flat + name_rva, 64)
        end = name_bytes.find(b"\x00")
        return name_bytes[:end].decode("ascii", errors="replace")
    except Exception:
        return "?"


def dump(flat_off, size_img, name_hint, out_dir="/tmp"):
    safe = name_hint.replace("/", "_").replace("\\", "_") or "unknown"
    path = os.path.join(out_dir, safe)
    print(f"[*] Dumping {hex(flat_off)}  {size_img/(1024*1024):.1f} MB → {path}", flush=True)
    chunk = 0x100000
    written = 0
    with open(path, "wb") as f:
        pos = 0
        while pos < size_img:
            n = min(chunk, size_img - pos)
            try:
                data = vm_mem.read_phys(flat_off + pos, n)
            except Exception:
                data = b"\x00" * n
            f.write(data)
            pos     += n
            written += len(data)
            pct = pos * 100 // size_img
            print(f"\r  {pct}%  ({pos // (1024*1024)}/{size_img // (1024*1024)} MB)", end="", flush=True)
    print(f"\n[+] Written {written} bytes to {path}", flush=True)
    return path


def main():
    print("[*] Auto-detecting QEMU…", flush=True)
    pid, rb, rs = vm_mem.auto_detect()
    print(f"[+] QEMU PID={pid}  RAM={hex(rs)}", flush=True)

    pes = list(scan_pes())
    if not pes:
        print("[-] No matching PE images found.")
        sys.exit(1)

    print(f"\nFound {len(pes)} image(s). Which to dump?")
    for i, (off, sz, name) in enumerate(pes):
        print(f"  [{i}] {name}  {sz/(1024*1024):.1f} MB  @ {hex(off)}")
    idx = input("Index (or 'all'): ").strip()
    if idx == "all":
        for off, sz, name in pes:
            dump(off, sz, name)
    else:
        off, sz, name = pes[int(idx)]
        dump(off, sz, name)


if __name__ == "__main__":
    main()
