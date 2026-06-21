"""
vm_mem.py — Host-side guest memory reader via /proc/<qemu_pid>/mem
Translates guest physical addresses to QEMU host virtual addresses,
and implements x86-64 4-level page table walks for virtual→physical.

Usage:
    import vm_mem
    data = vm_mem.read_phys(0x1ad000, 8)
    pa   = vm_mem.va_to_pa(cr3, va)
    data = vm_mem.read_virt(cr3, va, size)

Requires root (or ptrace capability) to read /proc/<QEMU_PID>/mem.
"""

import os
import struct
import fcntl
import ctypes
import ctypes.util

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_SYS_pidfd_open = 434
_SYS_pidfd_getfd = 438

QEMU_PID      = 1387
RAM_BASE      = 0x7fc2cfe00000   # guest RAM start in QEMU's virtual address space
RAM_SIZE      = 0x400000000       # 16 GB (flat mmap size)
BELOW_4G_SIZE = 0x80000000        # guest RAM below the MMIO hole (2 GB)
# Memory layout:
#   guest PA 0x00000000 – 0x7FFFFFFF  → flat offset PA           (2 GB lower RAM)
#   guest PA 0x80000000 – 0xFFFFFFFF  → MMIO hole (PCI devices)
#   guest PA 0x100000000 – 0x47FFFFFFF → flat offset PA-0x80000000 (14 GB upper RAM)

_mem_fd = None


def configure(pid: int, ram_base: int, ram_size: int = None):
    """Override QEMU_PID / RAM_BASE at runtime (called by attach.py after auto-detect)."""
    global QEMU_PID, RAM_BASE, RAM_SIZE, _mem_fd
    if _mem_fd is not None:
        os.close(_mem_fd)
        _mem_fd = None
    QEMU_PID = pid
    RAM_BASE  = ram_base
    if ram_size is not None:
        RAM_SIZE = ram_size


def auto_detect() -> tuple[int, int, int]:
    """
    Find the running qemu-system-x86_64 process and locate its guest RAM mapping.
    Guest RAM is the largest anonymous r/w mapping in QEMU's address space.
    Calls configure() and returns (pid, ram_base, ram_size).
    """
    pid = None
    domain_tag = f'guest={_VIRSH_DOMAIN},'.encode()
    for entry in os.scandir('/proc'):
        if not entry.name.isdigit():
            continue
        try:
            cmdline = open(f'/proc/{entry.name}/cmdline', 'rb').read()
            if b'qemu-system-x86_64' in cmdline and domain_tag in cmdline:
                pid = int(entry.name)
                break
        except OSError:
            continue
    if pid is None:
        raise RuntimeError(f"qemu-system-x86_64 for domain '{_VIRSH_DOMAIN}' not found — is the VM running?")

    best_start, best_size = None, 0
    with open(f'/proc/{pid}/maps') as f:
        for line in f:
            parts = line.split()
            if len(parts) < 5:
                continue
            start, end = (int(x, 16) for x in parts[0].split('-'))
            size  = end - start
            perms = parts[1]
            inode = parts[4]
            name  = parts[5] if len(parts) > 5 else ''
            if ('r' in perms and 'w' in perms and
                    inode == '0' and name == '' and size > best_size):
                best_start, best_size = start, size

    if best_start is None:
        raise RuntimeError("Could not locate guest RAM in /proc/{pid}/maps")

    configure(pid, best_start, best_size)
    return pid, best_start, best_size


# KVM_GET_SREGS ioctl: _IOR(0xAE, 0x83, struct kvm_sregs), sizeof = 312
# CR3 is at byte offset 240 inside struct kvm_sregs
_KVM_GET_SREGS = 0x8138AE83
_SREGS_SIZE    = 312
_CR3_OFFSET    = 240  # after 6+2 kvm_segment (24B each) + 2 kvm_dtable (16B each) + cr0 + cr2

_VIRSH_DOMAIN = 'win10'

def get_vcpu_cr3s(debug=False) -> set[int]:
    """
    Read CR3 from all vCPUs via the QEMU monitor.
    KVM_GET_SREGS from outside the QEMU process always fails (mm mismatch → EIO).
    The monitor has QEMU do the ioctl itself and returns register state as text.
    """
    import subprocess, re
    try:
        r = subprocess.run(
            ['virsh', 'qemu-monitor-command', _VIRSH_DOMAIN, '--hmp', 'info registers'],
            capture_output=True, text=True, timeout=5
        )
        cr3s = set()
        for m in re.finditer(r'CR3=([0-9a-fA-F]+)', r.stdout):
            cr3 = int(m.group(1), 16) & 0x000FFFFFFFFFF000
            if cr3:
                cr3s.add(cr3)
        if debug:
            print(f"[dbg] monitor output:\n{r.stdout.strip()}")
            print(f"[dbg] CR3s from monitor: {[hex(c) for c in cr3s]}")
        return cr3s
    except Exception as e:
        if debug:
            print(f"[dbg] monitor failed: {e}")
        return set()


def _open():
    global _mem_fd
    if _mem_fd is None:
        try:
            _mem_fd = os.open(f"/proc/{QEMU_PID}/mem", os.O_RDWR)
        except PermissionError:
            raise PermissionError("Need root — run with sudo python3 vm_mem.py")
    return _mem_fd

def _pa_to_offset(pa: int) -> int:
    """Convert guest physical address to flat RAM object offset."""
    if pa < BELOW_4G_SIZE:
        return pa
    if pa >= 0x100000000:
        return BELOW_4G_SIZE + (pa - 0x100000000)
    raise ValueError(f"PA {hex(pa)} is in the MMIO hole ({hex(BELOW_4G_SIZE)}-0xFFFFFFFF)")

def read_phys(offset: int, size: int) -> bytes:
    """Read bytes from a flat RAM object offset (not a guest PA)."""
    if offset + size > RAM_SIZE:
        raise ValueError(f"RAM offset 0x{offset:x} out of range")
    return os.pread(_open(), size, RAM_BASE + offset)

def read_u8(pa):  return struct.unpack_from("<B", read_phys(pa, 1))[0]
def read_u16(pa): return struct.unpack_from("<H", read_phys(pa, 2))[0]
def read_u32(pa): return struct.unpack_from("<I", read_phys(pa, 4))[0]
def read_u64(pa): return struct.unpack_from("<Q", read_phys(pa, 8))[0]

def _read_u64_pa(pa: int) -> int:
    """Read a u64 from a guest physical address (applies MMIO hole correction)."""
    return struct.unpack_from("<Q", os.pread(_open(), 8, RAM_BASE + _pa_to_offset(pa)))[0]

def va_to_pa(cr3: int, va: int) -> int | None:
    """
    x86-64 4-level page table walk.
    Returns flat RAM object offset, or None if not mapped / not present.
    Handles 1GB and 2MB huge pages.
    CR3 may have PCID/flag bits — only bits [51:12] are used as physical address.
    All physical addresses go through _pa_to_offset() to handle the MMIO hole.
    """
    pml4_idx = (va >> 39) & 0x1FF
    pdpt_idx = (va >> 30) & 0x1FF
    pd_idx   = (va >> 21) & 0x1FF
    pt_idx   = (va >> 12) & 0x1FF
    pg_off   = va & 0xFFF

    try:
        pml4_pa = cr3 & 0x000FFFFFFFFFF000
        pml4e   = _read_u64_pa(pml4_pa + pml4_idx * 8)
        if not (pml4e & 1): return None

        pdpt_pa = pml4e & 0x000FFFFFFFFFF000
        pdpte   = _read_u64_pa(pdpt_pa + pdpt_idx * 8)
        if not (pdpte & 1): return None
        if pdpte & (1 << 7):                         # 1 GB page
            try:
                off = _pa_to_offset((pdpte & 0x000FFFFFC0000000) | (va & 0x3FFFFFFF))
                return off if off + 1 <= RAM_SIZE else None
            except ValueError:
                return None

        pd_pa = pdpte & 0x000FFFFFFFFFF000
        pde   = _read_u64_pa(pd_pa + pd_idx * 8)
        if not (pde & 1): return None
        if pde & (1 << 7):                           # 2 MB page
            try:
                off = _pa_to_offset((pde & 0x000FFFFFFFE00000) | (va & 0x1FFFFF))
                return off if off + 1 <= RAM_SIZE else None
            except ValueError:
                return None

        pt_pa = pde & 0x000FFFFFFFFFF000
        pte   = _read_u64_pa(pt_pa + pt_idx * 8)
        if not (pte & 1): return None
        try:
            off = _pa_to_offset((pte & 0x000FFFFFFFFFF000) | pg_off)
        except ValueError:
            return None
        return off if off + 1 <= RAM_SIZE else None
    except Exception:
        return None

def read_virt(cr3: int, va: int, size: int) -> bytes | None:
    """
    Read bytes from a guest virtual address using the given CR3.
    Handles reads that cross page boundaries.
    Returns None if any page in the range is not present.
    """
    result = b""
    pos = 0
    while pos < size:
        page_va    = va + pos
        page_off   = page_va & 0xFFF
        chunk_size = min(0x1000 - page_off, size - pos)
        pa = va_to_pa(cr3, page_va)
        if pa is None:
            return None
        result += read_phys(pa, chunk_size)
        pos += chunk_size
    return result

def write_phys(offset: int, data: bytes):
    """Write bytes to a flat RAM object offset (not a guest PA)."""
    if offset + len(data) > RAM_SIZE:
        raise ValueError(f"RAM offset 0x{offset:x} out of range")
    os.pwrite(_open(), data, RAM_BASE + offset)

def write_virt(cr3: int, va: int, data: bytes):
    """Write bytes to a guest virtual address (must be mapped and writable)."""
    size = len(data)
    pos  = 0
    while pos < size:
        page_va    = va + pos
        page_off   = page_va & 0xFFF
        chunk_size = min(0x1000 - page_off, size - pos)
        pa = va_to_pa(cr3, page_va)
        if pa is None:
            raise ValueError(f"VA {hex(page_va)} not mapped")
        write_phys(pa, data[pos:pos + chunk_size])
        pos += chunk_size

def read_str(cr3: int, va: int, max_len: int = 256) -> str:
    """Read a null-terminated ASCII string from guest virtual address."""
    data = read_virt(cr3, va, max_len)
    if data is None:
        return ""
    end = data.find(b"\x00")
    return data[:end].decode("ascii", errors="replace") if end != -1 else data.decode("ascii", errors="replace")

def read_wstr(cr3: int, va: int, max_chars: int = 256) -> str:
    """Read a null-terminated UTF-16LE string (Windows UNICODE_STRING buffer)."""
    data = read_virt(cr3, va, max_chars * 2)
    if data is None:
        return ""
    result = []
    for i in range(0, len(data) - 1, 2):
        ch = struct.unpack_from("<H", data, i)[0]
        if ch == 0:
            break
        result.append(chr(ch))
    return "".join(result)

def scan_phys(pattern: bytes, start: int = 0, end: int = None,
              chunk: int = 0x100000) -> list[int]:
    """
    Scan guest physical memory for a byte pattern.
    Returns list of physical addresses where pattern was found.
    """
    if end is None:
        end = RAM_SIZE
    hits = []
    pos = start
    overlap = len(pattern) - 1
    tail = b""
    while pos < end:
        size = min(chunk, end - pos)
        try:
            data = tail + read_phys(pos, size)
        except Exception:
            pos += size
            tail = b""
            continue
        off = 0
        while True:
            idx = data.find(pattern, off)
            if idx == -1:
                break
            real_pa = pos - len(tail) + idx
            if real_pa >= start:
                hits.append(real_pa)
            off = idx + 1
        tail = data[-overlap:] if overlap > 0 else b""
        pos += size
    return hits

if __name__ == "__main__":
    print(f"[*] QEMU PID : {QEMU_PID}")
    print(f"[*] RAM base : {hex(RAM_BASE)}")
    print(f"[*] RAM size : {RAM_SIZE // (1024**3)} GB")
    test = read_phys(0, 4)
    print(f"[*] Phys 0x0 : {test.hex()}  (should be MBR / zero page)")
