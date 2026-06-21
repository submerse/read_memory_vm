#!/usr/bin/env python3
"""
CS:GO memory reader/writer — host-side via /proc/<qemu_pid>/mem + page walk.
No GDB stub, no VM pausing. Run as root: sudo python3 v1.0.py
"""

import struct
import time
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
import attach

# CS:GO offsets (relative to client.dll base, 32-bit WOW64 process)
ENTITY_LIST_PTR    = 0x04E2520C
ENTITY_STRIDE      = 0x8
ENTITY_COUNT       = 64
TEAM_OFFSET        = 0xEC
HEALTH_OFFSET      = 0xF8

FORCE_IF_WRONG = {
    0x0934: 256,
    0x0978: 1,
}
TOGGLE_OFFSETS = {
    0x0A20: 1,
    0x0A24: 1,
}

LOCAL_PLAYER_BASE    = 0x0523BCC4
LOCAL_PLAYER_OFFSETS = [0x8C, 0x40, 0xB8]

CR3 = 0  # set at startup by _auto_attach()


# ── thin memory helpers ───────────────────────────────────────────────────────

def read_uint(va: int) -> int:
    data = vm_mem.read_virt(CR3, va, 4)
    if data is None:
        raise ValueError(f"unmapped VA {hex(va)}")
    return struct.unpack_from("<I", data)[0]

def read_int(va: int) -> int:
    data = vm_mem.read_virt(CR3, va, 4)
    if data is None:
        raise ValueError(f"unmapped VA {hex(va)}")
    return struct.unpack_from("<i", data)[0]

def write_int(va: int, val: int):
    vm_mem.write_virt(CR3, va, struct.pack("<i", val))


# ── game logic ────────────────────────────────────────────────────────────────

def get_local_team_num(client):
    try:
        local_player = read_uint(client + LOCAL_PLAYER_BASE)
        for offset in LOCAL_PLAYER_OFFSETS[:-1]:
            local_player = read_uint(local_player + offset)
        return read_int(local_player + LOCAL_PLAYER_OFFSETS[-1])
    except Exception:
        return None


def read_entity_list(client):
    base = client + ENTITY_LIST_PTR
    entities = []
    for i in range(ENTITY_COUNT):
        try:
            ptr = read_uint(base + i * ENTITY_STRIDE)
            if ptr:
                entities.append(ptr)
        except Exception:
            continue
    return entities


def force_offsets(entity_list, toggle, my_team_num):
    if my_team_num is None:
        return
    for entity_ptr in entity_list:
        try:
            team   = read_int(entity_ptr + TEAM_OFFSET)
            health = read_int(entity_ptr + HEALTH_OFFSET)
            if team == 0 or health <= 0 or team == my_team_num:
                continue
            for offset, desired_val in FORCE_IF_WRONG.items():
                if read_int(entity_ptr + offset) != desired_val:
                    write_int(entity_ptr + offset, desired_val)
            for offset, desired_val in TOGGLE_OFFSETS.items():
                write_int(entity_ptr + offset, desired_val if toggle else 0)
        except Exception:
            continue


# ── main loop ─────────────────────────────────────────────────────────────────

def _auto_attach():
    print("[*] Auto-detecting QEMU…", flush=True)
    pid, ram_base, ram_size = vm_mem.auto_detect()
    print(f"[+] QEMU PID={pid}  RAM_BASE={hex(ram_base)}", flush=True)

    print("[*] Locating csgo.exe…", flush=True)
    procs = attach.list_processes()
    csgo = next((p for p in procs if "csgo" in p["name"].lower()), None)
    if csgo is None:
        raise RuntimeError("csgo.exe not found — is the game running?")
    cr3 = csgo["cr3"]
    print(f"[+] csgo.exe  PID={csgo['pid']}  CR3={hex(cr3)}", flush=True)

    print("[*] Enumerating modules…", flush=True)
    mods = attach.get_modules(csgo["ep_pa"], cr3)
    client = next((m for m in mods if m["name"].lower() == "client.dll"), None)
    if client is None:
        print(f"[!] client.dll not found — {len(mods)} modules returned:", flush=True)
        for m in mods:
            print(f"    {hex(m['base']):>12}  {m['name']!r}", flush=True)
        raise RuntimeError("client.dll not found in csgo.exe module list")
    print(f"[+] client.dll  base={hex(client['base'])}  size={hex(client['size'])}", flush=True)

    return cr3, client["base"]


def main():
    global CR3
    CR3, CLIENT_DLL = _auto_attach()

    mz = vm_mem.read_virt(CR3, CLIENT_DLL, 2)
    if mz != b"MZ":
        print(f"[!] No MZ at client.dll base ({mz}) — page walk may have failed", flush=True)
        sys.exit(1)
    print("[+] MZ header confirmed at client.dll", flush=True)
    print("[*] Starting loop — Ctrl+C to stop\n", flush=True)

    toggle = False
    itr    = 0
    while True:
        try:
            my_team  = get_local_team_num(CLIENT_DLL)
            entities = read_entity_list(CLIENT_DLL)
            force_offsets(entities, toggle, my_team)
            toggle = not toggle
            itr   += 1
            if itr % 20 == 0:  # status line every ~1 second
                print(f"[~] team={my_team}  entities={len(entities)}  itr={itr}", flush=True)
            time.sleep(0.05)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[ERROR] {e}", flush=True)
            break

    print("[*] Done", flush=True)


if __name__ == "__main__":
    main()
