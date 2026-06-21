#!/bin/bash
# Enable QEMU GDB stub on port 1234 at runtime (no VM restart needed)
echo "[*] Enabling GDB stub on port 1234..."
virsh qemu-monitor-command win10 --hmp "gdbserver tcp::1234"
echo "[*] Done. Connect with: python3 /home/sub/claude/memory_reader/gdb_client.py"
