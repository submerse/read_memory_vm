#!/bin/bash
# Refresh page map then immediately run the script

DUMP=/home/sub/win10_quick.dump
PAGE_MAP=/home/sub/pid16884_pages.txt
PID=16884

echo "[*] Dumping VM memory (1-2 min)..."
virsh dump win10 "$DUMP" --memory-only
sudo chmod a+r "$DUMP"

echo "[*] Building fresh VA->GPA map for PID $PID..."
~/.local/bin/vol -f "$DUMP" windows.memmap --pid $PID 2>/dev/null > "$PAGE_MAP"
rm -f "$DUMP"

echo "[*] Page map ready ($(grep -c '^0x' $PAGE_MAP) pages)"
echo "[*] Starting memory reader..."
sudo python3 /home/sub/claude/memory_reader/v1.0.py
