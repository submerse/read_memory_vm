#!/bin/bash
# Quick-run commands for the VM memory reader workflow
# Usage: bash cmds.sh <step>
#   bash cmds.sh test_cr3
#   bash cmds.sh inspect
#   bash cmds.sh dump_pe

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

case "$1" in
  test_cr3)
    sudo python3 -c "
import sys; sys.path.insert(0, '$SCRIPT_DIR')
import vm_mem
vm_mem.auto_detect()
cr3s = vm_mem.get_vcpu_cr3s(debug=True)
print('CR3s found:', [hex(c) for c in cr3s])
" 2>"$SCRIPT_DIR/error.txt"
    ;;
  inspect)
    sudo python3 "$SCRIPT_DIR/inspect.py" fortnite 2>"$SCRIPT_DIR/error.txt"
    ;;
  dump_pe)
    sudo python3 "$SCRIPT_DIR/dump_game.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  vm_info)
    echo "=== virsh domain info ==="
    virsh dominfo win10
    echo ""
    echo "=== all QEMU processes ==="
    ps aux | grep '[q]emu-system'
    ;;
  qemu_maps)
    QPID=$(ps aux | grep '[q]emu-system' | awk '{print $2}' | head -1)
    echo "QEMU PID: $QPID"
    sudo awk '{
      split($1,a,"-"); start=strtonum("0x"a[1]); end=strtonum("0x"a[2]); size=end-start
      if(size>0x800000)
        printf "%s  size=%8.3fGB  perm=%s  inode=%s  file=%s\n", $1, size/1073741824, $2, $5, (NF>5?$NF:"(anon)")
    }' /proc/$QPID/maps
    ;;
  inspect_dbg)
    sudo python3 "$SCRIPT_DIR/inspect.py" fortnite 2>&1 | head -50
    ;;
  gworld)
    sudo python3 "$SCRIPT_DIR/find_gworld.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  verify)
    sudo python3 "$SCRIPT_DIR/verify_gworld.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  scan_world)
    sudo python3 "$SCRIPT_DIR/scan_world.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  probe)
    sudo python3 "$SCRIPT_DIR/probe.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  walk)
    sudo python3 "$SCRIPT_DIR/walk_levels.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  dump_world)
    sudo python3 "$SCRIPT_DIR/dump_world.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  scan_pl)
    sudo python3 "$SCRIPT_DIR/scan_pl.py" 2>"$SCRIPT_DIR/error.txt"
    ;;
  *)
    echo "Usage: bash cmds.sh <step>"
    echo "  test_cr3   — test vCPU CR3 fix"
    echo "  inspect    — attach inspect.py to Fortnite"
    echo "  inspect_dbg — attach with stderr visible (shows crash)"
    echo "  gworld     — scan for GWorld candidates"
    echo "  dump_pe    — scan RAM for PE images and dump"
    echo "  qemu_maps  — show QEMU large r/w memory mappings"
    ;;
esac
