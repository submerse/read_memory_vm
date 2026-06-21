#!/usr/bin/env python3
"""
esp.py — Fortnite ESP overlay (host-side, QEMU/KVM).

Draws boxes over enemy positions projected to screen.

Requirements:
  - PyQt6            (pip install pyqt6)
  - Camera data:     fill CAMERA_CHAIN once found via watch_rotation.py + find_chain.py

Camera data chain (fill these in once found):
  CAM_ROT_ADDR  = None  # direct heap address from watch_rotation.py (per-match only)
  -- OR --
  Use stable chain offsets (GWorld → ... → rot_addr) once find_chain.py reveals them

Usage:
  python3 esp.py

Controls:
  Q / Escape  — quit
"""

import sys, os, math, struct, time, threading
sys.path.insert(0, os.path.dirname(__file__))
import vm_mem
from attach import list_processes, get_modules
from PyQt6.QtWidgets import QApplication, QWidget
from PyQt6.QtGui import QPainter, QColor, QPen, QFont
from PyQt6.QtCore import Qt, QTimer, QRect

# ── Constants ──────────────────────────────────────────────────────────────────
MODULE_NAME = 'FortniteClient-Win64'
GWORLD_OFF  = 0x16c79c18
VT_PAWN     = 0x13544a30
MOVE_COMP   = 0x13552be0

# Screen / window configuration (match your QEMU window size)
SCREEN_W    = 1920
SCREEN_H    = 1080
QEMU_WIN_X  = 0      # QEMU window position on Linux desktop (set with xdotool)
QEMU_WIN_Y  = 0

# Camera data — fill one of these:
# Option A: direct rotation address from watch_rotation.py (changes each match)
CAM_ROT_ADDR = None   # e.g. 0x7febdfcb53cc

# Option B: stable chain — set once find_chain.py reveals the offsets
# (GWorld pointer offsets to reach the CameraManager FCachedViewInfo)
# Example (fill in real values):
#   CAM_CHAIN = [
#       ('ptr', 0x5a0),   # GWorld → GameInstance
#       ('ptr', 0x38),    # GameInstance → LocalPlayers[0]   (deref TArray then [0])
#       ('tarray_0',),    # take first element of TArray
#       ('ptr', 0x30),    # LocalPlayer → PlayerController
#       ('ptr', 0x3c0),   # PlayerController → CameraManager
#       ('add', 0x490),   # CameraManager + offset → FCachedViewInfo
#       ('add', 0x10),    # FCachedViewInfo → FMinimalViewInfo
#   ]
CAM_CHAIN   = None

# Field offsets within FMinimalViewInfo (relative to rot_addr)
# From session: position at rot_addr-0x18 (f32×3), rotation at rot_addr+0x00 (f32×3)
CAM_POS_REL = -0x18    # offset from rot_addr to f32 position  (or None if same base)
CAM_FOV_REL = +0x0C    # offset from rot_addr to f32 FOV


# ── Memory helpers ─────────────────────────────────────────────────────────────
def r8(cr3, va):
    r = vm_mem.read_virt(cr3, va, 8)
    return struct.unpack("<Q", r)[0] if r else None

def rf(cr3, va):
    r = vm_mem.read_virt(cr3, va, 4)
    return struct.unpack("<f", r)[0] if r else None

def is_heap(v):
    return v is not None and 0x10000 < v < 0x7fffffffffff

def in_mod(v, base, size):
    return base <= v < base + size

def vtbl_of(cr3, va, base, size):
    if not is_heap(va): return None
    vt = r8(cr3, va)
    return (vt - base) if vt and base <= vt < base + size else None


# ── World-to-Screen ────────────────────────────────────────────────────────────
def rot_matrix(pitch_deg, yaw_deg, roll_deg):
    """UE5 FRotator → (forward, right, up) unit vectors."""
    p = math.radians(pitch_deg)
    y = math.radians(yaw_deg)
    r = math.radians(roll_deg)
    cp, sp = math.cos(p), math.sin(p)
    cy, sy = math.cos(y), math.sin(y)
    cr_, sr = math.cos(r), math.sin(r)
    fwd   = (cp*cy,           cp*sy,           -sp)
    right = (sr*sp*cy - cr_*sy, sr*sp*sy + cr_*cy, sr*cp)
    up    = (cr_*sp*cy + sr*sy, cr_*sp*sy - sr*cy, cr_*cp)
    return fwd, right, up


def w2s(cam_pos, pitch, yaw, roll, fov_deg, world_pos):
    """Project world_pos to (sx, sy) in pixels. Returns None if behind camera."""
    fwd, right, up = rot_matrix(pitch, yaw, roll)
    dx = world_pos[0] - cam_pos[0]
    dy = world_pos[1] - cam_pos[1]
    dz = world_pos[2] - cam_pos[2]

    tx = dx*right[0] + dy*right[1] + dz*right[2]
    ty = dx*up[0]    + dy*up[1]    + dz*up[2]
    tz = dx*fwd[0]   + dy*fwd[1]   + dz*fwd[2]

    if tz <= 0:
        return None

    tan_fov = math.tan(math.radians(fov_deg / 2))
    sx = SCREEN_W/2 + (tx / tz) / tan_fov * (SCREEN_W / 2)
    sy = SCREEN_H/2 - (ty / tz) / tan_fov * (SCREEN_W / 2)
    return (sx, sy)


# ── Game data reader (runs in background thread) ──────────────────────────────
class GameReader:
    def __init__(self):
        self.cr3 = None
        self.base = 0
        self.size = 0
        self.gworld = 0
        self.ready = False

        # Shared state (updated by reader thread, read by render thread)
        self._lock = threading.Lock()
        self.enemies  = []   # list of (x, y, z) world positions
        self.cam_pos  = (0.0, 0.0, 0.0)
        self.cam_rot  = (0.0, 0.0, 0.0)  # pitch, yaw, roll
        self.cam_fov  = 90.0
        self.rot_addr = CAM_ROT_ADDR     # can be updated at runtime

    def connect(self):
        vm_mem.auto_detect()
        procs = list_processes()
        fort = next((p for p in procs if 'Fortnite' in p['name']), None)
        if not fort:
            print("[!] Fortnite process not found")
            return False
        mods, cr3 = get_modules(fort['ep_pa'], fort['cr3'])
        if not mods: return False
        mm = next((m for m in mods if MODULE_NAME in m['name']), None)
        if not mm: return False
        self.cr3, self.base, self.size = cr3, mm['base'], mm['size']
        gw = r8(cr3, self.base + GWORLD_OFF)
        if not is_heap(gw): return False
        self.gworld = gw
        print(f"[+] CR3={hex(cr3)}  base={hex(self.base)}  GWorld={hex(gw)}")
        self.ready = True
        return True

    def _read_camera(self):
        if not self.rot_addr:
            return
        raw = vm_mem.read_virt(self.cr3, self.rot_addr, 12)
        if not raw: return
        try: pitch, yaw, roll = struct.unpack("<3f", raw)
        except: return
        if not all(not math.isnan(v) and abs(v) <= 360 for v in (pitch, yaw, roll)):
            return

        pos_addr = self.rot_addr + CAM_POS_REL
        pr = vm_mem.read_virt(self.cr3, pos_addr, 12)
        if pr:
            try: cx, cy, cz = struct.unpack("<3f", pr)
            except: cx = cy = cz = 0.0
        else:
            cx = cy = cz = 0.0

        fov_addr = self.rot_addr + CAM_FOV_REL
        fovr = vm_mem.read_virt(self.cr3, fov_addr, 4)
        if fovr:
            try: fov, = struct.unpack("<f", fovr)
            except: fov = 90.0
        else:
            fov = 90.0
        if not (50 < fov < 120): fov = 90.0

        with self._lock:
            self.cam_pos = (cx, cy, cz)
            self.cam_rot = (pitch, yaw, roll)
            self.cam_fov = fov

    def _read_pawns(self):
        seen = set()
        positions = []

        def scan_level(lv_va):
            if lv_va in seen: return []
            seen.add(lv_va)
            subs = []
            raw = vm_mem.read_virt(self.cr3, lv_va, 0x2800)
            if raw is None: return subs
            for off in range(0x90, min(len(raw)-16, 0x2800), 8):
                dp  = struct.unpack_from("<Q", raw, off)[0]
                cnt = struct.unpack_from("<i", raw, off + 8)[0]
                mx  = struct.unpack_from("<i", raw, off + 12)[0]
                if not is_heap(dp) or in_mod(dp, self.base, self.size): continue
                if not (1 <= cnt <= 2000) or mx < cnt or mx > 4000: continue
                first = r8(self.cr3, dp)
                if not is_heap(first): continue
                if vtbl_of(self.cr3, first, self.base, self.size) is None: continue
                for i in range(min(cnt, 200)):
                    av = r8(self.cr3, dp + i*8)
                    if not is_heap(av): continue
                    vt = vtbl_of(self.cr3, av, self.base, self.size)
                    if vt == VT_PAWN:
                        cv = r8(self.cr3, av + 0x70)
                        if not is_heap(cv): continue
                        if vtbl_of(self.cr3, cv, self.base, self.size) != MOVE_COMP: continue
                        pr = vm_mem.read_virt(self.cr3, cv + 0x18, 24)
                        if not pr: continue
                        try: x, y, z = struct.unpack("<3d", pr)
                        except: continue
                        if all(not math.isnan(v) and abs(v) < 4e5 for v in (x,y,z)):
                            positions.append((x, y, z))
                    if vt in (0x13708260, 0x13709280): subs.append(av)
            return subs

        for lv_off in [0x190, 0x198]:
            lv_va = r8(self.cr3, self.gworld + lv_off)
            if not is_heap(lv_va): continue
            subs = scan_level(lv_va)
            for sl in subs:
                scan_level(sl)

        with self._lock:
            self.enemies = positions

    def tick(self):
        if not self.ready: return
        try:
            self._read_camera()
            self._read_pawns()
        except Exception as e:
            print(f"[!] reader error: {e}")

    def get_state(self):
        with self._lock:
            return (list(self.enemies),
                    self.cam_pos,
                    self.cam_rot,
                    self.cam_fov)


# ── Overlay window ─────────────────────────────────────────────────────────────
class Overlay(QWidget):
    def __init__(self, reader):
        super().__init__()
        self.reader = reader
        self._build_window()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update)
        self.timer.start(33)   # ~30fps

    def _build_window(self):
        self.setWindowTitle("ESP")
        self.setGeometry(QEMU_WIN_X, QEMU_WIN_Y, SCREEN_W, SCREEN_H)
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint |
            Qt.WindowType.WindowStaysOnTopHint |
            Qt.WindowType.Tool
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    def paintEvent(self, _event):
        enemies, cam_pos, cam_rot, cam_fov = self.reader.get_state()
        pitch, yaw, roll = cam_rot

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        if not self.reader.ready:
            painter.setPen(QColor(255, 0, 0))
            painter.setFont(QFont("monospace", 14))
            painter.drawText(20, 40, "ESP: waiting for Fortnite…")
            painter.end()
            return

        if self.reader.rot_addr is None:
            painter.setPen(QColor(255, 255, 0))
            painter.setFont(QFont("monospace", 12))
            painter.drawText(20, 40, "No camera address — run watch_rotation.py first")
            painter.drawText(20, 60, f"Found {len(enemies)} entities")
            # Still draw dots if we have a rough direction guess
            painter.end()
            return

        # HUD: camera info
        painter.setPen(QColor(0, 255, 0))
        painter.setFont(QFont("monospace", 11))
        painter.drawText(10, 20,
            f"cam  ({cam_pos[0]:.0f},{cam_pos[1]:.0f},{cam_pos[2]:.0f})  "
            f"p={pitch:.1f}° y={yaw:.1f}° r={roll:.1f}°  fov={cam_fov:.1f}°  "
            f"ents={len(enemies)}")

        # Draw each enemy
        box_pen   = QPen(QColor(255, 0, 0), 2)
        dot_pen   = QPen(QColor(255, 80, 80), 3)
        label_pen = QPen(QColor(255, 255, 100), 1)

        for wx, wy, wz in enemies:
            # Project feet
            feet = w2s(cam_pos, pitch, yaw, roll, cam_fov, (wx, wy, wz))
            if feet is None: continue
            fx, fy = feet
            if not (0 <= fx < SCREEN_W and 0 <= fy < SCREEN_H): continue

            # Project head (+180cm above feet in UE Z-up)
            head = w2s(cam_pos, pitch, yaw, roll, cam_fov, (wx, wy, wz + 180))
            if head is None: continue
            hx, hy = head

            # Box dimensions from head-feet span
            box_h = abs(fy - hy)
            box_w = max(box_h * 0.4, 8)
            cx = (fx + hx) / 2

            # Distance (cm → m)
            dist_m = math.sqrt((wx - cam_pos[0])**2 +
                               (wy - cam_pos[1])**2 +
                               (wz - cam_pos[2])**2) / 100

            if box_h < 4:
                # Too small — just draw a dot
                painter.setPen(dot_pen)
                painter.drawEllipse(int(fx)-2, int(fy)-2, 5, 5)
            else:
                # Bounding box
                painter.setPen(box_pen)
                rect = QRect(int(cx - box_w/2), int(hy),
                             int(box_w), int(box_h))
                painter.drawRect(rect)

                # Distance label
                painter.setPen(label_pen)
                painter.setFont(QFont("monospace", 9))
                painter.drawText(int(cx - 20), int(hy - 4),
                                 f"{dist_m:.0f}m")

        painter.end()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Q, Qt.Key.Key_Escape):
            QApplication.quit()


# ── Main ────────────────────────────────────────────────────────────────────────
def main():
    reader = GameReader()
    if not reader.connect():
        print("[!] Could not connect — is Fortnite running in the VM?")

    # Background reader thread
    def reader_loop():
        while True:
            reader.tick()
            time.sleep(0.1)

    t = threading.Thread(target=reader_loop, daemon=True)
    t.start()

    app = QApplication(sys.argv)
    overlay = Overlay(reader)
    overlay.show()

    print("[*] Overlay running — press Q in the overlay window to quit")
    if CAM_ROT_ADDR is None:
        print("[!] CAM_ROT_ADDR not set — run watch_rotation.py to find it,")
        print("    then set CAM_ROT_ADDR at the top of esp.py")
        print("    Enemy count will still be shown.")

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
