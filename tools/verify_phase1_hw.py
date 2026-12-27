#!/usr/bin/env python3
"""
Phase 1 physical hardware verification script for bloodkey-rp2350.

Verifies:
1. Initial flash of phase1-A.uf2 (from BOOTSEL) -> USB CDC enumeration ->
   Blood Hazard3 RV32IMAC output matches macOS Blood oracle bit-for-bit.
2. Direct hands-free update from running phase1-A -> phase1-B via
   `picotool load -f -x` (zero physical button presses!).
3. Re-enumeration and oracle verification on phase1-B.
4. Reverse hands-free update phase1-B -> phase1-A to confirm reset remains intact.

Safety: NEVER runs `picotool otp` or live `picotool info -a`.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

BKY_RE = re.compile(
    r"BKY BUILD=(?P<build>\S+)\s+ARCH=(?P<arch>\S+)\s+BLOOD=(?P<blood>\S+)\s+"
    r"TICK=(?P<tick>\d+)\s+STEP1=(?P<step1>0x[0-9a-fA-F]+)\s+"
    r"CSUM64=(?P<csum64>0x[0-9a-fA-F]+)\s+LED=(?P<led>0x[0-9a-fA-F]+)\s+TRAPS=(?P<traps>\d+)"
)


def compute_host_oracle(seed: int = 0x424B5931) -> tuple[int, int]:
    """Reference arithmetic matching blood_core/src/smoke.blood (also cross-checked by `blood test`)."""
    def smoke_step(tick: int, s: int) -> int:
        x = (tick ^ s) & 0xFFFFFFFF
        y = ((x * 1664525) + 1013904223) & 0xFFFFFFFF
        return (y ^ (y >> 16)) & 0xFFFFFFFF

    acc = seed & 0xFFFFFFFF
    for i in range(64):
        nxt = smoke_step(i, acc)
        acc = (acc ^ nxt ^ ((i * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return smoke_step(1, seed), acc


def find_usbmodem(timeout_s: float = 15.0) -> str:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ports = sorted(glob.glob("/dev/cu.usbmodem*"))
        if ports:
            return ports[0]
        time.sleep(0.2)
    raise RuntimeError("Timed out waiting for /dev/cu.usbmodem* to enumerate")


def read_bky_status(port: str, expected_build: str, timeout_s: float = 10.0) -> dict[str, str]:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)

        buf = b""
        deadline = time.monotonic() + timeout_s
        last_ping = 0.0
        while time.monotonic() < deadline:
            now = time.monotonic()
            if now - last_ping >= 0.4:
                try:
                    os.write(fd, b"?")
                except OSError:
                    pass
                last_ping = now
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(fd, 512)
                except OSError:
                    chunk = b""
                if chunk:
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        text = line.decode("utf-8", errors="replace").strip()
                        if not text:
                            continue
                        print(f"  [CDC] {text}")
                        m = BKY_RE.search(text)
                        if m and m.group("build") == expected_build:
                            return m.groupdict()
        raise RuntimeError(f"Timed out waiting for BKY line with BUILD={expected_build} on {port}")
    finally:
        os.close(fd)


def flash_image(img: Path, force: bool, ignore_partitions: bool = False) -> None:
    cmd = ["picotool", "load"]
    if force:
        cmd.append("-f")
    if ignore_partitions:
        cmd.append("--ignore-partitions")
    cmd.extend(["-v", "-x", str(img)])
    print(f"[flash] {' '.join(cmd)}")
    res = subprocess.run(cmd, text=True, capture_output=True)
    if res.stdout:
        print(res.stdout.strip())
    if res.stderr:
        print(res.stderr.strip(), file=sys.stderr)
    if res.returncode != 0:
        raise RuntimeError(f"picotool load failed ({res.returncode})")


def verify_running_build(expected_build: str, exp_step1: int, exp_csum64: int) -> None:
    time.sleep(1.2)
    port = find_usbmodem(timeout_s=15.0)
    print(f"[verify] Connected to {port}, expecting BUILD={expected_build}")
    info = read_bky_status(port, expected_build)
    got_step1 = int(info["step1"], 16)
    got_csum64 = int(info["csum64"], 16)
    got_traps = int(info["traps"])
    assert info["arch"] == "RP2350-Hazard3-RV32IMAC", f"Unexpected arch: {info['arch']}"
    assert got_step1 == exp_step1, f"STEP1 mismatch: got 0x{got_step1:08x}, expected 0x{exp_step1:08x}"
    assert got_csum64 == exp_csum64, f"CSUM64 mismatch: got 0x{got_csum64:08x}, expected 0x{exp_csum64:08x}"
    assert got_traps == 0, f"Unexpected Blood traps: {got_traps}"
    print(
        f"[PASS] {expected_build}: STEP1=0x{got_step1:08x} CSUM64=0x{got_csum64:08x} "
        f"matches macOS Blood oracle bit-for-bit (TRAPS=0)"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Blood Phase 1 A->B->A on physical RP2350")
    ap.add_argument("--build-dir", default=str(Path(__file__).resolve().parent.parent / "build"))
    ap.add_argument("--skip-initial-flash", action="store_true", help="Assume phase1-A is already running")
    args = ap.parse_args()

    bdir = Path(args.build_dir)
    elf_a = bdir / "bloodkey_phase1-A.elf"
    uf2_a = bdir / "bloodkey_phase1-A.uf2"
    uf2_b = bdir / "bloodkey_phase1-B.uf2"
    for f in (elf_a, uf2_a, uf2_b):
        if not f.exists():
            raise RuntimeError(f"Missing firmware image: {f}")

    exp_step1, exp_csum64 = compute_host_oracle()
    print(f"[oracle] Expected STEP1=0x{exp_step1:08x} CSUM64=0x{exp_csum64:08x}")

    if not args.skip_initial_flash:
        print("=== Step 1: Initial flash phase1-A UF2 (from clean BOOTSEL) ===")
        flash_image(uf2_a, force=False, ignore_partitions=False)
    verify_running_build("phase1-A", exp_step1, exp_csum64)

    print("=== Step 2: Direct hands-free UF2 update phase1-A -> phase1-B (no BOOTSEL press) ===")
    flash_image(uf2_b, force=True, ignore_partitions=False)
    verify_running_build("phase1-B", exp_step1, exp_csum64)

    print("=== Step 3: Reverse hands-free UF2 update phase1-B -> phase1-A (no BOOTSEL press) ===")
    flash_image(uf2_a, force=True, ignore_partitions=False)
    verify_running_build("phase1-A", exp_step1, exp_csum64)

    print("=== GATE G1 PHYSICAL VERIFICATION PASSED (A -> B -> A) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
