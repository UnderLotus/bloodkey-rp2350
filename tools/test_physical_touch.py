#!/usr/bin/env python3
"""
Interactive physical-touch verification for bloodkey-rp2350 (clean SIM=0 firmware).

Run from Mac mini (or SSH into Mac mini while standing by the RP2350-Zero):
  uv run --with fido2 --with cryptography python3 tools/test_physical_touch.py

Walks through:
  1. LED R -> G -> B color-order check + GetInfo check.
  2. Real MakeCredential (board flashes BLUE -> tap BOOT button -> flashes GREEN).
  3. Hardware reboot via `picotool reboot -f` (proves QSPI Flash persistence).
  4. Real GetAssertion (board flashes BLUE -> tap BOOT button -> verifies ES256 DER sig).
  5. Optional hands-free CANCEL check (board flashes BLUE, don't touch -> auto-cancels in 2s -> flashes RED).
"""

from __future__ import annotations

import glob
import hashlib
import os
import select
import subprocess
import sys
import termios
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice


def cdc_cmd(cmd: bytes, wait_s: float = 0.4) -> str:
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    if not ports:
        return "(no CDC port)"
    fd = os.open(ports[0], os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        a = termios.tcgetattr(fd)
        a[0] = a[1] = a[3] = 0
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        termios.tcsetattr(fd, termios.TCSANOW, a)
        os.write(fd, cmd)
        out = b""
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(fd, 1024)
                except OSError:
                    chunk = b""
                if chunk:
                    out += chunk
        return out.decode("utf-8", errors="replace").strip()
    finally:
        os.close(fd)


def wait_fido() -> CtapHidDevice:
    for _ in range(60):
        devs = [d for d in CtapHidDevice.list_devices() if d.descriptor.vid == 0x2E8A and d.descriptor.pid == 0x0009]
        if devs:
            return devs[0]
        time.sleep(0.25)
    raise RuntimeError("BloodKey RP2350 FIDO2 HID device not found")


def cose_to_pubkey(cose_key: dict) -> ec.EllipticCurvePublicKey:
    nums = ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose_key[-2], "big"),
        int.from_bytes(cose_key[-3], "big"),
        ec.SECP256R1(),
    )
    return nums.public_key()


def main() -> int:
    print("=== [1/5] Checking clean SIM=0 firmware & LED R->G->B demo ===")
    status = cdc_cmd(b"?l", wait_s=0.4)
    print(status)
    assert "CORE=blood" in status and "SIM=0" in status, f"Expected clean SIM=0 firmware, got: {status}"
    print("  (Watch the RP2350-Zero LED: Red -> Green -> Blue -> gentle teal breathing)")
    time.sleep(1.2)

    dev = wait_fido()
    ctap = Ctap2(dev)
    info = ctap.get_info()
    print(f"  Connected: {dev.descriptor.product_name}, versions={info.versions}, aaguid={info.aaguid}")

    rp_id = "bloodkey-physical.test"
    rp = {"id": rp_id, "name": "BloodKey Physical Test"}
    user = {"id": b"physical-user", "name": "you@bloodkey.test"}
    params = [{"type": "public-key", "alg": -7}]
    cdh_make = hashlib.sha256(f"make-{time.time()}".encode()).digest()

    print("\n=== [2/5] MakeCredential — PHYSICAL TOUCH TEST ===")
    print(">>> 板子現在會閃【藍燈】，請輕按一下板上的 BOOT 鍵！（不會重開機）<<<")
    att = ctap.make_credential(cdh_make, rp, user, params)
    cred_id = att.auth_data.credential_data.credential_id
    pub_key = cose_to_pubkey(att.auth_data.credential_data.public_key)
    print(f"[PASS] MakeCredential 成功！（應看到閃綠燈）cred_id={cred_id.hex()[:24]}...")
    dev.close()

    print("\n=== [3/5] Rebooting RP2350-Zero via `picotool reboot -f` (Flash persistence check) ===")
    subprocess.run(["picotool", "reboot", "-f"], check=True)
    time.sleep(2.0)

    dev = wait_fido()
    ctap = Ctap2(dev)
    cdh_get = hashlib.sha256(f"get-{time.time()}".encode()).digest()

    print("\n=== [4/5] Post-Reboot GetAssertion — PHYSICAL TOUCH TEST ===")
    print(">>> 板子再次閃【藍燈】，請再輕按一下 BOOT 鍵完成驗簽！<<<")
    assertion = ctap.get_assertion(rp_id, cdh_get, allow_list=[{"type": "public-key", "id": cred_id}])
    pub_key.verify(assertion.signature, bytes(assertion.auth_data) + cdh_get, ec.ECDSA(hashes.SHA256()))
    print(f"[PASS] 重開機後 ES256 DER 驗簽成功！UP={assertion.auth_data.flags & 1}, counter={assertion.auth_data.counter}")

    print("\n=== [5/5] No-touch CANCEL check (DO NOT press BOOT for 2 seconds) ===")
    ev = threading.Event()
    threading.Timer(1.5, ev.set).start()
    try:
        ctap.get_assertion(rp_id, cdh_get, allow_list=[{"type": "public-key", "id": cred_id}], event=ev)
        raise AssertionError("Expected KEEPALIVE_CANCEL")
    except CtapError as e:
        assert e.code == CtapError.ERR.KEEPALIVE_CANCEL
        print("[PASS] 未觸碰取消成功（應看到閃紅橘燈），未產生簽章！")

    dev.close()
    print("\n=== ALL PHYSICAL TOUCH + LED + REBOOT TESTS PASSED! ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
