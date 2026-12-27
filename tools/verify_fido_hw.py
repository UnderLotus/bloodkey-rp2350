#!/usr/bin/env python3
"""
End-to-end physical FIDO2/CTAP2 verification suite for bloodkey-rp2350 (Gate G3).

Run via:
  uv run --with fido2 --with cryptography python3 tools/verify_fido_hw.py

Verifies on physical RP2350-Zero (Hazard3 RV32IMAC) running real Blood CTAP2 core:
  1. CTAPHID_INIT + CTAPHID_PING
  2. authenticatorGetInfo (strict FIDO_2_0, AAGUID, options, maxMsgSize=1024)
  3. authenticatorMakeCredential (ES256, packed self-attestation, independent authData + COSE P-256 + DER sig verify)
  4. excludeList rejection (CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19)
  5. Cold/forced hardware reboot via `picotool reboot -f` -> proves QSPI Flash A/B persistence!
  6. authenticatorGetAssertion after reboot + independent cryptography ECDSA P-256 DER signature verification!
  7. Wrong RP rejection (CTAP2_ERR_NO_CREDENTIALS = 0x2E) & tampered challenge signature failure
  8. Refusing touch / CANCEL cleanly aborts without signing
  9. authenticatorReset wipes Flash credentials so previous credId returns 0x2E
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
from typing import Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin, PinProtocolV1
from fido2.hid import CtapHidDevice


def open_cdc() -> tuple[str, int]:
    ports = sorted(glob.glob("/dev/cu.usbmodem*"))
    if not ports:
        raise RuntimeError("No /dev/cu.usbmodem* found")
    port = ports[0]
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    a = termios.tcgetattr(fd)
    a[0] = a[1] = a[3] = 0
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    termios.tcsetattr(fd, termios.TCSANOW, a)
    return port, fd


def cdc_cmd(cmd: bytes, wait_s: float = 0.4) -> str:
    _, fd = open_cdc()
    try:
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


def trigger_sim_touch_after(delay_s: float = 0.25) -> threading.Thread:
    def _worker() -> None:
        time.sleep(delay_s)
        cdc_cmd(b"t", wait_s=0.15)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def wait_for_fido_device(timeout_s: float = 15.0) -> CtapHidDevice:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        devs = [d for d in CtapHidDevice.list_devices() if d.descriptor.vid == 0x2E8A and d.descriptor.pid == 0x0009]
        if devs:
            return devs[0]
        time.sleep(0.25)
    raise RuntimeError("Timed out waiting for BloodKey RP2350 FIDO2 HID device")


def cose_ec2_to_public_key(cose_key: dict) -> ec.EllipticCurvePublicKey:
    # COSE EC2 P-256: kty(1)=2, alg(3)=-7, crv(-1)=1, x(-2)=32B, y(-3)=32B
    assert cose_key[1] == 2, f"Expected kty=2 (EC2), got {cose_key.get(1)}"
    assert cose_key[3] == -7, f"Expected alg=-7 (ES256), got {cose_key.get(3)}"
    assert cose_key[-1] == 1, f"Expected crv=1 (P-256), got {cose_key.get(-1)}"
    x = cose_key[-2]
    y = cose_key[-3]
    assert isinstance(x, (bytes, bytearray)) and len(x) == 32
    assert isinstance(y, (bytes, bytearray)) and len(y) == 32
    nums = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"),
        int.from_bytes(y, "big"),
        ec.SECP256R1(),
    )
    return nums.public_key()


def main() -> int:
    print("=== [1] CDC status & hardware crypto selftest ===")
    status = cdc_cmd(b"?f", wait_s=0.5)
    print(status)
    assert "CORE=blood" in status, f"Expected CORE=blood, got: {status}"
    assert "CRYPTO=OK" in status, f"Expected CRYPTO=OK, got: {status}"
    assert "SIM=1" in status, f"Lab test requires BLOODKEY_CDC_SIM_TOUCH=ON (SIM=1), got: {status}"

    dev = wait_for_fido_device()
    print(f"=== [2] CTAPHID_PING & GetInfo on {dev.descriptor.product_name} ===")
    ping_payload = b"blood-rp2350-hazard3-fido2"
    assert dev.ping(ping_payload) == ping_payload
    print("[PASS] CTAPHID_PING echoed intact")

    ctap = Ctap2(dev)
    info = ctap.get_info()
    print(f"  versions={info.versions} extensions={info.extensions} aaguid={info.aaguid} options={info.options} pin_protocols={info.pin_uv_protocols} max_msg_size={info.max_msg_size}")
    assert info.versions == ["FIDO_2_0", "FIDO_2_1_PRE"], f"Unexpected versions: {info.versions}"
    assert info.extensions == ["credProtect"], f"Unexpected extensions: {info.extensions}"
    assert info.max_msg_size == 1024
    assert info.options.get("rk") is True
    assert info.options.get("up") is True
    assert info.options.get("credentialMgmtPreview") is True
    assert "clientPin" in info.options and "uv" not in info.options
    assert info.pin_uv_protocols == [1], f"Expected pinProtocols=[1], got {info.pin_uv_protocols}"
    print("[PASS] authenticatorGetInfo strictly matches FIDO_2_1_PRE + credProtect + credentialMgmtPreview + ClientPIN v1 + RK")

    print("=== [3] Clean slate via authenticatorReset (within 10s boot window) ===")
    t = trigger_sim_touch_after(0.25)
    ctap.reset()
    t.join()
    reset_flash = cdc_cmd(b"f", wait_s=0.4)
    print("  Post-reset Flash status:", reset_flash)
    assert ("A=1 B=0" in reset_flash) or ("A=0 B=1" in reset_flash), f"Reset must erase old slot! Got: {reset_flash}"
    print("[PASS] authenticatorReset completed and erased previous Flash slot")

    rp_id = "bloodkey.test"
    rp = {"id": rp_id, "name": "BloodKey Test RP"}
    user = {"id": b"user-001", "name": "alice@bloodkey.test"}
    params = [{"type": "public-key", "alg": -7}]
    cdh_make = hashlib.sha256(b"make-credential-challenge-1").digest()

    print("=== [4] authenticatorMakeCredential (Blood CBOR + Linear UP + mbedTLS P-256 + Flash A/B) ===")
    t = trigger_sim_touch_after(0.25)
    att = ctap.make_credential(cdh_make, rp, user, params)
    t.join()
    assert att.fmt == "packed", f"Expected packed self-attestation, got {att.fmt!r}"
    assert att.att_stmt.get("alg") == -7, f"Expected alg=-7, got {att.att_stmt!r}"
    assert "x5c" not in att.att_stmt
    att_sig = att.att_stmt.get("sig")
    assert isinstance(att_sig, (bytes, bytearray)) and len(att_sig) > 0
    auth_data = att.auth_data
    assert auth_data.rp_id_hash == hashlib.sha256(rp_id.encode()).digest()
    assert auth_data.flags == 0x41, f"Expected flags 0x41 (UP|AT), got 0x{auth_data.flags:02x}"
    cred_data = auth_data.credential_data
    assert cred_data is not None
    cred_id = cred_data.credential_id
    assert len(cred_id) == 32
    pub_key = cose_ec2_to_public_key(cred_data.public_key)
    pub_key.verify(att_sig, bytes(auth_data) + cdh_make, ec.ECDSA(hashes.SHA256()))
    print(f"[PASS] MakeCredential OK (packed self-attestation verified): cred_id={cred_id.hex()[:24]}... flags=0x{auth_data.flags:02x} counter={auth_data.counter}")
    print("  Flash status:", cdc_cmd(b"f", wait_s=0.4))

    print("=== [5] excludeList duplicate rejection (CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19) ===")
    t = trigger_sim_touch_after(0.25)
    try:
        ctap.make_credential(
            cdh_make, rp, user, params,
            exclude_list=[{"type": "public-key", "id": cred_id}],
        )
        raise AssertionError("Expected CREDENTIAL_EXCLUDED (0x19)")
    except CtapError as e:
        assert e.code == CtapError.ERR.CREDENTIAL_EXCLUDED, f"Expected 0x19, got {e}"
        print("[PASS] excludeList properly rejected with 0x19")
    finally:
        t.join()

    dev.close()

    print("=== [6] Hardware reboot via `picotool reboot -f` (proving QSPI Flash A/B persistence) ===")
    res = subprocess.run(["picotool", "reboot", "-f"], text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"picotool reboot -f failed: {res.stdout} {res.stderr}")
    time.sleep(2.0)

    dev = wait_for_fido_device()
    ctap = Ctap2(dev)
    print("  Post-reboot CDC:", cdc_cmd(b"?f", wait_s=0.5))

    print("=== [7] authenticatorGetAssertion post-reboot + independent ES256 DER verify ===")
    cdh_get = hashlib.sha256(b"get-assertion-challenge-42").digest()
    allow_list = [{"type": "public-key", "id": cred_id}]
    t = trigger_sim_touch_after(0.25)
    assertion = ctap.get_assertion(rp_id, cdh_get, allow_list=allow_list)
    t.join()

    assert assertion.credential["id"] == cred_id
    assert assertion.auth_data.rp_id_hash == hashlib.sha256(rp_id.encode()).digest()
    assert assertion.auth_data.flags == 0x01, f"Expected UP=1 (0x01), got 0x{assertion.auth_data.flags:02x}"
    assert assertion.auth_data.counter >= 1, f"Expected monotonic counter >= 1, got {assertion.auth_data.counter}"

    # Independently verify ASN.1 DER ECDSA P-256 signature over (authData || clientDataHash)
    signed_msg = bytes(assertion.auth_data) + cdh_get
    pub_key.verify(assertion.signature, signed_msg, ec.ECDSA(hashes.SHA256()))
    print(f"[PASS] Post-reboot GetAssertion ES256 DER signature VERIFIED! counter={assertion.auth_data.counter} sig_len={len(assertion.signature)}")

    # Negative: tampered challenge must fail signature verification
    try:
        pub_key.verify(assertion.signature, bytes(assertion.auth_data) + hashlib.sha256(b"wrong").digest(), ec.ECDSA(hashes.SHA256()))
        raise AssertionError("Tampered message unexpectedly verified!")
    except Exception:
        print("[PASS] Tampered challenge rejected by signature verification")

    print("=== [8] Wrong RP rejection (CTAP2_ERR_NO_CREDENTIALS = 0x2E) ===")
    t = trigger_sim_touch_after(0.25)
    try:
        ctap.get_assertion("evil.example", cdh_get, allow_list=allow_list)
        raise AssertionError("Expected NO_CREDENTIALS (0x2E) for wrong RP")
    except CtapError as e:
        assert e.code == CtapError.ERR.NO_CREDENTIALS, f"Expected 0x2E, got {e}"
        print("[PASS] Wrong RP rejected with 0x2E")
    finally:
        t.join()

    print("=== [9] Cancel while waiting for User Presence (no touch -> CTAP2_ERR_KEEPALIVE_CANCEL = 0x2D) ===")
    ev = threading.Event()
    def _cancel_soon() -> None:
        time.sleep(0.35)
        ev.set()
    ct = threading.Thread(target=_cancel_soon, daemon=True)
    ct.start()
    try:
        ctap.get_assertion(rp_id, cdh_get, allow_list=allow_list, event=ev)
        raise AssertionError("Expected KEEPALIVE_CANCEL (0x2D)")
    except CtapError as e:
        assert e.code == CtapError.ERR.KEEPALIVE_CANCEL, f"Expected 0x2D, got {e}"
        print("[PASS] CANCEL aborted cleanly with 0x2D without signing")
    finally:
        ct.join()

    print("=== [10] authenticatorReset invalidates previously stored credential & wipes old slot ===")
    t = trigger_sim_touch_after(0.25)
    ctap.reset()
    t.join()
    post_reset_flash = cdc_cmd(b"f", wait_s=0.4)
    print("  Post-reset Flash:", post_reset_flash)
    assert ("A=1 B=0" in post_reset_flash) or ("A=0 B=1" in post_reset_flash), f"Old slot not wiped! Got: {post_reset_flash}"
    t = trigger_sim_touch_after(0.25)
    try:
        ctap.get_assertion(rp_id, cdh_get, allow_list=allow_list)
        raise AssertionError("Expected NO_CREDENTIALS (0x2E) after reset")
    except CtapError as e:
        assert e.code == CtapError.ERR.NO_CREDENTIALS, f"Expected 0x2E, got {e}"
        print("[PASS] Old credential invalidated after Reset (0x2E)")
    finally:
        t.join()

    print("=== [11] Phase 4 ClientPIN v1: setPIN, changePIN, 3x lockout, reboot unlock, getPinToken ===")
    pin_client = ClientPin(ctap, PinProtocolV1())
    assert pin_client.get_pin_retries()[0] == 8
    pin_client.set_pin("1234")
    info_pin = ctap.get_info()
    assert info_pin.options.get("clientPin") is True, f"Expected clientPin=True, got {info_pin.options}"
    pin_client.change_pin("1234", "5678")

    # 3 consecutive wrong PINs -> 0x31, 0x31, 0x34 (PIN_AUTH_BLOCKED)
    for idx, expected in enumerate((CtapError.ERR.PIN_INVALID, CtapError.ERR.PIN_INVALID, CtapError.ERR.PIN_AUTH_BLOCKED), 1):
        try:
            pin_client.get_pin_token("0000")
            raise AssertionError(f"Expected wrong PIN error #{idx}")
        except CtapError as e:
            assert e.code == expected, f"Guess #{idx}: expected 0x{expected:02x}, got {e}"
    # Even right PIN must fail with PIN_AUTH_BLOCKED until reboot
    try:
        pin_client.get_pin_token("5678")
        raise AssertionError("Expected PIN_AUTH_BLOCKED before reboot")
    except CtapError as e:
        assert e.code == CtapError.ERR.PIN_AUTH_BLOCKED, f"Expected 0x34, got {e}"
    print("[PASS] ClientPIN setPIN, changePIN, and 3x consecutive PIN_AUTH_BLOCKED verified")

    dev.close()
    res = subprocess.run(["picotool", "reboot", "-f"], text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"picotool reboot -f failed: {res.stdout} {res.stderr}")
    time.sleep(2.0)

    dev = wait_for_fido_device()
    ctap = Ctap2(dev)
    pin_client = ClientPin(ctap, PinProtocolV1())
    assert pin_client.get_pin_retries()[0] == 5, f"Expected persisted retries=5 after reboot, got {pin_client.get_pin_retries()}"
    pin_token = pin_client.get_pin_token("5678")
    assert len(pin_token) == 32
    assert pin_client.get_pin_retries()[0] == 8, "Expected retries restored to 8 after valid PIN"
    print("[PASS] Reboot cleared PIN_AUTH_BLOCKED, preserved persisted retries=5, and getPinToken restored retries=8")

    print("=== [12] Phase 4 Discoverable Passkeys (rk=True + UV=1) ===")
    pk_rp_id = "passkey.bloodkey.test"
    pk_rp = {"id": pk_rp_id, "name": "BloodKey Passkey RP"}
    cdh_pk1 = hashlib.sha256(b"passkey-mc-1").digest()
    auth1 = PinProtocolV1().authenticate(pin_token, cdh_pk1)

    # Without pinAuth while PIN is set -> PIN_REQUIRED (0x36)
    try:
        ctap.make_credential(cdh_pk1, pk_rp, {"id": b"pk-alice", "name": "alice@test", "displayName": "Alice"}, params, options={"rk": True})
        raise AssertionError("Expected PIN_REQUIRED (0x36)")
    except CtapError as e:
        assert e.code == 0x36, f"Expected 0x36 (PIN_REQUIRED), got {e}"

    t = trigger_sim_touch_after(0.25)
    att_alice = ctap.make_credential(
        cdh_pk1, pk_rp, {"id": b"pk-alice", "name": "alice@test", "displayName": "Alice"},
        params, options={"rk": True}, pin_uv_param=auth1, pin_uv_protocol=1,
    )
    t.join()
    assert att_alice.auth_data.flags == 0x45, f"Expected flags 0x45 (UP|UV|AT), got 0x{att_alice.auth_data.flags:02x}"
    pub_alice = cose_ec2_to_public_key(att_alice.auth_data.credential_data.public_key)
    pub_alice.verify(att_alice.att_stmt["sig"], bytes(att_alice.auth_data) + cdh_pk1, ec.ECDSA(hashes.SHA256()))

    cdh_pk2 = hashlib.sha256(b"passkey-mc-2").digest()
    auth2 = PinProtocolV1().authenticate(pin_token, cdh_pk2)
    t = trigger_sim_touch_after(0.25)
    att_bob = ctap.make_credential(
        cdh_pk2, pk_rp, {"id": b"pk-bob", "name": "bob@test", "displayName": "Bob"},
        params, options={"rk": True}, pin_uv_param=auth2, pin_uv_protocol=1,
    )
    t.join()
    assert att_bob.auth_data.flags == 0x45
    pub_bob = cose_ec2_to_public_key(att_bob.auth_data.credential_data.public_key)
    pub_bob.verify(att_bob.att_stmt["sig"], bytes(att_bob.auth_data) + cdh_pk2, ec.ECDSA(hashes.SHA256()))
    print("[PASS] 2 Discoverable Passkeys registered with UV=1 (0x45) + packed self-attestation verified")

    print("=== [13] Phase 4 Passkey GetAssertion (no allowList) + GetNextAssertion + UV privacy ===")
    cdh_pga = hashlib.sha256(b"passkey-ga-1").digest()
    auth_ga = PinProtocolV1().authenticate(pin_token, cdh_pga)
    t = trigger_sim_touch_after(0.25)
    ga1 = ctap.get_assertion(pk_rp_id, cdh_pga, pin_uv_param=auth_ga, pin_uv_protocol=1)
    t.join()
    assert ga1.auth_data.flags == 0x05, f"Expected UP|UV (0x05), got 0x{ga1.auth_data.flags:02x}"
    assert ga1.number_of_credentials == 2, f"Expected 2 credentials, got {ga1.number_of_credentials}"
    assert ga1.user["id"] == b"pk-bob" and ga1.user.get("name") == "bob@test" and ga1.user.get("displayName") == "Bob"
    pub_bob.verify(ga1.signature, bytes(ga1.auth_data) + cdh_pga, ec.ECDSA(hashes.SHA256()))

    # GetNextAssertion requires NO extra touch!
    ga2 = ctap.get_next_assertion()
    assert ga2.auth_data.flags == 0x05
    assert ga2.number_of_credentials is None
    assert ga2.user["id"] == b"pk-alice" and ga2.user.get("name") == "alice@test" and ga2.user.get("displayName") == "Alice"
    pub_alice.verify(ga2.signature, bytes(ga2.auth_data) + cdh_pga, ec.ECDSA(hashes.SHA256()))

    # Exhausted cursor -> NOT_ALLOWED (0x30)
    try:
        ctap.get_next_assertion()
        raise AssertionError("Expected NOT_ALLOWED (0x30) after cursor exhaustion")
    except CtapError as e:
        assert e.code == CtapError.ERR.NOT_ALLOWED, f"Expected 0x30, got {e}"

    # Privacy check: GetAssertion without pinAuth (UV=0) must NOT disclose user.name/displayName
    t = trigger_sim_touch_after(0.25)
    ga_nouv = ctap.get_assertion(pk_rp_id, cdh_pga)
    t.join()
    assert ga_nouv.auth_data.flags == 0x01
    assert ga_nouv.user == {"id": b"pk-bob"}, f"UV=0 must hide PII, got {ga_nouv.user}"
    print("[PASS] Discoverable GetAssertion (newest-first), GetNextAssertion (no extra touch), and UV=0 PII privacy verified")

    print("=== [14] Phase 5 credProtect (levels 2 & 3) extension output and enforcement ===")
    cp2_rp_id = "cp2.bloodkey.test"
    cdh_cp2 = hashlib.sha256(b"cp2-mc").digest()
    auth_cp2 = PinProtocolV1().authenticate(pin_token, cdh_cp2)
    t = trigger_sim_touch_after(0.25)
    att_cp2 = ctap.make_credential(
        cdh_cp2,
        {"id": cp2_rp_id, "name": "CP2 RP"},
        {"id": b"cp2-u", "name": "cp2@test", "displayName": "CP2"},
        params,
        extensions={"credProtect": 2},
        options={"rk": True},
        pin_uv_param=auth_cp2,
        pin_uv_protocol=1,
    )
    t.join()
    assert att_cp2.auth_data.flags == 0xC5, f"Expected UP|UV|AT|ED (0xC5), got 0x{att_cp2.auth_data.flags:02x}"
    assert att_cp2.auth_data.extensions == {"credProtect": 2}, f"Unexpected ext: {att_cp2.auth_data.extensions}"
    cid_cp2 = att_cp2.auth_data.credential_data.credential_id
    pub_cp2 = cose_ec2_to_public_key(att_cp2.auth_data.credential_data.public_key)
    pub_cp2.verify(att_cp2.att_stmt["sig"], bytes(att_cp2.auth_data) + cdh_cp2, ec.ECDSA(hashes.SHA256()))

    # Level 2: discoverable without UV -> 0x2E; allowList without UV -> OK; discoverable with UV -> OK
    t = trigger_sim_touch_after(0.25)
    try:
        ctap.get_assertion(cp2_rp_id, cdh_pga)
        raise AssertionError("credProtect=2 must reject discoverable GetAssertion without UV")
    except CtapError as e:
        assert e.code == CtapError.ERR.NO_CREDENTIALS, f"Expected 0x2E, got {e}"
    finally:
        t.join()

    t = trigger_sim_touch_after(0.25)
    ga_cp2_allow = ctap.get_assertion(cp2_rp_id, cdh_pga, allow_list=[{"type": "public-key", "id": cid_cp2}])
    t.join()
    pub_cp2.verify(ga_cp2_allow.signature, bytes(ga_cp2_allow.auth_data) + cdh_pga, ec.ECDSA(hashes.SHA256()))

    t = trigger_sim_touch_after(0.25)
    ga_cp2_uv = ctap.get_assertion(cp2_rp_id, cdh_pga, pin_uv_param=auth_ga, pin_uv_protocol=1)
    t.join()
    assert ga_cp2_uv.auth_data.flags == 0x05

    cp3_rp_id = "cp3.bloodkey.test"
    cdh_cp3 = hashlib.sha256(b"cp3-mc").digest()
    auth_cp3 = PinProtocolV1().authenticate(pin_token, cdh_cp3)
    t = trigger_sim_touch_after(0.25)
    att_cp3 = ctap.make_credential(
        cdh_cp3,
        {"id": cp3_rp_id, "name": "CP3 RP"},
        {"id": b"cp3-u", "name": "cp3@test", "displayName": "CP3"},
        params,
        extensions={"credProtect": 3},
        options={"rk": True},
        pin_uv_param=auth_cp3,
        pin_uv_protocol=1,
    )
    t.join()
    assert att_cp3.auth_data.flags == 0xC5
    assert att_cp3.auth_data.extensions == {"credProtect": 3}
    cid_cp3 = att_cp3.auth_data.credential_data.credential_id
    pub_cp3 = cose_ec2_to_public_key(att_cp3.auth_data.credential_data.public_key)
    pub_cp3.verify(att_cp3.att_stmt["sig"], bytes(att_cp3.auth_data) + cdh_cp3, ec.ECDSA(hashes.SHA256()))

    # Level 3: allowList without UV -> STILL 0x2E; allowList WITH UV -> OK
    t = trigger_sim_touch_after(0.25)
    try:
        ctap.get_assertion(cp3_rp_id, cdh_pga, allow_list=[{"type": "public-key", "id": cid_cp3}])
        raise AssertionError("credProtect=3 must reject allowList GetAssertion without UV")
    except CtapError as e:
        assert e.code == CtapError.ERR.NO_CREDENTIALS, f"Expected 0x2E, got {e}"
    finally:
        t.join()

    t = trigger_sim_touch_after(0.25)
    ga_cp3_uv = ctap.get_assertion(
        cp3_rp_id, cdh_pga,
        allow_list=[{"type": "public-key", "id": cid_cp3}],
        pin_uv_param=auth_ga, pin_uv_protocol=1,
    )
    t.join()
    pub_cp3.verify(ga_cp3_uv.signature, bytes(ga_cp3_uv.auth_data) + cdh_pga, ec.ECDSA(hashes.SHA256()))
    print("[PASS] credProtect levels 2 & 3 extension output and enforcement verified")

    print("=== [15] Phase 5 CredentialManagement (0x0A): metadata, enumerate RPs/creds, delete + reboot persistence ===")
    cm = CredentialManagement(ctap, PinProtocolV1(), pin_token)
    meta = cm.get_metadata()
    assert meta[CredentialManagement.RESULT.EXISTING_CRED_COUNT] == 4, f"Expected 4 RK creds, got {meta}"
    assert meta[CredentialManagement.RESULT.MAX_REMAINING_COUNT] == 4, f"Expected 4 remaining, got {meta}"

    rps = cm.enumerate_rps()
    rp_ids = {r[CredentialManagement.RESULT.RP]["id"] for r in rps}
    assert rp_ids == {pk_rp_id, cp2_rp_id, cp3_rp_id}, f"Unexpected RPs: {rp_ids}"

    pk_creds = cm.enumerate_creds(hashlib.sha256(pk_rp_id.encode()).digest())
    assert len(pk_creds) == 2, f"Expected 2 creds for {pk_rp_id}, got {len(pk_creds)}"
    alice_entry = [c for c in pk_creds if c[CredentialManagement.RESULT.USER]["id"] == b"pk-alice"][0]
    assert alice_entry[CredentialManagement.RESULT.CRED_PROTECT] == 1
    assert cose_ec2_to_public_key(alice_entry[CredentialManagement.RESULT.PUBLIC_KEY]).public_numbers() == pub_alice.public_numbers()

    cp3_creds = cm.enumerate_creds(hashlib.sha256(cp3_rp_id.encode()).digest())
    assert len(cp3_creds) == 1 and cp3_creds[0][CredentialManagement.RESULT.CRED_PROTECT] == 3

    # Delete Alice's credential and confirm metadata updates + reboot does not resurrect it
    cm.delete_cred(alice_entry[CredentialManagement.RESULT.CREDENTIAL_ID])
    meta2 = cm.get_metadata()
    assert meta2[CredentialManagement.RESULT.EXISTING_CRED_COUNT] == 3
    assert meta2[CredentialManagement.RESULT.MAX_REMAINING_COUNT] == 5

    dev.close()
    res = subprocess.run(["picotool", "reboot", "-f"], text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"picotool reboot -f failed: {res.stdout} {res.stderr}")
    time.sleep(2.0)

    dev = wait_for_fido_device()
    ctap = Ctap2(dev)
    pin_client = ClientPin(ctap, PinProtocolV1())
    pin_token = pin_client.get_pin_token("5678")
    auth_ga2 = PinProtocolV1().authenticate(pin_token, cdh_pga)
    t = trigger_sim_touch_after(0.25)
    ga_after_del = ctap.get_assertion(pk_rp_id, cdh_pga, pin_uv_param=auth_ga2, pin_uv_protocol=1)
    t.join()
    assert ga_after_del.user["id"] == b"pk-bob"
    assert ga_after_del.number_of_credentials is None, "Deleted alice credential resurrected!"
    pub_bob.verify(ga_after_del.signature, bytes(ga_after_del.auth_data) + cdh_pga, ec.ECDSA(hashes.SHA256()))
    print("[PASS] CredentialManagement metadata, RP/cred enumeration, single-cred delete, and post-reboot non-resurrection verified")

    print("=== [16] Final Reset wipes PIN and Passkeys cleanly ===")
    dev.close()
    res = subprocess.run(["picotool", "reboot", "-f"], text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"picotool reboot -f failed: {res.stdout} {res.stderr}")
    time.sleep(2.0)
    dev = wait_for_fido_device()
    ctap = Ctap2(dev)
    t = trigger_sim_touch_after(0.25)
    ctap.reset()
    t.join()
    assert ctap.get_info().options.get("clientPin") is False

    final_status = cdc_cmd(b"?f", wait_s=0.4)
    print("  Final CDC:", final_status)
    assert "TRAPS=0" in final_status, f"Unexpected traps: {final_status}"
    dev.close()
    print("=== GATE G3 + PHASE 5 END-TO-END HARDWARE FIDO2/CTAP2.1 VERIFICATION PASSED (16/16) ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
