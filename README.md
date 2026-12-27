# bloodkey-rp2350

[English](README.md) | [繁體中文](README_TW.md)

Experimental FIDO2 / CTAP2 (`FIDO_2_0`, `ES256`) USB security key firmware written in stock [Blood](https://github.com/anomalyco/blood) `v0.0.24` for Raspberry Pi RP2350 Hazard3 (RISC-V `RV32IMAC`). Tested on a physical Waveshare RP2350-Zero.

> [!CAUTION]
> Experimental firmware built on pre-alpha Blood. Use disposable test accounts only.
> Firmware and credential state stay in external QSPI Flash only; this repo does not write OTP, eFuses, or Secure Boot locks.

## Scope & Limits

- **Supported:** `FIDO_2_0`, `ES256` (P-256), `ClientPIN` Protocol 1 (`getRetries`, `getKeyAgreement`, `setPIN`, `changePIN`, `getPinToken`, 3x consecutive `PIN_AUTH_BLOCKED` / 8x total `PIN_BLOCKED`, fail-closed Flash retry decrement), discoverable Passkeys (`rk: true`, up to 8 credentials in A/B QSPI Flash with `BKY1 -> BKY2` migration), `packed` self-attestation (`fmt="packed"`), `GetInfo`, `MakeCredential`, `GetAssertion`, `GetNextAssertion` (30s cursor + CID binding), `Reset` (within 10s of boot), `CTAPHID` (`INIT`, `PING`, `CBOR`, `CANCEL`, `KEEPALIVE`, `ERROR`).
- **Not implemented:** CTAP 2.1 extensions (`credProtect`, `credentialManagement`, `largeBlobs`), ClientPIN Protocol 2, `U2F`, power-cut tear testing.
- **Crypto boundary:** `mbedTLS` (ECDSA P-256, ECDH P-256, AES-256-CBC, zero-heap RFC 2104 HMAC-SHA-256, SHA-256, hardware-seeded `CTR_DRBG`) runs in C; Blood owns CTAP2 canonical CBOR, `ClientPIN` + Passkey state machine, and compile-time `linear UserPresenceToken` / `UserVerificationToken`.

## Architecture

```text
+-----------------------------------------------------------------------+
|                       RP2350 (Hazard3 RV32IMAC)                       |
|                                                                       |
|  C / pico-sdk 2.3.1 Shell            Blood 0.0.24 (libblood_ctap.a)   |
|  - TinyUSB 4-interface composite     - CTAP2 canonical CBOR codec     |
|    ITF 0/1: CDC ACM                  - FIDO_2_0 state machine         |
|    ITF 2:   pico_usb_reset           - linear UserPresenceToken       |
|    ITF 3:   FIDO2 HID (0xF1D0/0x01)  - @budget(max_heap_allocs: 0)    |
|  - mbedTLS P-256 / SHA-256 / DRBG    - wasm32 IR -> LLVM 23 RV32IMAC  |
|    + ECDH / AES-256-CBC / HMAC       - ClientPIN v1 + Passkeys (rk)   |
|  - QSPI Flash A/B [0x3FE000,0x400000)  (no host runtime)              |
|  - SRAM BOOTSEL touch + PIO WS2812                                    |
+-----------------------------------------------------------------------+
```

## Measured Numbers (RP2350-Zero, `waveshare_rp2350_zero`)

| Item | Result |
| :--- | :--- |
| Blood CTAP2 archive (`libblood_ctap.a`) | `51,206 B` `.text`, `0 B` `.data`, `0 B` `.bss` |
| Full firmware ELF (`bloodkey_fido.elf`) | `153.3 KB` `.text`, `15.0 KB` `.bss`, `0` OTP write/lock symbols, `3,934 KiB` Flash free |
| Host Blood unit tests (`blood test`) | `13/13` passed (`@budget(max_heap_allocs: 0)` verified, `BKY1 -> BKY2` migration verified) |
| Blood `pkg/verify` model checking | `Spec.explore` + `Spec.liveness`: `Proof.Proved` (`278` states, `1,456` edges, depth `15`); `Spec.conform` on real CTAP2 code: `Proof.Proved` (`98` states, `363` edges) |
| Hardware FIDO2/Passkey suite (`verify_fido_hw.py`) | `14/14` passed (`ClientPIN` v1 + 3x lockout + reboot unlock + 2 Passkeys + `GetNextAssertion` + UV=0 PII privacy + ES256 DER verify + `Reset` old-slot wipe) |
| Real browser test (`webauthn.io`) | Register + Authenticate passed with physical `BOOT` button press |
| OpenSSH hardware key (`ecdsa-sk`) | `ssh-keygen -t ecdsa-sk` enroll + `-Y sign`/`verify` (`git` namespace) + `git commit -S` (GitHub `Verified`) + live `BKY1 -> BKY2` migration passed |

## Prerequisites (macOS Apple Silicon)

1. Global tools:
   ```sh
   brew install cmake ninja llvm lld picotool
   ```
2. Project-local tools (gitignored):
   - Official `blood v0.0.24` (`blood-0.0.24-macos-arm64.tar.gz`) extracted to `.tools/blood/`
   - Official Raspberry Pi `riscv-toolchain-16-mac.zip` (from `raspberrypi/pico-sdk-tools`) extracted to `.tools/riscv-toolchain/`
   - `raspberrypi/pico-sdk` (`2.3.1`, with `lib/tinyusb` and `lib/mbedtls` submodules) cloned to `third_party/pico-sdk/`

Override LLVM path on non-Homebrew setups with `LLVM_BIN=/path/to/llvm/bin`.

## Build & Flash

```sh
# Build clean physical-touch firmware (SIM_TOUCH=OFF)
./tools/build_fido.sh

# First flash (hold BOOT while connecting USB)
picotool load -v -x build/fw_fido_blood/bloodkey_fido.uf2

# Subsequent hands-free flashes (via ITF 2 pico_usb_reset)
picotool load -f -v -x build/fw_fido_blood/bloodkey_fido.uf2
```

> If the board carries a legacy RP2350 Flash partition table (e.g. from `RS-Key`), erase Flash sector 0 first with the SRAM-only tool in `tools/clear_pt/` before flashing a `rp2350-riscv` UF2.

## Verification

### 1. Physical `BOOT` button + LED + reboot test

```sh
uv run --with fido2 --with cryptography python3 tools/test_physical_touch.py
```

### 2. Browser Passkey test (`https://webauthn.io`)

Default settings work out of the box (Discoverable Credential + User Verification via `ClientPIN` Protocol 1). Click **Register**, choose **Security Key**, set/enter your PIN when prompted by the OS/browser, and tap the onboard `BOOT` button when the LED blinks blue. Click **Authenticate** to sign in with the stored Passkey.

### 3. OpenSSH `ecdsa-sk` & Git commit signing

macOS ships OpenSSH without FIDO2 support; install Homebrew OpenSSH (`brew install openssh`, tested with `OpenSSH 10.6p2` + `libfido2 1.17.0_2`):

```sh
/opt/homebrew/bin/ssh-keygen -t ecdsa-sk -f ~/.ssh/id_ecdsa_sk_bloodkey -N ""
git config gpg.format ssh
git config gpg.ssh.program /opt/homebrew/bin/ssh-keygen
git config user.signingkey ~/.ssh/id_ecdsa_sk_bloodkey.pub
git commit -S -m "signed by Blood on RP2350"
```

### 4. Automated lab suite (isolated `SIM_TOUCH=ON` build)

```sh
BLOODKEY_CDC_SIM_TOUCH=ON ./tools/build_fido.sh
picotool load -f -v -x build/fw_fido_blood_lab/bloodkey_fido.uf2
uv run --with fido2 --with cryptography python3 tools/verify_fido_hw.py

# Re-flash the clean physical-touch build afterward
picotool load -f -v -x build/fw_fido_blood/bloodkey_fido.uf2
```

## Status LED (GPIO 16, Waveshare RGB order)

| LED | Meaning |
| :--- | :--- |
| Dim teal breathing | Idle / ready |
| Fast blue blink | Waiting for physical `BOOT` button press |
| Amber | Crypto / Flash write |
| Green flash (450 ms) | Operation succeeded |
| Red-orange flash (450 ms) | Cancelled / timed out / error |
| Slow red blink | Blood fatal trap (USB reset stays active) |

Set `-DBLOODKEY_LED_ORDER_RGB=0` if a board revision uses GRB order.

## Repository Layout

- `blood_core_ctap/` — Pure Blood `FIDO_2_0` canonical CBOR codec, CTAP2 core, and host tests.
- `blood_core/` — Phase 1 smoke and bidirectional C/Blood ABI probe.
- `toolchain/` — `retarget_rv32.py` (`wasm32` IR to `RV32IMAC` archive) and embedded Blood runtime shim (`blood_rt_rp2350.c`).
- `firmware_fido/` — 4-interface TinyUSB FIDO2 shell, `mbedTLS` P-256, QSPI Flash A/B store, SRAM BOOTSEL sampler, PIO WS2812 driver.
- `firmware/` — Minimal Phase 1 CDC + `pico_usb_reset` bring-up firmware.
- `tools/` — Build scripts (`build_fido.sh`, `build_phase1.sh`), SRAM partition-table cleaner (`clear_pt/`), hardware test scripts (`verify_fido_hw.py`, `test_physical_touch.py`, `verify_phase1_hw.py`).
- `PLAN.md`, `docs/architecture.md` — Design contract, FFI ABI, and verification gates.

## License

[MIT](LICENSE)
