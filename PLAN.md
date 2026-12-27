# bloodkey-rp2350 — Roadmap & Verification Plan

## 1. Non-Negotiable Constraints

1. **No irreversible hardware writes:**
   - Strictly forbidden: OTP writes/programming, Secure Boot key hashing, debug disable fuses, glitch detector locks, or `picotool otp` operations.
   - Avoid live `picotool info -a` on the device (picotool 2.3.1 reads an OTP row for package detection on RP2350 A2). Use `picotool info -a <file.uf2>` **offline only**, and inspect live USB state via macOS `ioreg`.
   - Allowed: standard UF2 flashing to QSPI Flash (`picotool load -f -x` loads the image to its ELF/UF2-defined Flash address and executes it; `-x` means execute, not SRAM-only).
   - Verify safety via actual build map / symbol inspection and host flash command allowlist rather than naive string grepping.
2. **One-time physical interaction (normal development path):**
   - The user holds `BOOT` **once** for the initial flash (recovering from a boot-crash hang before USB enumerates would still require manual `BOOT`, so we verify offline thoroughly before flashing).
   - Every firmware from Phase 1 onward **must** ship with working `pico-sdk` USB vendor reset (`PICO_ENABLE_USB_RESET_VIA_VENDOR_INTERFACE=1`) and keep USB initialized before Blood logic so `picotool load -f -x` updates hands-free.
3. **Proportional scope & honest security posture:**
   - Cryptographic primitives (`mbedTLS` ECDSA P-256, SHA-256, hardware-seeded DRBG) stay in C because Blood's own crypto is pre-alpha and unaudited.
   - Blood owns the high-bug-density protocol & state machine layer (CTAP2 canonical CBOR parser, state transitions, credential policy, and compile-time linear authorization checks inside Blood).
   - Disposable test accounts only; this is an experimental research firmware.

---

## 2. Pinned Toolchain & Architecture Decision

We use **Option A (Stock Blood IR Retarget + `pico-sdk` `rp2350-riscv`)**:

| Component | Exact Version / Location | Role |
| :--- | :--- | :--- |
| Blood compiler | `blood 0.0.24` (`.tools/blood/`, SHA-256 verified) | Frontend type/ownership/linear/`@budget` checks + `--target wasm32-unknown-unknown --emit ir` |
| LLVM / LLD | Homebrew LLVM `23.1.8` (`/opt/homebrew/opt/llvm/bin`) | IR verification (`opt -passes=verify`) + `clang --target=riscv32-unknown-none-elf -march=rv32imac_zicsr_zifencei -mabi=ilp32 -O2 -c -x ir` -> ELF32 RV32IMAC `.o` / `libblood_core.a` |
| RISC-V GCC | Raspberry Pi `riscv32-pico-elf-gcc 16.1.0` (`.tools/riscv-toolchain/`) | Compiles `pico-sdk` (`PICO_PLATFORM=rp2350-riscv`) and links final ELF + `.uf2` |
| Pico SDK | `pico-sdk 2.3.1` (`third_party/pico-sdk/`, TinyUSB `86ad6e56`, mbedTLS) | Bootrom `IMAGE_DEF`, USB CDC + vendor reset, TinyUSB HID, Flash, crypto |
| Build / Flash | Homebrew `cmake 4.5.2`, `ninja 1.13.2`, `picotool 2.3.1` | Build orchestration and offline UF2 inspection / hands-free USB flashing |

**Why this split:** LLVM compiles only Blood's retargeted IR into a clean non-LTO `libblood_core.a`, while `riscv32-pico-elf-gcc` owns startup, newlib, libgcc, and final linking. No mixed runtimes, no custom Blood compiler fork to maintain.

---

## 3. Phased Roadmap & Verification Gates

### Phase 0 — Environment & Hardware Readiness (Done)
- [x] Install global tools (`cmake`, `ninja`, `llvm`, `lld`, `picotool`).
- [x] Install isolated project tools (`.tools/blood/`, `.tools/riscv-toolchain/`, `third_party/pico-sdk/`).
- [x] Confirm connected RP2350 over macOS `ioreg` (currently running disposable `RS-Key`, no OTP lock).

---

### Phase 1 — First Blood Code Running on Physical RP2350 (Hazard3)
**Goal:** Prove `Blood -> LLVM IR -> RV32IMAC libblood_core.a -> pico-sdk UF2 -> RP2350` and prove hands-free A -> B -> A updates over USB without touching the board again.

- [ ] `blood_core/` (`bloodkey_core`):
  - Fixed root `main` referencing all `@export` functions (since `--emit ir` prunes unreferenced exports).
  - Pure `u32` C ABI exports (`blood_smoke_step`, `blood_led_rgb`) + `@budget(max_heap_allocs: 0)` host tests.
- [ ] `toolchain/retarget_rv32.py` + `toolchain/blood_rt_rp2350.c`:
  - Retargets reachable Blood IR shards to `riscv32-unknown-none-elf` (`RV32IMAC`), strips wasm-only target features and export attrs, preserves data alignment (does **not** blindly strip data `align 64`), rejects residual `llvm.wasm.*` intrinsics / unexpected TLS / host runtime symbols.
  - Provides minimal embedded trap/runtime hooks (no host 202 KiB buffer cache; traps record `(code, fn_id, expr_id)` in RAM rather than printing inside `noreturn`/IRQ).
- [ ] `firmware/` (`pico-sdk`, `PICO_PLATFORM=rp2350-riscv`, board selectable `waveshare_rp2350_one` / `waveshare_rp2350_zero`):
  - Uses SDK default USB CDC stdio + vendor reset (`pico_enable_stdio_usb`, `PICO_ENABLE_USB_RESET_VIA_VENDOR_INTERFACE=1`).
  - Initializes USB before Blood; never blocks waiting for CDC host connection; prints periodic status (`BUILD_ID`, `ARCH=Hazard3-RV32IMAC`, Blood computed values matching host oracle).
  - Parameterized `BUILD_ID` (`phase1-A` and `phase1-B`) so we build **two** verified UF2 images before the first BOOTSEL press.

**Exit Gate G0.5 (Offline, before asking user to press BOOTSEL):**
1. `blood test` passes 100% on macOS and prints reference oracle values for `blood_smoke_step(tick, seed)`.
2. `libblood_core.a` passes `opt -passes=verify`, is ELF32 RISC-V (`ilp32`, `RVC`), exports only expected `ccc` symbols, and external `U` symbols are strictly within the allowlist (`__blood_trap_*`, C runtime/HAL).
3. Final ELF links cleanly with `riscv32-pico-elf-gcc` (zero unresolved strong symbols, `.map` verified for Flash/SRAM usage and zero unexpected OTP write calls).
4. Offline `picotool info -a build/bloodkey_phase1_A.uf2` and `build/bloodkey_phase1_B.uf2` both confirm valid RP2350 RISC-V `IMAGE_DEF`, USB reset feature, and valid Flash range.

**Exit Gate G1 (Physical Verification — single BOOTSEL press):**
1. User enters BOOTSEL once; flash `phase1_A.uf2`.
2. Mac mini enumerates USB CDC; reading `/dev/cu.usbmodem*` shows `BUILD_ID=phase1-A` and Blood computation matching macOS oracle bit-for-bit.
3. **Direct hands-free update:** While `phase1-A` is running, run `picotool load -f -x build/bloodkey_phase1_B.uf2` **without touching the board** -> board re-enumerates showing `BUILD_ID=phase1-B`.
4. Update back `B -> A` (or cold-replug check) confirms reset remains intact.

---

### Phase 2 — Bidirectional ABI Probe + Blood CTAP2 Core (Host-Verified First)
**Goal:** Build and verify the first vertical FIDO2 slice in Blood on macOS before touching USB HID.

**Locked Vertical Slice:** `FIDO_2_0` only, `ES256` (P-256), stateful non-discoverable credentials (stored in A/B Flash sectors), `fmt="none"` attestation, **no ClientPIN / no UV / no `rk` advertised**.

- [ ] **Step 2a — Bidirectional ABI Probe:**
  - Verify C -> Blood byte slices (`(ptr, size_t)` via `ccc` wrapper), Blood -> C `extern service` HAL callbacks, `uint8_t` return zero-extension (`0x00`, `0x80`, `0xFF`), unaligned byte offsets, and trap behavior on both macOS and RP2350.
- [ ] **Step 2b — Canonical CBOR & CTAP2 Core (`blood_core/`):**
  - CTAP canonical CBOR decoder/encoder (`@budget(max_heap_allocs: 0)`): shortest-form integers, definite lengths, canonical map key order, duplicate-key rejection, depth/item caps, trailing-byte rejection, overflow-safe `len <= remaining`.
  - Commands: `authenticatorGetInfo` (`versions: ["FIDO_2_0"]`, fixed 16 B AAGUID, `maxMsgSize: 1024`), `authenticatorMakeCredential`, `authenticatorGetAssertion`, `authenticatorReset`.
  - Non-blocking transaction model (`begin` / `poll` / `cancel`) so TinyUSB never blocks in callbacks while waiting for touch or crypto.
  - `linear` `UserPresenceToken` inside Blood core, scoped to a specific transaction/CID and invalidated on cancel/timeout.
  - Host `blood test` covering valid CTAP2 vectors, malformed CBOR, `excludeList`/`allowList`, wrong RP, cancel/timeout, and negative compile-time test proving double-use of `UserPresenceToken` is rejected.

**Exit Gate G2:**
1. Host `blood test` passes all positive + malformed/adversarial CTAP2 cases with 0 heap allocations.
2. Retargeted `libblood_core.a` links cleanly into RP2350 ELF; bidirectional ABI probe matches macOS oracle on silicon.

---

### Phase 3 — End-to-End USB FIDO2 Authenticator on RP2350
**Goal:** Pass real host `python-fido2` / WebAuthn `MakeCredential` -> reboot -> `GetAssertion` on RP2350 while keeping hands-free flashing alive.

- [ ] **Composite TinyUSB Device (4 interfaces):**
  - Interfaces `0` & `1`: USB CDC ACM (control + data, debug/test)
  - Interface `2`: `pico_usb_reset` Vendor Reset (`TUD_RPI_RESET_DESCRIPTOR`, `usbd_app_driver_get_cb`, matching `PICO_USB_RESET_MS_OS_20_DESCRIPTOR_ITF=2`)
  - Interface `3`: FIDO2 HID (`Usage Page 0xF1D0`, `Usage 0x01`, 64-byte IN/OUT interrupt endpoints, no report ID)
  - Full CTAPHID framing: broadcast `INIT` (nonce echo + CID alloc), `PING`, `CBOR`, `CANCEL`, `KEEPALIVE` (`UPNEEDED`/`PROCESSING`), `ERROR`.
- [ ] **Hardware Adapters (C Shell):**
  - Entropy/crypto: RP2350 hardware-seeded `mbedTLS` `CTR_DRBG` (fail-closed on entropy error) + `mbedTLS` ECDSA P-256 (ASN.1 DER signatures) + SHA-256; raise `PICO_STACK_SIZE` (e.g. `0x4000`) and verify via `.map` / watermark.
  - Flash A/B store: top two 4 KiB sectors of 4 MiB QSPI Flash (`[0x3FE000, 0x400000)`), linker script shortened with `ASSERT` so firmware updates never overwrite state; explicit byte-level format + CRC32 + separate commit page via `flash_safe_execute` (never OTP).
  - Physical touch: RP2350 `SIO_GPIO_HI_IN_QSPI_CSN_BITS` sampled from `__no_inline_not_in_flash_func` (RAM, single-core, edge-triggered after request starts) + WS2812 visual feedback.

**Exit Gate G3 (End-to-End Hardware Proof):**
1. Hands-free `picotool load -f -x` update still works with the 4-interface composite USB firmware.
2. Independent Python `fido2` harness verifies `CTAPHID_INIT`, `PING`, `GetInfo`, `MakeCredential` (parsing `authData` + COSE P-256 key), board reboot, and `GetAssertion` (verifying ASN.1 DER ES256 signature).
3. Refusing touch or sending `CTAPHID_CANCEL` aborts cleanly without invoking signing.

---

### Phase 4 — Optional Extensions (Post-MVP)
- `authenticatorClientPIN` (PIN/UV Auth Protocol v1/v2 with ECDH, HMAC-SHA-256, AES-256-CBC, HKDF, persistent retry counter with simulated power-cut Flash tests).
- Switch `toolchain/retarget_rv32.py` to upstream native `--target riscv32imac --emit staticlib` once `anomalyco/blood#4598` lands, re-running full ABI/trap/hardware gates.
