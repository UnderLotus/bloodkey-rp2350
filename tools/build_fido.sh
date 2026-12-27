#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BLOOD_BIN="$ROOT_DIR/.tools/blood/blood"
RISCV_BIN="$ROOT_DIR/.tools/riscv-toolchain/bin"
LLVM_BIN="${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}"
export PICO_SDK_PATH="$ROOT_DIR/third_party/pico-sdk"
export PICO_TOOLCHAIN_PATH="$RISCV_BIN"

BOARD="${PICO_BOARD:-waveshare_rp2350_zero}"
SIM_TOUCH="${BLOODKEY_CDC_SIM_TOUCH:-OFF}"

# Auto-isolate lab SIM_TOUCH builds so clean fw_fido_blood can NEVER be overwritten by SIM_TOUCH=ON
if [[ "$SIM_TOUCH" == "ON" || "$SIM_TOUCH" == "1" || "$SIM_TOUCH" == "TRUE" ]]; then
    BUILD_ID="${BLOODKEY_BUILD_ID:-phase3-blood-lab}"
    OUT_SUBDIR="${BLOODKEY_OUT_DIR:-fw_fido_blood_lab}"
    if [[ "$OUT_SUBDIR" == "fw_fido_blood" ]]; then
        echo "ERROR: Refusing to build BLOODKEY_CDC_SIM_TOUCH=ON into reserved clean dir 'fw_fido_blood'!" >&2
        exit 1
    fi
else
    SIM_TOUCH="OFF"
    BUILD_ID="${BLOODKEY_BUILD_ID:-phase3-blood}"
    OUT_SUBDIR="${BLOODKEY_OUT_DIR:-fw_fido_blood}"
fi

echo "=== [1/4] Host Blood CTAP2 tests (macOS) ==="
(cd "$ROOT_DIR/blood_core_ctap" && "$BLOOD_BIN" test)

echo "=== [2/4] Retarget Blood CTAP2 core -> RV32IMAC libblood_ctap.a ==="
python3 "$ROOT_DIR/toolchain/retarget_rv32.py" \
    --blood "$BLOOD_BIN" \
    --blood-dir "$ROOT_DIR/blood_core_ctap" \
    --entry bloodkey_ctap.main \
    --exports blood_ctap2_tx_size blood_ctap2_begin blood_ctap2_poll_raw blood_ctap2_cancel blood_ctap2_usb_reset \
    --llvm-bin "$LLVM_BIN" \
    --ar "$RISCV_BIN/riscv32-pico-elf-ar" \
    --work-dir "$ROOT_DIR/build/blood_ctap_rv32" \
    --out "$ROOT_DIR/build/blood_ctap_rv32/libblood_ctap.a"

echo "=== [3/4] Building RP2350-Hazard3 Blood FIDO2 firmware (board=${BOARD}, sim_touch=${SIM_TOUCH}, out=${OUT_SUBDIR}) ==="
BDIR="$ROOT_DIR/build/${OUT_SUBDIR}"
cmake -S "$ROOT_DIR/firmware_fido" -B "$BDIR" -G Ninja \
    -DPICO_PLATFORM=rp2350-riscv \
    -DPICO_BOARD="$BOARD" \
    -DBLOODKEY_BUILD_ID="$BUILD_ID" \
    -DBLOODKEY_CDC_SIM_TOUCH="$SIM_TOUCH" \
    -DBLOOD_CORE_ARCHIVE="$ROOT_DIR/build/blood_ctap_rv32/libblood_ctap.a" \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$BDIR"

echo "=== [4/4] Offline G0.5/G3 pre-flash verification (PYTHONOPTIMIZE-safe & full-set checks) ==="
INFO_OUT="$(picotool info -a "$BDIR/bloodkey_fido.uf2")"
echo "$INFO_OUT"

python3 - "$BDIR/bloodkey_fido.uf2" "$BDIR/bloodkey_fido.elf" "$LLVM_BIN/llvm-nm" <<'EOF'
import struct
import subprocess
import sys
from pathlib import Path

uf2_path = Path(sys.argv[1])
elf_path = Path(sys.argv[2])
llvm_nm = sys.argv[3]

# 1. Verify EVERY 512-byte UF2 block stays strictly outside reserved A/B Flash [0x103FE000, 0x10400000)
RESERVED_START = 0x103FE000
RESERVED_END = 0x10400000
data = uf2_path.read_bytes()
if len(data) == 0 or len(data) % 512 != 0:
    sys.exit(f"ERROR: Invalid UF2 size: {len(data)}")
max_end = 0
blocks = len(data) // 512
for i in range(blocks):
    blk = data[i * 512 : (i + 1) * 512]
    magic0, magic1, flags, addr, payload_sz, blk_no, num_blks, fam_id = struct.unpack("<8I", blk[:32])
    magic_end, = struct.unpack("<I", blk[508:512])
    if magic0 != 0x0A324655 or magic1 != 0x9E5D5157 or magic_end != 0x0AB16F30:
        sys.exit(f"ERROR: Corrupt UF2 magic at block {i}")
    end = addr + payload_sz
    if addr < RESERVED_END and end > RESERVED_START:
        sys.exit(f"ERROR: UF2 block {i} [{hex(addr)}, {hex(end)}) overlaps reserved A/B Flash!")
    # Track max firmware flash end (excluding RP2350-E10 dummy block at 0x10FFFF00)
    if addr < RESERVED_START and end > max_end:
        max_end = end
print(f"OK: All {blocks} UF2 blocks verified (max_fw_end={hex(max_end)} <= {hex(RESERVED_START)}, {(RESERVED_START - max_end)//1024} KiB free)")

# 2. Verify llvm-nm succeeds AND every required symbol is present (exact full set, not OR-grep!)
res = subprocess.run([llvm_nm, str(elf_path)], text=True, capture_output=True)
if res.returncode != 0:
    sys.exit(f"ERROR: llvm-nm failed ({res.returncode}): {res.stderr}")

defined = set()
for line in res.stdout.splitlines():
    parts = line.split()
    if len(parts) >= 3 and parts[1] not in ("U", "u"):
        defined.add(parts[2])

required = {
    "blood_ctap2_tx_size",
    "blood_ctap2_begin",
    "blood_ctap2_poll_raw",
    "blood_ctap2_poll",
    "blood_ctap2_cancel",
    "blood_ctap2_usb_reset",
    "bky_hal_p256_ecdh",
    "bky_hal_aes256_cbc",
    "bky_hal_hmac_sha256",
    "bky_hal_flash_load",
    "bky_hal_flash_store",
    "bky_hal_flash_reset_store",
    "mbedtls_ecdsa_write_signature",
    "usb_reset_interface_driver",
    "tud_hid_set_report_cb",
    "sample_bootsel_raw",
    "ctaphid_on_usb_reset",
}
missing = sorted(required - defined)
if missing:
    sys.exit(f"ERROR: Missing required ELF symbols: {missing}")
print(f"OK: All {len(required)} required Blood + USB + Crypto + Flash + Reset symbols present")

# 3. Verify ZERO forbidden OTP write/lock symbols linked
forbidden_substrings = ("otp_write", "rom_otp_access", "secure_boot", "otp_program", "otp_lock", "otp_access")
bad = sorted(s for s in defined if any(f in s.lower() for f in forbidden_substrings))
if bad:
    sys.exit(f"ERROR: Forbidden OTP write/lock symbols linked: {bad}")
print("OK: Zero forbidden OTP write/lock symbols linked")
EOF

echo "--- Section sizes ---"
"$RISCV_BIN/riscv32-pico-elf-size" "$BDIR/bloodkey_fido.elf"
echo "=== BUILD & OFFLINE VERIFICATION PASSED: $BDIR/bloodkey_fido.uf2 ==="
