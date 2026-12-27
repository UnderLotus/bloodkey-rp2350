#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BLOOD_BIN="$ROOT_DIR/.tools/blood/blood"
RISCV_BIN="$ROOT_DIR/.tools/riscv-toolchain/bin"
LLVM_BIN="${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}"
export PICO_SDK_PATH="$ROOT_DIR/third_party/pico-sdk"
export PICO_TOOLCHAIN_PATH="$RISCV_BIN"
BOARD="${PICO_BOARD:-waveshare_rp2350_zero}"

echo "=== [1/4] Host Blood tests (macOS oracle) ==="
(cd "$ROOT_DIR/blood_core" && "$BLOOD_BIN" test)

echo "=== [2/4] Retarget Blood wasm32 IR -> RV32IMAC libblood_core.a ==="
python3 "$ROOT_DIR/toolchain/retarget_rv32.py" \
    --blood "$BLOOD_BIN" \
    --blood-dir "$ROOT_DIR/blood_core" \
    --entry bloodkey_core.main \
    --exports blood_smoke_step blood_smoke_checksum blood_led_rgb blood_abi_probe \
    --llvm-bin "$LLVM_BIN" \
    --ar "$RISCV_BIN/riscv32-pico-elf-ar" \
    --work-dir "$ROOT_DIR/build/blood_rv32" \
    --out "$ROOT_DIR/build/blood_rv32/libblood_core.a"

build_variant() {
    local label="$1"
    local bdir="$ROOT_DIR/build/fw_${label}"
    echo "=== [3/4] Building RP2350-Hazard3 firmware variant: ${label} (board=${BOARD}) ==="
    cmake -S "$ROOT_DIR/firmware" -B "$bdir" -G Ninja \
        -DPICO_PLATFORM=rp2350-riscv \
        -DPICO_BOARD="$BOARD" \
        -DBLOODKEY_BUILD_ID="$label" \
        -DBLOOD_CORE_ARCHIVE="$ROOT_DIR/build/blood_rv32/libblood_core.a" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
    cmake --build "$bdir"
    cp "$bdir/bloodkey_phase1.uf2" "$ROOT_DIR/build/bloodkey_${label}.uf2"
    cp "$bdir/bloodkey_phase1.elf" "$ROOT_DIR/build/bloodkey_${label}.elf"
    cp "$bdir/bloodkey_phase1.elf.map" "$ROOT_DIR/build/bloodkey_${label}.map"
}

build_variant "phase1-A"
build_variant "phase1-B"

echo "=== [4/4] Offline G0.5 verification ==="
for label in phase1-A phase1-B; do
    echo "--- picotool info -a (OFFLINE UF2) : ${label} ---"
    picotool info -a "$ROOT_DIR/build/bloodkey_${label}.uf2"

    echo "--- ELF symbols check : ${label} ---"
    "$LLVM_BIN/llvm-nm" "$ROOT_DIR/build/bloodkey_${label}.elf" | grep -E " (blood_smoke_step|blood_smoke_checksum|blood_led_rgb|blood_abi_probe|bk_hal_probe_mix|usb_reset_interface_driver|reset_usb_boot)$"

    echo "--- Check NO OTP write/lock symbols linked : ${label} ---"
    if "$LLVM_BIN/llvm-nm" "$ROOT_DIR/build/bloodkey_${label}.elf" | grep -iE "otp_write|otp_access|rom_otp_access|secure_boot|lock_page"; then
        echo "ERROR: Unexpected OTP write/lock symbol linked into ELF!" >&2
        exit 1
    else
        echo "OK: Zero OTP write/lock symbols found in ${label}.elf"
    fi

    echo "--- ELF section sizes : ${label} ---"
    "$RISCV_BIN/riscv32-pico-elf-size" "$ROOT_DIR/build/bloodkey_${label}.elf"
done

echo "=== G0.5 OFFLINE BUILD & VERIFICATION PASSED ==="
