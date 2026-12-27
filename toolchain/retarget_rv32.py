#!/usr/bin/env python3
"""
Retarget stock Blood v0.0.24 wasm32 LLVM IR shards into an ELF32 RV32IMAC static
archive (`libblood_core.a`) ready to link into pico-sdk (`PICO_PLATFORM=rp2350-riscv`).

Design constraints:
- Uses official stock `blood` (`--target wasm32-unknown-unknown --emit ir`).
- Never hardcodes shard numbers; discovers all shards reachable from exported symbols.
- Preserves data global alignments (does NOT strip data `align 64`).
- Strips only wasm-specific metadata/features and function padding `align 64`.
- Fails fast on residual `llvm.wasm.*` intrinsics, `thread_local`, or non-zero addrspace.
- Enforces an explicit allowlist on external undefined (`U`) symbols in the archive.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

RV32_DATALAYOUT = 'target datalayout = "e-m:e-p:32:32-i64:64-n32-S128"'
RV32_TRIPLE = 'target triple = "riscv32-unknown-none-elf"'

# Symbols allowed to remain undefined in libblood_core.a (supplied by blood_rt_rp2350.c,
# C HAL, or riscv32-pico-elf-gcc libgcc/newlib during final firmware link).
ALLOWED_UNDEF_PREFIXES = (
    "__blood_trap_",
    "__blood_export_",
    "__blood_arena_",
    "__blood_buf_",
    "__blood_heap_",
    "__blood_steps_",
    "__blood_rt_",
    "bk_hal_",
    "hal_",
    "__mul",
    "__div",
    "__udiv",
    "__mod",
    "__umod",
    "__ashl",
    "__lshr",
    "__ashr",
)
ALLOWED_UNDEF_EXACT = {
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
}

# Only these Blood export-frame runtime TLS globals may be lowered to single-core
# static globals (safe because RP2350 firmware is strictly single-core, non-reentrant,
# and never enters Blood from an IRQ). Any other thread_local still fails fast.
ALLOWED_SINGLE_CORE_TLS = {
    "__blood_arena_base",
    "__blood_arena_wm",
    "__blood_arena_drops",
    "__blood_rt_tls",
}

TLS_ADDR_CALL_RE = re.compile(
    r"^(\s*%[A-Za-z0-9_$.\-]+\s*=\s*)(?:tail\s+)?call\b[^@]*@llvm\.threadlocal\.address\.p0\(ptr\s+(?:nonnull\s+)?@([A-Za-z0-9_$.\-]+)\).*$"
)

DEFINE_NAME_RE = re.compile(r"^define\s+.*?@(?:\"([^\"]+)\"|([A-Za-z0-9_$.\-]+))\(")
GLOBAL_DEF_RE = re.compile(
    r"^@(?:\"([^\"]+)\"|([A-Za-z0-9_$.\-]+))\s*=\s*(?!external\b)(?!available_externally\b)"
)
SYMBOL_REF_RE = re.compile(r"@(?:\"([^\"]+)\"|([A-Za-z0-9_$.\-]+))")


def run(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if check and res.returncode != 0:
        sys.stderr.write(f"[retarget_rv32] Command failed ({res.returncode}): {' '.join(cmd)}\n")
        if res.stdout:
            sys.stderr.write(res.stdout + "\n")
        if res.stderr:
            sys.stderr.write(res.stderr + "\n")
        sys.exit(res.returncode)
    return res


def extract_shard_items(text: str) -> dict[str, set[str]]:
    """Map each defined function or global in a shard to the symbols referenced inside its body/initializer."""
    items: dict[str, set[str]] = {}
    current_fn: str | None = None
    current_refs: set[str] = set()
    skip_fn: bool = False

    for line in text.splitlines():
        if skip_fn:
            if line.strip() == "}":
                skip_fn = False
            continue
        if current_fn is not None:
            for rm in SYMBOL_REF_RE.finditer(line):
                sym = rm.group(1) or rm.group(2)
                if sym != current_fn:
                    current_refs.add(sym)
            if line.strip() == "}":
                items[current_fn] = current_refs
                current_fn = None
                current_refs = set()
            continue

        m = DEFINE_NAME_RE.match(line)
        if m:
            if line.startswith("define available_externally "):
                if not line.rstrip().endswith("}"):
                    skip_fn = True
                continue
            current_fn = m.group(1) or m.group(2)
            current_refs = set()
            for rm in SYMBOL_REF_RE.finditer(line):
                sym = rm.group(1) or rm.group(2)
                if sym != current_fn:
                    current_refs.add(sym)
            if line.rstrip().endswith("}"):
                items[current_fn] = current_refs
                current_fn = None
                current_refs = set()
            continue

        gm = GLOBAL_DEF_RE.match(line)
        if gm:
            rhs = line[gm.end():].lstrip()
            if rhs.startswith(("external ", "available_externally ")):
                continue
            gname = gm.group(1) or gm.group(2)
            grefs: set[str] = set()
            for rm in SYMBOL_REF_RE.finditer(line):
                sym = rm.group(1) or rm.group(2)
                if sym != gname:
                    grefs.add(sym)
            items[gname] = grefs

    return items


def select_reachable_shards(ir_dir: Path, required_exports: list[str]) -> list[Path]:
    """Select only the non-rt, non-entry shards transitively needed by required_exports (symbol-level BFS)."""
    candidates = sorted(
        p for p in ir_dir.glob("*.ll")
        if not p.name.endswith("-rt.ll") and not p.name.endswith("-entry.ll")
    )
    sym_owner: dict[str, Path] = {}
    sym_refs: dict[str, set[str]] = {}
    for p in candidates:
        items = extract_shard_items(p.read_text(encoding="utf-8"))
        for sym, refs in items.items():
            sym_owner[sym] = p
            sym_refs[sym] = refs

    missing = [e for e in required_exports if e not in sym_owner]
    if missing:
        raise RuntimeError(f"Required @export symbols not found in Blood IR shards: {missing}")

    visited_syms: set[str] = set()
    selected_shards: set[Path] = set()
    queue: list[str] = list(required_exports)

    while queue:
        sym = queue.pop()
        if sym in visited_syms:
            continue
        visited_syms.add(sym)
        owner = sym_owner.get(sym)
        if owner is not None:
            selected_shards.add(owner)
            for ref in sym_refs.get(sym, ()):
                if ref not in visited_syms and ref in sym_owner:
                    queue.append(ref)

    return sorted(selected_shards)


def verify_clean_ir(text: str, label: str) -> None:
    """Post-DCE safety gate: fail fast on wasm intrinsics, TLS, or non-zero addrspace."""
    for lineno, line in enumerate(text.splitlines(), 1):
        if "llvm.wasm." in line:
            raise RuntimeError(f"{label}:{lineno}: unsupported wasm intrinsic in final IR: {line.strip()}")
        if "thread_local" in line:
            raise RuntimeError(f"{label}:{lineno}: unexpected thread_local in final IR: {line.strip()}")
        if re.search(r"\baddrspace\((?!0\))\d+\)", line):
            raise RuntimeError(f"{label}:{lineno}: unsupported non-zero addrspace in final IR: {line.strip()}")


def rewrite_ir_for_rv32(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("target datalayout ="):
            out_lines.append(RV32_DATALAYOUT)
            continue
        if line.startswith("target triple ="):
            out_lines.append(RV32_TRIPLE)
            continue

        # Lower ONLY explicitly allowlisted single-core Blood runtime TLS globals
        if "thread_local" in line and line.startswith("@"):
            gm = re.match(r"^@([A-Za-z0-9_$.\-]+)\s*=", line)
            if gm and gm.group(1) in ALLOWED_SINGLE_CORE_TLS:
                line = re.sub(r"\bthread_local(?:\([^)]*\))?\s+", "", line, count=1)

        if "@llvm.threadlocal.address.p0" in line:
            if line.lstrip().startswith("declare "):
                continue
            tm = TLS_ADDR_CALL_RE.match(line)
            if tm and tm.group(2) in ALLOWED_SINGLE_CORE_TLS:
                line = f"{tm.group(1)}getelementptr i8, ptr @{tm.group(2)}, i32 0"

        # Strip wasm-export-name attribute and function alignment padding ONLY AFTER the closing ')'
        if line.startswith("define "):
            close_paren = line.rfind(")")
            if close_paren != -1:
                head = line[: close_paren + 1]
                tail = line[close_paren + 1 :]
                tail = re.sub(r'\s*"wasm-export-name"="[^"]*"', "", tail)
                tail = re.sub(r"\balign 64\b", "align 2", tail)
                line = head + tail

        # Clean wasm target-cpu / target-features in attribute groups
        if line.startswith("attributes #"):
            line = re.sub(r'\s*"target-cpu"="[^"]*"', "", line)
            line = re.sub(r'\s*"target-features"="[^"]*"', "", line)
            line = re.sub(r'\s*"frame-pointer"="non-leaf"', ' "frame-pointer"="none"', line)

        out_lines.append(line)

    return "\n".join(out_lines) + "\n"


def validate_archive_symbols(nm_bin: str, archive: Path, required_exports: list[str]) -> None:
    res = run([nm_bin, "--defined-only", "-g", str(archive)])
    defined_globals = set()
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in ("T", "D", "R", "B"):
            defined_globals.add(parts[2])

    missing = [e for e in required_exports if e not in defined_globals]
    if missing:
        raise RuntimeError(f"Archive {archive} missing expected global exports: {missing}")

    ures = run([nm_bin, "-u", str(archive)])
    undefs = set()
    for line in ures.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "U":
            undefs.add(parts[1])

    disallowed = sorted(
        sym for sym in undefs
        if sym not in ALLOWED_UNDEF_EXACT and not sym.startswith(ALLOWED_UNDEF_PREFIXES)
    )
    if disallowed:
        raise RuntimeError(f"Disallowed undefined symbols in {archive}: {disallowed}")

    print(f"[retarget_rv32] Verified exports: {sorted(required_exports)}")
    print(f"[retarget_rv32] Verified undefined allowlist ({len(undefs)} symbols): {sorted(undefs)}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Retarget Blood wasm32 IR to RP2350 Hazard3 RV32IMAC staticlib")
    ap.add_argument("--blood", required=True, help="Path to stock blood binary")
    ap.add_argument("--blood-dir", required=True, help="Blood package directory")
    ap.add_argument("--entry", required=True, help="Blood root entry (e.g. bloodkey_core.main)")
    ap.add_argument("--exports", required=True, nargs="+", help="Required @export C symbol names")
    ap.add_argument("--llvm-bin", default="/opt/homebrew/opt/llvm/bin", help="Homebrew LLVM bin directory")
    ap.add_argument("--ar", required=True, help="Path to riscv32-pico-elf-ar")
    ap.add_argument("--work-dir", required=True, help="Intermediate build directory")
    ap.add_argument("--out", required=True, help="Output static archive path (.a)")
    args = ap.parse_args()

    llvm_bin = Path(args.llvm_bin)
    llvm_link = str(llvm_bin / "llvm-link")
    opt = str(llvm_bin / "opt")
    clang = str(llvm_bin / "clang")
    llvm_nm = str(llvm_bin / "llvm-nm")
    llvm_size = str(llvm_bin / "llvm-size")

    for tool in (llvm_link, opt, clang, llvm_nm, llvm_size, args.blood, args.ar):
        if not Path(tool).exists() and shutil.which(tool) is None:
            raise RuntimeError(f"Required tool not found: {tool}")

    work_dir = Path(args.work_dir).resolve()
    ir_raw_dir = work_dir / "ir_raw"
    ir_rv32_dir = work_dir / "ir_rv32"
    if ir_raw_dir.exists():
        shutil.rmtree(ir_raw_dir)
    if ir_rv32_dir.exists():
        shutil.rmtree(ir_rv32_dir)
    ir_rv32_dir.mkdir(parents=True, exist_ok=True)

    # 1. Emit wasm32 LLVM IR from stock Blood
    print(f"[retarget_rv32] Running Blood frontend ({args.entry}) -> wasm32 IR...")
    run(
        [
            str(Path(args.blood).resolve()),
            "build",
            args.entry,
            "--release",
            "--emit",
            "ir",
            "--target",
            "wasm32-unknown-unknown",
            "-o",
            str(ir_raw_dir),
        ],
        cwd=Path(args.blood_dir).resolve(),
    )

    # 2. Select only shards reachable from required exports
    shards = select_reachable_shards(ir_raw_dir, args.exports)
    print(f"[retarget_rv32] Reachable shards ({len(shards)}): {[p.name for p in shards]}")

    rewritten: list[Path] = []
    for shard in shards:
        dst = ir_rv32_dir / shard.name
        dst.write_text(rewrite_ir_for_rv32(shard.read_text(encoding="utf-8")), encoding="utf-8")
        run([opt, "-passes=verify", "-disable-output", str(dst)])
        rewritten.append(dst)

    # 3. Link reachable IR shards, internalize everything except requested exports, and DCE unused std/glue
    linked_ll = work_dir / "linked.ll"
    opt_ll = work_dir / "optimized.ll"
    run([llvm_link, "-S", *(str(p) for p in rewritten), "-o", str(linked_ll)])

    preserve_list = ",".join(args.exports)
    run([
        opt,
        "-S",
        f"-internalize-public-api-list={preserve_list}",
        "-passes=internalize,globaldce,default<O2>,verify",
        str(linked_ll),
        "-o",
        str(opt_ll),
    ])
    verify_clean_ir(opt_ll.read_text(encoding="utf-8"), opt_ll.name)

    # 4. Compile to ELF32 RISC-V (RV32IMAC + Zicsr + Zifencei, ILP32 soft-float)
    obj_path = work_dir / "blood_core.o"
    run([
        clang,
        "--target=riscv32-unknown-none-elf",
        "-march=rv32imac_zicsr_zifencei",
        "-mabi=ilp32",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        "-c",
        "-x",
        "ir",
        str(opt_ll),
        "-o",
        str(obj_path),
    ])

    # 5. Archive into libblood_core.a
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()
    run([args.ar, "rcs", str(out_path), str(obj_path)])

    # 6. Verify exports, undefined symbol allowlist, and size
    validate_archive_symbols(llvm_nm, out_path, args.exports)
    size_res = run([llvm_size, str(out_path)])
    print(size_res.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
