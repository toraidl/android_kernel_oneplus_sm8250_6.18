#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack and verify a unified multi-device AnyKernel3 flasher for SM8250 Linux 6.18.

Produces a single Recovery-flashable AnyKernel3 zip targeting all dts_ready
SM8250 boards declared in target_profiles.json (kebab/19805, findx3/20061,
rivena/21615) on vendor_dlkm-layout ROMs:

  - Shares ONE ARM64 Image across all boards (all mainline 6.18 DTBs are
    embedded in sm8250-dtb-table.inc via CONFIG_SM8250_FDT_HANDOFF; the
    device's existing boot DTB is preserved untouched).
  - Flashes a shared gzip-compressed ext4 vendor_dlkm image containing
    /vendor_dlkm/lib/modules/6.18/* with SHA-256 readback verification
    before touching the boot partition.
  - By default bundles matched KernelSU LKM assets (ksuinit + kernelsu.ko),
    verifies kernelsu.ko vermagic + symbol closure against core
    vmlinux.symvers at pack time, and auto-injects/updates KernelSU LKM
    into the target boot ramdisk (preserving /init.real when already
    present and refusing Magisk-patched boots). Pass --no-ksu-lkm to opt
    out and preserve existing ramdisk init untouched.
  - Strips any legacy 'bootconfig' cmdline token / #BOOTCONFIG ramdisk
    trailer and any stale 'androidboot.sm8250_kernel=6.18' header token
    (6.18 embeds it in CONFIG_CMDLINE so switching back to 5.15 stays clean).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_KSU_LKM_DIR = REPO_ROOT / "out/ksu-lkm"
TARGET_PROFILES_PATH = SCRIPT_DIR / "target_profiles.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from export_kernel_bundle import (  # noqa: E402
    _inspect_boot_image,
    _load_symvers,
    _parse_elf64_ko,
)
from pack_boot import (  # noqa: E402
    decompress_ramdisk,
    parse_cpio,
    unpack_boot_v2,
    validate_arm64_image,
)

ELF_MAGIC = b"\x7fELF"
EM_AARCH64 = 183
EXT4_SUPER_MAGIC = 0xEF53
EXT4_MAGIC_OFFSET = 1024 + 56
ZIP_FIXED_DATETIME = (2027, 1, 1, 0, 0, 0)
VDLKM_ZIP_PATH = "vendor_dlkm/vendor_dlkm-6.18.img.gz"
KSUINIT_ZIP_PATH = "ksu-lkm/ksuinit"
KSU_KO_ZIP_PATH = "ksu-lkm/kernelsu.ko"

REQUIRED_TEMPLATE_FILES = (
    "META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script",
    "tools/ak3-core.sh",
    "tools/busybox",
    "tools/magiskboot",
)


def load_board_specs() -> dict[str, dict[str, Any]]:
    data = json.loads(TARGET_PROFILES_PATH.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("targets"), dict):
        raise ValueError(f"malformed {TARGET_PROFILES_PATH}")
    specs: dict[str, dict[str, Any]] = {}
    for board, info in data["targets"].items():
        if not info.get("dts_ready"):
            continue
        pid = int(info["project_id"])
        specs[board] = {
            "project_id": pid,
            "display_name": f"{info['device_name']} ({pid})",
            "expected_slotselect": bool(info.get("ab_slots")),
        }
    if not specs:
        raise ValueError("no dts_ready boards found in target_profiles.json")
    return specs


BOARD_SPECS: dict[str, dict[str, Any]] = load_board_specs()


class AnyKernelPackError(ValueError):
    """Raised when inputs, template, or verification gates fail."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_regular_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise AnyKernelPackError(f"{label} is missing or is a symlink: {path}")


def validate_kernel_image(path: Path) -> tuple[bytes, str]:
    require_regular_file(path, "kernel Image")
    data = path.read_bytes()
    validate_arm64_image(data)
    match = re.search(rb"Linux version (6\.18\.\d+[^\s\x00]*) ", data)
    if not match:
        raise AnyKernelPackError(f"kernel Image lacks a Linux 6.18 release banner: {path}")
    if b"firmware_class.path=" not in data:
        raise AnyKernelPackError(
            f"kernel Image lacks embedded firmware_class.path= in CONFIG_CMDLINE "
            f"(rebuild Image with updated sm8250_618.fragment): {path}"
        )
    if b"androidboot.sm8250_kernel=6.18" not in data:
        raise AnyKernelPackError(
            f"kernel Image lacks embedded androidboot.sm8250_kernel=6.18 in CONFIG_CMDLINE "
            f"(rebuild Image with updated sm8250_618.fragment): {path}"
        )
    return data, match.group(1).decode("ascii")


def validate_ext4_image(path: Path) -> bytes:
    require_regular_file(path, "vendor_dlkm image")
    data = path.read_bytes()
    if len(data) < EXT4_MAGIC_OFFSET + 2:
        raise AnyKernelPackError(f"vendor_dlkm image is too small: {path}")
    magic = struct.unpack_from("<H", data, EXT4_MAGIC_OFFSET)[0]
    if magic != EXT4_SUPER_MAGIC:
        raise AnyKernelPackError(
            f"vendor_dlkm image lacks ext4 superblock magic "
            f"(got {magic:#x}, expected {EXT4_SUPER_MAGIC:#x}): {path}"
        )
    return data


def validate_ak3_template(template_dir: Path) -> None:
    if template_dir.is_symlink() or not template_dir.is_dir():
        raise AnyKernelPackError(f"AnyKernel3 template directory is missing: {template_dir}")
    for rel in REQUIRED_TEMPLATE_FILES:
        target = template_dir / rel
        if target.is_symlink() or not target.is_file():
            raise AnyKernelPackError(f"AnyKernel3 template missing required file: {rel}")


def _load_system_map(path: Path) -> set[str]:
    names: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2]:
            names.add(parts[2])
    if not names:
        raise AnyKernelPackError(f"System.map is empty: {path}")
    return names


def validate_ksu_lkm(
    ksu_lkm_dir: Path,
    *,
    kernel_release: str,
    ksuinit_override: Path | None = None,
    vmlinux_symvers: Path | None = None,
    system_map: Path | None = None,
) -> dict[str, Any]:
    """Validate KernelSU LKM assets (ksuinit + kernelsu.ko) for 6.18 vermagic ABI."""
    if ksu_lkm_dir.is_symlink() or not ksu_lkm_dir.is_dir():
        raise AnyKernelPackError(f"KSU LKM directory is missing or is a symlink: {ksu_lkm_dir}")

    ksuinit_path = ksuinit_override if ksuinit_override is not None else (ksu_lkm_dir / "ksuinit")
    ksu_ko_path = ksu_lkm_dir / "kernelsu.ko"
    require_regular_file(ksuinit_path, "KSU LKM ksuinit")
    require_regular_file(ksu_ko_path, "KSU LKM kernelsu.ko")

    ksuinit_bytes = ksuinit_path.read_bytes()
    if (
        len(ksuinit_bytes) < 64
        or ksuinit_bytes[:4] != ELF_MAGIC
        or ksuinit_bytes[4] != 2
        or ksuinit_bytes[5] != 1
    ):
        raise AnyKernelPackError(f"ksuinit is not a valid ELF64 little-endian binary: {ksuinit_path}")
    e_machine = struct.unpack_from("<H", ksuinit_bytes, 18)[0]
    if e_machine != EM_AARCH64:
        raise AnyKernelPackError(
            f"ksuinit ELF machine mismatch (got {e_machine}, expected {EM_AARCH64}/AArch64): {ksuinit_path}"
        )

    ksu_ko_bytes = ksu_ko_path.read_bytes()
    try:
        ko_info = _parse_elf64_ko(ksu_ko_bytes)
    except Exception as exc:
        raise AnyKernelPackError(f"invalid kernelsu.ko ({ksu_ko_path}): {exc}") from exc
    if not ko_info["has_symtab"]:
        raise AnyKernelPackError(f"kernelsu.ko lacks symbol table: {ksu_ko_path}")
    if ko_info["debug_sections"]:
        raise AnyKernelPackError(
            f"kernelsu.ko has unstripped debug sections ({ko_info['debug_sections'][:3]}): {ksu_ko_path}"
        )
    want_prefix = f"{kernel_release} "
    if not ko_info["vermagic"].startswith(want_prefix):
        raise AnyKernelPackError(
            f"kernelsu.ko vermagic mismatch (got {ko_info['vermagic']!r}, expected prefix {want_prefix!r}): {ksu_ko_path}"
        )

    abi_verified = False
    if vmlinux_symvers is not None or system_map is not None:
        providers: set[str] = set()
        if vmlinux_symvers is not None:
            try:
                providers.update(_load_symvers(vmlinux_symvers))
            except Exception as exc:
                raise AnyKernelPackError(f"invalid vmlinux.symvers ({vmlinux_symvers}): {exc}") from exc
        resolved_sysmap = system_map
        if resolved_sysmap is None and vmlinux_symvers is not None:
            sibling = vmlinux_symvers.parent / "System.map"
            if sibling.is_file():
                resolved_sysmap = sibling
        if resolved_sysmap is not None:
            providers.update(_load_system_map(resolved_sysmap))
        missing = sorted(sym for sym in ko_info["undef_globals"] if sym not in providers)
        if missing:
            raise AnyKernelPackError(
                f"kernelsu.ko unresolved symbols against kernel symbol table: {missing[:5]}"
            )
        abi_verified = True

    return {
        "ksuinit_bytes": ksuinit_bytes,
        "ksu_ko_bytes": ksu_ko_bytes,
        "ksuinit_sha256": sha256_bytes(ksuinit_bytes),
        "ksu_ko_sha256": sha256_bytes(ksu_ko_bytes),
        "vermagic": ko_info["vermagic"],
        "undef_count": len(ko_info["undef_globals"]),
        "abi_verified": abi_verified,
    }


def build_anykernel_sh(
    *,
    kernel_release: str,
    vdlkm_gz_sha: str,
    vdlkm_raw_sha: str,
    vdlkm_raw_size: int,
    board_specs: dict[str, dict[str, Any]] | None = None,
    ksuinit_sha: str | None = None,
    ksu_ko_sha: str | None = None,
    author: str = "Bruce Teng",
) -> str:
    """Render the unified multi-device SM8250 6.18 AnyKernel3 installer script."""
    if (ksuinit_sha is None) != (ksu_ko_sha is None):
        raise AnyKernelPackError("ksuinit_sha and ksu_ko_sha must be provided together")
    specs = board_specs if board_specs is not None else BOARD_SPECS
    ksu_enabled = ksuinit_sha is not None and ksu_ko_sha is not None
    mode_tag = "vendor_dlkm + KSU LKM" if ksu_enabled else "vendor_dlkm"
    board_list_short = " / ".join(specs.keys())
    supported_desc = ", ".join(
        f"{meta['project_id']} ({meta['display_name'].split(' (', 1)[0]})"
        for meta in specs.values()
    )

    case_arms: list[str] = []
    for board, meta in specs.items():
        case_arms.append(
            f"  {meta['project_id']})\n"
            f'    BOARD="{board}";\n'
            f'    BOARD_NAME="{meta["display_name"]}";\n'
            "    ;;"
        )
    case_block = "\n".join(case_arms)

    ksu_verify_block = ""
    ksu_inject_block = ""
    flash_banner = 'ui_print "Flashing Boot v2 ($BOARD, bootconfig-free, embedded multi-DTB)...";'
    flash_comment = "### 6. Repack & flash Boot v2 (pure gzip ramdisk, no #BOOTCONFIG, existing DTB preserved)"
    if ksu_enabled:
        ksu_verify_block = f"""
[ -f "$home/{KSUINIT_ZIP_PATH}" ] || abort "Missing KernelSU payload: {KSUINIT_ZIP_PATH}";
[ -f "$home/{KSU_KO_ZIP_PATH}" ] || abort "Missing KernelSU payload: {KSU_KO_ZIP_PATH}";
KSUINIT_SHA="{ksuinit_sha}";
KSU_KO_SHA="{ksu_ko_sha}";
GOT_KSUINIT_SHA=$(sha256sum "$home/{KSUINIT_ZIP_PATH}" | awk '{{print $1}}');
[ "$GOT_KSUINIT_SHA" = "$KSUINIT_SHA" ] || abort "ksuinit payload checksum mismatch ($GOT_KSUINIT_SHA != $KSUINIT_SHA).";
GOT_KSU_KO_SHA=$(sha256sum "$home/{KSU_KO_ZIP_PATH}" | awk '{{print $1}}');
[ "$GOT_KSU_KO_SHA" = "$KSU_KO_SHA" ] || abort "kernelsu.ko payload checksum mismatch ($GOT_KSU_KO_SHA != $KSU_KO_SHA).";
"""
        ksu_inject_block = f"""
### 4b. Inject or update KernelSU LKM in boot ramdisk (before writing any partition)
if $bin/magiskboot cpio "$split_img/ramdisk.cpio" "exists init.real" >/dev/null 2>&1; then
  ui_print "Existing KernelSU LKM detected (preserving /init.real); updating ksuinit + kernelsu.ko...";
else
  MB_TEST_RC=0;
  $bin/magiskboot cpio "$split_img/ramdisk.cpio" test >/dev/null 2>&1 || MB_TEST_RC=$?;
  if [ $((MB_TEST_RC & 1)) -ne 0 ]; then
    abort "Magisk-patched boot detected. Restore stock/non-Magisk boot before flashing KSU LKM zip.";
  fi;
  if ! $bin/magiskboot cpio "$split_img/ramdisk.cpio" "exists init" >/dev/null 2>&1; then
    abort "Current boot ramdisk missing /init. Refusing to inject KernelSU LKM.";
  fi;
  ui_print "Injecting KernelSU LKM (backing up /init -> /init.real)...";
  $bin/magiskboot cpio "$split_img/ramdisk.cpio" "mv init init.real" >/dev/null 2>&1 || abort "Failed to move /init to /init.real.";
fi;
$bin/magiskboot cpio "$split_img/ramdisk.cpio" \\
  "add 0755 init $home/{KSUINIT_ZIP_PATH}" \\
  "add 0755 kernelsu.ko $home/{KSU_KO_ZIP_PATH}" >/dev/null 2>&1 || abort "Failed to stage KernelSU LKM into ramdisk.";
for ksu_req in init init.real kernelsu.ko; do
  $bin/magiskboot cpio "$split_img/ramdisk.cpio" "exists $ksu_req" >/dev/null 2>&1 || abort "Post-inject ramdisk missing /$ksu_req.";
done;
ui_print "KernelSU LKM staged OK.";
"""
        flash_banner = 'ui_print "Flashing Boot v2 ($BOARD, bootconfig-free, KSU LKM, embedded multi-DTB)...";'
        flash_comment = "### 6. Repack & flash Boot v2 (pure gzip ramdisk, no #BOOTCONFIG, KSU LKM injected, existing DTB preserved)"

    return f"""### AnyKernel3 Ramdisk Mod Script
## SM8250 Linux 6.18 Unified Multi-Device Installer ({board_list_short})

### AnyKernel setup
# begin properties
properties() {{ '
kernel.string=SM8250 Linux {kernel_release} ({board_list_short}, {mode_tag}) by {author}
do.devicecheck=0
do.modules=0
do.systemless=0
do.cleanup=1
do.cleanuponabort=1
supported.versions=
supported.patchlevels=
'; }} # end properties

# shell variables
block=boot;
is_slot_device=auto;
ramdisk_compression=auto;
patch_vbmeta_flag=auto;

## AnyKernel methods (DO NOT CHANGE)
. tools/ak3-core.sh;

### SM8250 helper functions
sm8250_get_prjname() {{
  local p;
  p=$(getprop ro.boot.prjname 2>/dev/null);
  [ "$p" ] || p=$(getprop ro.boot.project_name 2>/dev/null);
  if [ ! "$p" ] && [ -r "${{SM8250_PROC_CMDLINE:-/proc/cmdline}}" ]; then
    p=$(tr ' ' '\\n' < "${{SM8250_PROC_CMDLINE:-/proc/cmdline}}" | grep -E '^androidboot\\.(prjname|project_name)=' | head -n1 | cut -d= -f2);
  fi;
  echo "$p";
}}

sm8250_strip_cmdline_token() {{
  local target="$1" cur new tok;
  cur=$(grep "^cmdline=" "$split_img/header" | cut -d= -f2-);
  new="";
  for tok in $cur; do
    [ "$tok" = "$target" ] && continue;
    if [ "$new" ]; then new="$new $tok"; else new="$tok"; fi;
  done;
  sed -i "s|^cmdline=.*|cmdline=$new|" "$split_img/header";
}}

sm8250_ensure_cmdline_token() {{
  local token="$1" cur tok found=0;
  cur=$(grep "^cmdline=" "$split_img/header" | cut -d= -f2-);
  for tok in $cur; do
    if [ "$tok" = "$token" ]; then
      found=1;
      break;
    fi;
  done;
  if [ "$found" = "0" ]; then
    if [ "$cur" ]; then
      sed -i "s|^cmdline=.*|cmdline=$cur $token|" "$split_img/header";
    else
      sed -i "s|^cmdline=.*|cmdline=$token|" "$split_img/header";
    fi;
  fi;
}}

sm8250_find_vdlkm_block() {{
  local base_dir;
  if [ "${{SM8250_VDLKM_BLOCK_OVERRIDE:-}}" ]; then
    [ -e "$SM8250_VDLKM_BLOCK_OVERRIDE" ] && echo "$SM8250_VDLKM_BLOCK_OVERRIDE";
    return 0;
  fi;
  for base_dir in /dev/block/mapper /dev/block/bootdevice/by-name /dev/block/by-name; do
    if [ "$slot" ] && [ -e "$base_dir/vendor_dlkm$slot" ]; then
      echo "$base_dir/vendor_dlkm$slot";
      return 0;
    fi;
    if [ ! "$slot" ] && [ -e "$base_dir/vendor_dlkm" ]; then
      echo "$base_dir/vendor_dlkm";
      return 0;
    fi;
  done;
  if [ -x "$bin/lptools_static" ]; then
    $bin/lptools_static map "vendor_dlkm$slot" >/dev/null 2>&1 || true;
    if [ -e "/dev/block/mapper/vendor_dlkm$slot" ]; then
      echo "/dev/block/mapper/vendor_dlkm$slot";
      return 0;
    fi;
  fi;
  return 1;
}}

### 1. Detect device by bootloader project ID
PRJNAME=$(sm8250_get_prjname);
case "$PRJNAME" in
{case_block}
  *)
    abort "Unsupported SM8250 project_id ($PRJNAME). Supported: {supported_desc}.";
    ;;
esac;

ui_print "Detected device: $BOARD_NAME (slot=${{slot:-a-only}})";

VDLKM_REL="{VDLKM_ZIP_PATH}";
VDLKM_GZ_SHA="{vdlkm_gz_sha}";
VDLKM_RAW_SHA="{vdlkm_raw_sha}";
VDLKM_RAW_SIZE="{vdlkm_raw_size}";
[ -f "$home/$VDLKM_REL" ] || abort "Missing vendor_dlkm payload: $VDLKM_REL";

### 2. Verify payload integrity & target block safety BEFORE touching any partition
GOT_GZ_SHA=$(sha256sum "$home/$VDLKM_REL" | awk '{{print $1}}');
[ "$GOT_GZ_SHA" = "$VDLKM_GZ_SHA" ] || abort "vendor_dlkm payload checksum mismatch ($GOT_GZ_SHA != $VDLKM_GZ_SHA).";
{ksu_verify_block}
VDLKM_BLOCK=$(sm8250_find_vdlkm_block);
[ "$VDLKM_BLOCK" ] || abort "vendor_dlkm$slot partition not found. This zip requires a vendor_dlkm-layout ROM.";

PROC_MOUNTS="${{SM8250_PROC_MOUNTS:-/proc/mounts}}";
if grep -q ' /vendor_dlkm ' "$PROC_MOUNTS" 2>/dev/null; then
  umount /vendor_dlkm >/dev/null 2>&1 || true;
  if grep -q ' /vendor_dlkm ' "$PROC_MOUNTS" 2>/dev/null; then
    abort "/vendor_dlkm is currently mounted and busy. Please flash this zip in TWRP/OrangeFox Recovery.";
  fi;
fi;

VDLKM_PART_SIZE=$(blockdev --getsize64 "$VDLKM_BLOCK" 2>/dev/null || wc -c < "$VDLKM_BLOCK");
if [ ! "$VDLKM_PART_SIZE" ] || [ "$VDLKM_PART_SIZE" -lt "$VDLKM_RAW_SIZE" ]; then
  abort "vendor_dlkm partition ($VDLKM_PART_SIZE B) is smaller than image ($VDLKM_RAW_SIZE B).";
fi;

### 3. Split current boot partition & verify vendor_dlkm-layout ramdisk before any write
split_boot;

rm -f "$home/fstab.check";
$bin/magiskboot cpio "$split_img/ramdisk.cpio" "extract fstab.qcom $home/fstab.check" >/dev/null 2>&1 || true;
if [ ! -f "$home/fstab.check" ] || ! grep -q '/vendor_dlkm' "$home/fstab.check"; then
  abort "Current boot ramdisk fstab.qcom lacks /vendor_dlkm first-stage mount. Refusing to flash on non-vendor_dlkm ROM.";
fi;
rm -f "$home/fstab.check";

### 4. Clean bootconfig-free cmdline & drop any split kernel_dtb (preserve boot DTB for CONFIG_SM8250_FDT_HANDOFF)
# Linux 6.18 embeds sm8250-dtb-table.inc inside Image; magiskboot unpack splits
# an existing 6.18 Image at its embedded FDT magic into kernel + kernel_dtb.
# Drop stale kernel_dtb so flash_boot repacks the new Image byte-for-byte.
rm -f "$split_img/kernel_dtb";
sm8250_strip_cmdline_token "bootconfig";
sm8250_strip_cmdline_token "androidboot.sm8250_kernel=6.18";
sm8250_ensure_cmdline_token "androidboot.vbmeta.device_state=unlocked";
{ksu_inject_block}
### 5. Flash vendor_dlkm image & verify SHA-256 readback
ui_print "Flashing vendor_dlkm -> $VDLKM_BLOCK";
blockdev --setrw "$VDLKM_BLOCK" 2>/dev/null || true;
gzip -dc "$home/$VDLKM_REL" | dd of="$VDLKM_BLOCK" bs=1048576 2>/dev/null || abort "Failed writing vendor_dlkm to $VDLKM_BLOCK";
sync;

READBACK_SHA=$(head -c "$VDLKM_RAW_SIZE" "$VDLKM_BLOCK" | sha256sum | awk '{{print $1}}');
[ "$READBACK_SHA" = "$VDLKM_RAW_SHA" ] || abort "vendor_dlkm readback SHA-256 mismatch ($READBACK_SHA != $VDLKM_RAW_SHA).";
ui_print "vendor_dlkm verified OK ($BOARD).";

{flash_comment}
{flash_banner}
flash_boot;
## end boot install
"""


def resolve_release_inputs(
    release_dir: Path,
    *,
    core_dir_override: Path | None = None,
) -> dict[str, Any]:
    """Discover Image, vmlinux.symvers, vendor_dlkm image, and verify boots from a release dir."""
    if not release_dir.is_dir():
        raise AnyKernelPackError(f"release directory does not exist: {release_dir}")

    manifest_path = release_dir / "manifest.json"
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    core_dir: Path | None = core_dir_override
    if core_dir is None and manifest.get("core_dir"):
        core_dir = Path(manifest["core_dir"])

    kernel_image: Path | None = None
    vmlinux_symvers: Path | None = None
    if core_dir is not None:
        cand = core_dir / "arch/arm64/boot/Image"
        if cand.is_file():
            kernel_image = cand
        sym_cand = core_dir / "vmlinux.symvers"
        if sym_cand.is_file():
            vmlinux_symvers = sym_cand

    vendor_dlkm: Path | None = None
    if isinstance(manifest.get("vendor_dlkm"), dict) and manifest["vendor_dlkm"].get("path"):
        vendor_dlkm = Path(manifest["vendor_dlkm"]["path"])
    else:
        matches = sorted(release_dir.glob("vendor_dlkm-*.img"))
        if len(matches) == 1:
            vendor_dlkm = matches[0]
        elif len(matches) > 1:
            raise AnyKernelPackError(
                f"expected 1 vendor_dlkm-*.img in {release_dir}, found {len(matches)}: {[m.name for m in matches]}"
            )

    verify_boots: list[tuple[str, str, Path]] = []
    boards_doc = manifest.get("boards") or {}
    for board in BOARD_SPECS:
        bdoc = boards_doc.get(board) or {}
        boots_doc = bdoc.get("boots") or {}
        for variant_key, insp_var in (("ksulkm", "ksu"), ("ksu", "ksu"), ("noksu", "noksu")):
            bpath_raw = (boots_doc.get(variant_key) or {}).get("path")
            if bpath_raw:
                bpath = Path(bpath_raw)
                if bpath.is_file():
                    verify_boots.append((board, insp_var, bpath))

    core_commit = str(manifest.get("core_commit") or manifest.get("head_commit") or "")
    return {
        "kernel_image": kernel_image,
        "vmlinux_symvers": vmlinux_symvers,
        "vendor_dlkm": vendor_dlkm,
        "core_commit": core_commit[:9] if core_commit else "",
        "kernel_release": str(manifest.get("kernel_release") or ""),
        "verify_boots": verify_boots,
    }


def pack_anykernel3(
    *,
    ak3_template: Path,
    kernel_image: Path,
    vendor_dlkm: Path,
    out_zip: Path,
    ksu_lkm_dir: Path | None = None,
    ksuinit_override: Path | None = None,
    vmlinux_symvers: Path | None = None,
    commit_tag: str = "",
    author: str = "Bruce Teng",
) -> dict[str, Any]:
    """Validate inputs and pack a deterministic multi-device 6.18 AnyKernel3 zip."""
    validate_ak3_template(ak3_template)

    kernel_bytes, kernel_release = validate_kernel_image(kernel_image)
    vdlkm_raw = validate_ext4_image(vendor_dlkm)
    ksu_info = (
        validate_ksu_lkm(
            ksu_lkm_dir,
            kernel_release=kernel_release,
            ksuinit_override=ksuinit_override,
            vmlinux_symvers=vmlinux_symvers,
        )
        if ksu_lkm_dir is not None
        else None
    )

    vdlkm_gz = gzip.compress(vdlkm_raw, compresslevel=6, mtime=0)
    vdlkm_raw_sha = sha256_bytes(vdlkm_raw)
    vdlkm_gz_sha = sha256_bytes(vdlkm_gz)

    ak_sh = build_anykernel_sh(
        kernel_release=kernel_release,
        vdlkm_gz_sha=vdlkm_gz_sha,
        vdlkm_raw_sha=vdlkm_raw_sha,
        vdlkm_raw_size=len(vdlkm_raw),
        ksuinit_sha=ksu_info["ksuinit_sha256"] if ksu_info is not None else None,
        ksu_ko_sha=ksu_info["ksu_ko_sha256"] if ksu_info is not None else None,
        author=author,
    )

    commit_suffix = f" (commit {commit_tag})" if commit_tag else ""
    targets_desc = " + ".join(
        f"{meta['display_name'].split(' (', 1)[0]} ({board}/{meta['project_id']})"
        for board, meta in BOARD_SPECS.items()
    )
    ksu_mode_line = (
        "Mode: Boot v2 (bootconfig-free, embedded multi-DTB) + ext4 vendor_dlkm + KernelSU LKM (auto-inject)\n"
        if ksu_info is not None
        else "Mode: Boot v2 (bootconfig-free, embedded multi-DTB) + ext4 vendor_dlkm\n"
    )
    version_txt = (
        f"SM8250 Linux {kernel_release}{commit_suffix}\n"
        f"Targets: {targets_desc}\n"
        f"{ksu_mode_line}"
    )

    input_paths = [kernel_image, vendor_dlkm]
    if ksu_lkm_dir is not None:
        input_paths.extend([
            ksuinit_override if ksuinit_override is not None else (ksu_lkm_dir / "ksuinit"),
            ksu_lkm_dir / "kernelsu.ko",
        ])
    input_resolved = {p.resolve(strict=False) for p in input_paths}
    if out_zip.resolve(strict=False) in input_resolved:
        raise AnyKernelPackError(f"output path aliases an input file: {out_zip}")

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp_zip = out_zip.parent / f".{out_zip.name}.tmp"
    try:
        with zipfile.ZipFile(
            tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as zf:
            def add_bytes(
                arcname: str,
                data: bytes,
                mode: int = 0o644,
                compress_type: int = zipfile.ZIP_DEFLATED,
            ) -> None:
                zi = zipfile.ZipInfo(arcname, date_time=ZIP_FIXED_DATETIME)
                zi.compress_type = compress_type
                zi.external_attr = (stat.S_IFREG | mode) << 16
                zf.writestr(zi, data, compress_type=compress_type)

            for sub in ("META-INF", "tools"):
                base = ak3_template / sub
                for entry in sorted(base.rglob("*")):
                    if entry.is_file() and not entry.is_symlink():
                        rel = entry.relative_to(ak3_template).as_posix()
                        mode = stat.S_IMODE(entry.stat().st_mode)
                        add_bytes(rel, entry.read_bytes(), mode=mode)

            license_path = ak3_template / "LICENSE"
            if license_path.is_file() and not license_path.is_symlink():
                add_bytes("LICENSE", license_path.read_bytes(), mode=0o644)

            add_bytes("anykernel.sh", ak_sh.encode("utf-8"), mode=0o755)
            add_bytes("version", version_txt.encode("utf-8"), mode=0o644)
            add_bytes("Image", kernel_bytes, mode=0o644)
            add_bytes(
                VDLKM_ZIP_PATH,
                vdlkm_gz,
                mode=0o644,
                compress_type=zipfile.ZIP_STORED,
            )
            if ksu_info is not None:
                add_bytes(KSUINIT_ZIP_PATH, ksu_info["ksuinit_bytes"], mode=0o755)
                add_bytes(KSU_KO_ZIP_PATH, ksu_info["ksu_ko_bytes"], mode=0o644)

        os.replace(tmp_zip, out_zip)
    except Exception:
        tmp_zip.unlink(missing_ok=True)
        raise

    ksu_report: dict[str, Any] = {"enabled": False}
    if ksu_info is not None:
        ksu_report = {
            "enabled": True,
            "ksuinit_size": len(ksu_info["ksuinit_bytes"]),
            "ksuinit_sha256": ksu_info["ksuinit_sha256"],
            "kernelsu_ko_size": len(ksu_info["ksu_ko_bytes"]),
            "kernelsu_ko_sha256": ksu_info["ksu_ko_sha256"],
            "vermagic": ksu_info["vermagic"],
            "undef_count": ksu_info["undef_count"],
            "abi_verified": ksu_info["abi_verified"],
        }

    return {
        "zip_path": str(out_zip),
        "zip_name": out_zip.name,
        "zip_size_bytes": out_zip.stat().st_size,
        "zip_sha256": sha256_file(out_zip),
        "kernel_release": kernel_release,
        "kernel_sha256": sha256_bytes(kernel_bytes),
        "boards": {
            b: {"project_id": meta["project_id"], "ab_slots": meta["expected_slotselect"]}
            for b, meta in BOARD_SPECS.items()
        },
        "vendor_dlkm": {
            "raw_size": len(vdlkm_raw),
            "raw_sha256": vdlkm_raw_sha,
            "gz_size": len(vdlkm_gz),
            "gz_sha256": vdlkm_gz_sha,
        },
        "ksu_lkm": ksu_report,
    }


def _extract_ramdisk_map(boot_path: Path) -> dict[bytes, bytes]:
    parsed = unpack_boot_v2(boot_path)
    cpio_bytes, _footer = decompress_ramdisk(parsed["ramdisk"])
    return {name: data for name, _fields, data in parse_cpio(cpio_bytes)}


def verify_anykernel3_zip(
    zip_path: Path,
    *,
    magiskboot: Path | None = None,
    verify_boots: list[tuple[str, str, Path]] | None = None,
    vmlinux_symvers: Path | None = None,
    expect_ksu_lkm: bool | None = None,
) -> dict[str, Any]:
    """Verify zip integrity, embedded hashes, shell syntax, and optional magiskboot roundtrip."""
    require_regular_file(zip_path, "AnyKernel3 zip")
    required_members = {
        *REQUIRED_TEMPLATE_FILES,
        "anykernel.sh",
        "version",
        "Image",
        VDLKM_ZIP_PATH,
    }

    with tempfile.TemporaryDirectory(prefix="ak3-618-verify-") as td:
        ex_dir = Path(td) / "extracted"
        with zipfile.ZipFile(zip_path, "r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                raise AnyKernelPackError(f"corrupt zip member: {bad_member}")
            names = set(zf.namelist())
            missing = sorted(required_members - names)
            if missing:
                raise AnyKernelPackError(f"AnyKernel3 zip missing required entries: {missing}")
            zf.extractall(ex_dir)

        ak_sh_path = ex_dir / "anykernel.sh"
        ak_text = ak_sh_path.read_text(encoding="utf-8")
        _img_bytes, kernel_release = validate_kernel_image(ex_dir / "Image")

        has_ksuinit = KSUINIT_ZIP_PATH in names
        has_ksu_ko = KSU_KO_ZIP_PATH in names
        if has_ksuinit != has_ksu_ko:
            raise AnyKernelPackError(
                f"incomplete KSU LKM payload in zip (ksuinit={has_ksuinit}, kernelsu.ko={has_ksu_ko})"
            )
        has_ksu_lkm = has_ksuinit and has_ksu_ko
        if expect_ksu_lkm is not None and has_ksu_lkm != expect_ksu_lkm:
            raise AnyKernelPackError(
                f"zip KSU LKM presence mismatch (got {has_ksu_lkm}, expected {expect_ksu_lkm})"
            )

        # 1. Shell syntax checks
        shells_checked: list[str] = []
        for shell_name in ("sh", "bash"):
            shell_bin = shutil.which(shell_name)
            if shell_bin:
                proc = subprocess.run(
                    [shell_bin, "-n", str(ak_sh_path)],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    raise AnyKernelPackError(
                        f"{shell_name} -n failed on anykernel.sh: {proc.stderr.strip()}"
                    )
                shells_checked.append(shell_name)

        # 2. Check embedded SHA-256 constants match compressed & decompressed vendor_dlkm
        gz_path = ex_dir / VDLKM_ZIP_PATH
        gz_bytes = gz_path.read_bytes()
        gz_sha = sha256_bytes(gz_bytes)
        raw_bytes = gzip.decompress(gz_bytes)
        raw_sha = sha256_bytes(raw_bytes)
        if f'VDLKM_GZ_SHA="{gz_sha}"' not in ak_text:
            raise AnyKernelPackError("VDLKM_GZ_SHA mismatch in anykernel.sh")
        if f'VDLKM_RAW_SHA="{raw_sha}"' not in ak_text:
            raise AnyKernelPackError("VDLKM_RAW_SHA mismatch in anykernel.sh")
        if f'VDLKM_RAW_SIZE="{len(raw_bytes)}"' not in ak_text:
            raise AnyKernelPackError("VDLKM_RAW_SIZE mismatch in anykernel.sh")

        ksu_ksuinit_bytes = b""
        ksu_ko_bytes = b""
        if has_ksu_lkm:
            ksu_verified = validate_ksu_lkm(
                ex_dir / "ksu-lkm",
                kernel_release=kernel_release,
                vmlinux_symvers=vmlinux_symvers,
            )
            ksu_ksuinit_bytes = ksu_verified["ksuinit_bytes"]
            ksu_ko_bytes = ksu_verified["ksu_ko_bytes"]
            if f'KSUINIT_SHA="{ksu_verified["ksuinit_sha256"]}"' not in ak_text:
                raise AnyKernelPackError("KSUINIT_SHA mismatch in anykernel.sh")
            if f'KSU_KO_SHA="{ksu_verified["ksu_ko_sha256"]}"' not in ak_text:
                raise AnyKernelPackError("KSU_KO_SHA mismatch in anykernel.sh")

        # 3. Optional host magiskboot unpack -> replace Image (+ KSU LKM inject) -> repack roundtrip
        magiskboot_results: list[dict[str, Any]] = []
        if verify_boots:
            if magiskboot is None or not magiskboot.is_file():
                raise AnyKernelPackError(
                    "--verify-boot requires an executable host --magiskboot binary"
                )
            expected_kernel_sha = sha256_file(ex_dir / "Image")
            for board, variant, boot_src in verify_boots:
                if board not in BOARD_SPECS:
                    raise AnyKernelPackError(f"unsupported verify-boot board: {board}")
                require_regular_file(boot_src, f"verify boot ({board}/{variant})")
                src_parsed = unpack_boot_v2(boot_src)
                expected_dtb_sha = sha256_bytes(src_parsed["dtb"])
                src_ramdisk_map = _extract_ramdisk_map(boot_src)
                with tempfile.TemporaryDirectory(prefix=f"ak3-618-mb-{board}-") as mbd:
                    wd = Path(mbd)
                    boot_in = wd / "boot.img"
                    shutil.copy2(boot_src, boot_in)
                    subprocess.run(
                        [str(magiskboot), "unpack", "-h", str(boot_in)],
                        cwd=wd,
                        check=True,
                        capture_output=True,
                    )
                    (wd / "kernel_dtb").unlink(missing_ok=True)
                    shutil.copy2(ex_dir / "Image", wd / "kernel")
                    hdr_path = wd / "header"
                    hdr_lines = hdr_path.read_text(encoding="utf-8").splitlines()
                    updated_lines = []
                    for ln in hdr_lines:
                        if ln.startswith("cmdline="):
                            toks = [
                                t
                                for t in ln[8:].split()
                                if t not in ("bootconfig", "androidboot.sm8250_kernel=6.18")
                            ]
                            if "androidboot.vbmeta.device_state=unlocked" not in toks:
                                toks.append("androidboot.vbmeta.device_state=unlocked")
                            updated_lines.append("cmdline=" + " ".join(toks))
                        else:
                            updated_lines.append(ln)
                    hdr_path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")

                    if has_ksu_lkm:
                        exists_ir = subprocess.run(
                            [str(magiskboot), "cpio", "ramdisk.cpio", "exists init.real"],
                            cwd=wd,
                            capture_output=True,
                        ).returncode
                        if exists_ir != 0:
                            mb_test = subprocess.run(
                                [str(magiskboot), "cpio", "ramdisk.cpio", "test"],
                                cwd=wd,
                                capture_output=True,
                            ).returncode
                            if (mb_test & 1) != 0:
                                raise AnyKernelPackError(
                                    f"{board}/{variant}: Magisk-patched boot refused under KSU LKM injection"
                                )
                            subprocess.run(
                                [str(magiskboot), "cpio", "ramdisk.cpio", "mv init init.real"],
                                cwd=wd,
                                check=True,
                                capture_output=True,
                            )
                        subprocess.run(
                            [
                                str(magiskboot),
                                "cpio",
                                "ramdisk.cpio",
                                f"add 0755 init {ex_dir / KSUINIT_ZIP_PATH}",
                                f"add 0755 kernelsu.ko {ex_dir / KSU_KO_ZIP_PATH}",
                            ],
                            cwd=wd,
                            check=True,
                            capture_output=True,
                        )

                    boot_out = wd / "boot-new.img"
                    subprocess.run(
                        [str(magiskboot), "repack", str(boot_in), str(boot_out)],
                        cwd=wd,
                        check=True,
                        capture_output=True,
                    )
                    rb = unpack_boot_v2(boot_out)
                    if not rb["boot_id_valid"]:
                        raise AnyKernelPackError(f"{board}/{variant}: repacked boot_id invalid")
                    if sha256_bytes(rb["kernel"]) != expected_kernel_sha:
                        raise AnyKernelPackError(f"{board}/{variant}: repacked kernel SHA mismatch")
                    if sha256_bytes(rb["dtb"]) != expected_dtb_sha:
                        raise AnyKernelPackError(f"{board}/{variant}: repacked DTB was unexpectedly modified")
                    if "bootconfig" in rb["cmdline"].split():
                        raise AnyKernelPackError(f"{board}/{variant}: 'bootconfig' remained in cmdline")
                    if "androidboot.sm8250_kernel=6.18" in rb["cmdline"].split():
                        raise AnyKernelPackError(
                            f"{board}/{variant}: 'androidboot.sm8250_kernel=6.18' remained in boot header cmdline"
                        )
                    _cpio, footer = decompress_ramdisk(rb["ramdisk"])
                    if footer:
                        raise AnyKernelPackError(
                            f"{board}/{variant}: non-empty ramdisk footer ({len(footer)} B)"
                        )
                    expected_post_variant = "ksu" if has_ksu_lkm else variant
                    insp, warns = _inspect_boot_image(
                        boot_out,
                        expected_post_variant,
                        expected_slotselect=BOARD_SPECS[board]["expected_slotselect"],
                    )
                    if insp["bootconfig_required"] is not False or insp["vendor_dlkm_fstab"] is not True:
                        raise AnyKernelPackError(
                            f"{board}/{variant}: unexpected inspect result: {insp}"
                        )
                    if warns:
                        raise AnyKernelPackError(f"{board}/{variant}: inspect warnings: {warns}")

                    if has_ksu_lkm:
                        out_ramdisk_map = {n: d for n, _f, d in parse_cpio(_cpio)}
                        expected_init_real = (
                            src_ramdisk_map[b"init.real"]
                            if b"init.real" in src_ramdisk_map
                            else src_ramdisk_map[b"init"]
                        )
                        if out_ramdisk_map.get(b"init.real") != expected_init_real:
                            raise AnyKernelPackError(
                                f"{board}/{variant}: /init.real was corrupted during KSU LKM injection"
                            )
                        if out_ramdisk_map.get(b"init") != ksu_ksuinit_bytes:
                            raise AnyKernelPackError(
                                f"{board}/{variant}: /init does not match bundled ksuinit"
                            )
                        if out_ramdisk_map.get(b"kernelsu.ko") != ksu_ko_bytes:
                            raise AnyKernelPackError(
                                f"{board}/{variant}: /kernelsu.ko does not match bundled kernelsu.ko"
                            )

                    magiskboot_results.append({
                        "board": board,
                        "source_variant": variant,
                        "source": boot_src.name,
                        "repacked_size": boot_out.stat().st_size,
                        "ksu_mode": insp["ksu_mode"],
                        "init_real_preserved": has_ksu_lkm,
                        "dtb_preserved": True,
                        "bootconfig_required": False,
                        "vendor_dlkm_fstab": True,
                    })

    return {
        "ok": True,
        "zip_entries": len(names),
        "ksu_lkm_bundled": has_ksu_lkm,
        "shells_checked": shells_checked,
        "magiskboot_checks": magiskboot_results,
    }


def parse_verify_boot_spec(raw: str) -> tuple[str, str, Path]:
    parts = raw.split(":", 2)
    if len(parts) != 3 or parts[0] not in BOARD_SPECS or parts[1] not in ("ksu", "noksu"):
        valid = "|".join(BOARD_SPECS.keys())
        raise AnyKernelPackError(
            f"invalid --verify-boot spec {raw!r}; expected <{valid}>:<ksu|noksu>:<path>"
        )
    return parts[0], parts[1], Path(parts[2])


def update_sha256sums(sha_file: Path, artifact_name: str, artifact_sha: str) -> None:
    lines: list[str] = []
    if sha_file.is_file():
        lines = [
            ln for ln in sha_file.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.endswith(f"  {artifact_name}")
        ]
    lines.append(f"{artifact_sha}  {artifact_name}")
    sha_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Pack and verify a unified multi-device SM8250 6.18 AnyKernel3 zip."
    )
    ap.add_argument(
        "--ak3-template",
        type=Path,
        default=Path(os.environ["AK3_TEMPLATE"]) if os.environ.get("AK3_TEMPLATE") else None,
        help="AnyKernel3 template directory containing META-INF/ and tools/ (or set AK3_TEMPLATE)",
    )
    ap.add_argument(
        "--release-dir",
        type=Path,
        help="Release directory (auto-discovers Image via manifest/core_dir, vendor_dlkm-*.img, and verify boots)",
    )
    ap.add_argument(
        "--core-dir",
        type=Path,
        help="Core build output directory containing arch/arm64/boot/Image (overrides manifest core_dir)",
    )
    ap.add_argument("--kernel-image", type=Path, help="Explicit path to ARM64 6.18 kernel Image")
    ap.add_argument("--vendor-dlkm", type=Path, help="Explicit path to ext4 vendor_dlkm.img")
    ap.add_argument(
        "--ksu-lkm-dir",
        type=Path,
        default=Path(os.environ["KSU_LKM_DIR"]) if os.environ.get("KSU_LKM_DIR") else None,
        help="Directory containing ksuinit and kernelsu.ko (or set KSU_LKM_DIR; defaults to out/ksu-lkm)",
    )
    ap.add_argument(
        "--ksuinit",
        type=Path,
        default=Path(os.environ["KSUINIT"]) if os.environ.get("KSUINIT") else None,
        help="Optional explicit path to ksuinit binary if stored outside --ksu-lkm-dir",
    )
    ap.add_argument(
        "--no-ksu-lkm",
        action="store_true",
        help="Do not bundle KernelSU LKM assets; preserve existing boot ramdisk init as-is",
    )
    ap.add_argument(
        "--vmlinux-symvers",
        type=Path,
        help="Optional vmlinux.symvers for kernelsu.ko symbol closure verification",
    )
    ap.add_argument("--commit", type=str, default="", help="Short commit tag for default zip name / version")
    ap.add_argument("--author", type=str, default="Bruce Teng", help="Author label in kernel.string")
    ap.add_argument("--out", type=Path, help="Output AnyKernel3 .zip path")
    ap.add_argument(
        "--magiskboot",
        type=Path,
        default=Path(os.environ["MAGISKBOOT"]) if os.environ.get("MAGISKBOOT") else None,
        help="Host magiskboot binary for optional Boot v2 unpack/repack verification (or set MAGISKBOOT)",
    )
    ap.add_argument(
        "--verify-boot",
        action="append",
        default=[],
        help="Extra boot image to test with --magiskboot: <board>:<ksu|noksu>:<path>",
    )
    ap.add_argument("--skip-verify", action="store_true", help="Skip post-pack verification")
    ap.add_argument(
        "--update-sha256sums",
        action="store_true",
        help="Append/update output zip SHA-256 in <out_dir>/SHA256SUMS",
    )
    ap.add_argument("--report", type=Path, help="Optional JSON report output path")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    if args.ak3_template is None:
        ap.error("--ak3-template (or AK3_TEMPLATE env var) is required")

    discovered: dict[str, Any] = {}
    if args.release_dir is not None:
        discovered = resolve_release_inputs(args.release_dir, core_dir_override=args.core_dir)
    elif args.core_dir is not None:
        sym_cand = args.core_dir / "vmlinux.symvers"
        discovered = {
            "kernel_image": args.core_dir / "arch/arm64/boot/Image",
            "vmlinux_symvers": sym_cand if sym_cand.is_file() else None,
        }

    kernel_image = args.kernel_image or discovered.get("kernel_image")
    vmlinux_symvers = args.vmlinux_symvers or discovered.get("vmlinux_symvers")
    vendor_dlkm = args.vendor_dlkm or discovered.get("vendor_dlkm")
    commit_tag = args.commit or discovered.get("core_commit") or ""

    if args.no_ksu_lkm and (args.ksu_lkm_dir is not None or args.ksuinit is not None):
        ap.error("--no-ksu-lkm cannot be combined with --ksu-lkm-dir / --ksuinit")

    ksu_lkm_dir: Path | None = None
    if not args.no_ksu_lkm:
        if args.ksu_lkm_dir is not None:
            ksu_lkm_dir = args.ksu_lkm_dir
        elif (DEFAULT_KSU_LKM_DIR / "kernelsu.ko").is_file() and (
            (args.ksuinit is not None and args.ksuinit.is_file())
            or (DEFAULT_KSU_LKM_DIR / "ksuinit").is_file()
        ):
            ksu_lkm_dir = DEFAULT_KSU_LKM_DIR
        else:
            ap.error(
                f"KSU LKM assets not found at {DEFAULT_KSU_LKM_DIR}; "
                "pass --ksu-lkm-dir (or KSU_LKM_DIR / --ksuinit), or pass --no-ksu-lkm to disable KSU bundling"
            )

    missing_args = [
        name
        for name, val in (
            ("--kernel-image", kernel_image),
            ("--vendor-dlkm", vendor_dlkm),
        )
        if val is None
    ]
    if missing_args:
        ap.error(f"missing required inputs (supply --release-dir or explicit flags): {', '.join(missing_args)}")

    out_zip = args.out
    if out_zip is None:
        if args.release_dir is None:
            ap.error("--out is required when --release-dir is not set")
        kver_short = (discovered.get("kernel_release") or "6.18").split("-", 1)[0]
        tag_part = f"-{commit_tag}" if commit_tag else ""
        boards_part = "-".join(BOARD_SPECS.keys())
        out_zip = args.release_dir / f"AnyKernel3-sm8250-{kver_short}{tag_part}-{boards_part}.zip"

    pack_report = pack_anykernel3(
        ak3_template=args.ak3_template,
        kernel_image=kernel_image,
        vendor_dlkm=vendor_dlkm,
        out_zip=out_zip,
        ksu_lkm_dir=ksu_lkm_dir,
        ksuinit_override=args.ksuinit,
        vmlinux_symvers=vmlinux_symvers,
        commit_tag=commit_tag,
        author=args.author,
    )

    verify_report = None
    if not args.skip_verify:
        vboots: list[tuple[str, str, Path]] = [
            parse_verify_boot_spec(spec) for spec in args.verify_boot
        ]
        if not vboots and args.magiskboot is not None:
            vboots = list(discovered.get("verify_boots") or [])
        verify_report = verify_anykernel3_zip(
            out_zip,
            magiskboot=args.magiskboot,
            verify_boots=vboots if args.magiskboot is not None else None,
            vmlinux_symvers=vmlinux_symvers,
            expect_ksu_lkm=ksu_lkm_dir is not None,
        )

    if args.update_sha256sums:
        update_sha256sums(out_zip.parent / "SHA256SUMS", out_zip.name, pack_report["zip_sha256"])

    full_report = {
        "pack": pack_report,
        "verify": verify_report,
    }
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(full_report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(full_report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AnyKernelPackError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
