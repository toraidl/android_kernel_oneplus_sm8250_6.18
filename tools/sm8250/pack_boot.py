#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-Python Boot v2 packer for SM8250 Linux 6.18 (preserves stock/existing DTB)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import stat
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
TARGET_PROFILES_PATH = SCRIPT_DIR / "target_profiles.json"

BOOT_MAGIC = b"ANDROID!"
HEADER_V2_FMT = "<8s10I16s512s32s1024sIQIIQ"
HEADER_V2_SIZE = struct.calcsize(HEADER_V2_FMT)
BOOT_CAP_BYTES = 100_663_296  # 96 MiB
ARM64_MAGIC_OFFSET = 56
ARM64_MAGIC = b"ARM\x64"
CPIO_TRAILER = b"TRAILER!!!"

UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG = (
    "androidboot.hardware=qcom",
    "androidboot.memcg=1",
    "androidboot.usbcontroller=a600000.dwc3",
    "androidboot.vbmeta.device_state=unlocked",
)
DEFAULT_CMDLINE_NO_BOOTCONFIG = " ".join(UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG)
DEFAULT_CMDLINE = (
    DEFAULT_CMDLINE_NO_BOOTCONFIG + " androidboot.sm8250_kernel=6.18 bootconfig"
)
DEFAULT_BOOTCONFIG = """\
kernel.firmware_class.path = "/vendor/firmware,/vendor/firmware_mnt/image,/odm/firmware"
kernel.log_buf_len = "4M"
kernel.audit = "0"
kernel.swiotlb = "2048"
kernel.loop.max_part = "7"
kernel.cgroup.memory = "nokmem,nosocket"
kernel.reboot = "panic_warm"
kernel.buildvariant = "user"
kernel.printk.devkmsg = "on"
kernel.panic = "5"
"""

VENDOR_DLKM_FSTAB_NAME = b"fstab.qcom"
REQUIRED_VENDOR_DLKM_BASE_FLAGS = frozenset({"wait", "logical", "first_stage_mount"})
FORBIDDEN_VENDOR_DLKM_FLAGS = frozenset({"formattable", "nofail", "latemount"})


def page_align(n: int, ps: int) -> int:
    return ((n + ps - 1) // ps) * ps


def pad_to(data: bytes, ps: int) -> bytes:
    rem = len(data) % ps
    return data + (bytes(ps - rem) if rem else b"")


def align4(n: int) -> int:
    return (n + 3) & ~3


def load_target_profiles() -> dict[str, Any]:
    data = json.loads(TARGET_PROFILES_PATH.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("targets"), dict):
        raise ValueError(f"malformed {TARGET_PROFILES_PATH}")
    return data["targets"]


def target_expected_slotselect(target: str) -> bool | None:
    targets = load_target_profiles()
    info = targets.get(target)
    if info is None:
        return None
    return bool(info.get("ab_slots"))


def validate_arm64_image(data: bytes) -> None:
    if len(data) < 64 or data[ARM64_MAGIC_OFFSET : ARM64_MAGIC_OFFSET + 4] != ARM64_MAGIC:
        raise ValueError("kernel Image lacks valid ARM64 header magic ('ARM\\x64' at offset 56)")


def compute_boot_id(
    *, kernel: bytes, ramdisk: bytes, second: bytes, recovery_dtbo: bytes, dtb: bytes
) -> bytes:
    sha = hashlib.sha1(usedforsecurity=False)
    for blob in (kernel, ramdisk, second, recovery_dtbo, dtb):
        sha.update(blob)
        sha.update(struct.pack("<I", len(blob)))
    return sha.digest().ljust(32, b"\x00")


def unpack_boot_v2(path_or_bytes: Path | bytes) -> dict[str, Any]:
    raw = path_or_bytes.read_bytes() if isinstance(path_or_bytes, Path) else path_or_bytes
    if len(raw) < HEADER_V2_SIZE or raw[:8] != BOOT_MAGIC:
        raise ValueError(f"not a valid Android boot image: {path_or_bytes if isinstance(path_or_bytes, Path) else '<bytes>'}")
    f = struct.unpack(HEADER_V2_FMT, raw[:HEADER_V2_SIZE])
    (
        _, ksize, kaddr, rsize, raddr, ssize, saddr, taddr, ps, h_ver, os_ver,
        name, cmd_main, boot_id, cmd_extra, rec_size, _, hdr_size, dtb_size, dtb_addr,
    ) = f
    if h_ver != 2:
        raise ValueError(f"expected Boot header v2, got v{h_ver}")
    if ps < HEADER_V2_SIZE or (ps & (ps - 1)):
        raise ValueError(f"invalid Boot v2 page_size={ps}")
    if hdr_size != HEADER_V2_SIZE:
        raise ValueError(f"unexpected Boot v2 header_size={hdr_size}")
    off = ps
    kernel = raw[off : off + ksize]
    off += page_align(ksize, ps)
    ramdisk = raw[off : off + rsize]
    off += page_align(rsize, ps)
    second = raw[off : off + ssize]
    off += page_align(ssize, ps)
    rec_dtbo = raw[off : off + rec_size]
    off += page_align(rec_size, ps)
    dtb = raw[off : off + dtb_size]
    if off + dtb_size > len(raw):
        raise ValueError("truncated Boot v2 image")
    cmdline = (
        cmd_main.split(b"\x00", 1)[0] + cmd_extra.split(b"\x00", 1)[0]
    ).decode("ascii", errors="replace").strip()
    expected_id = compute_boot_id(
        kernel=kernel, ramdisk=ramdisk, second=second, recovery_dtbo=rec_dtbo, dtb=dtb
    )
    return {
        "kaddr": kaddr,
        "raddr": raddr,
        "saddr": saddr,
        "taddr": taddr,
        "ps": ps,
        "os_ver": os_ver,
        "name": name,
        "dtb_addr": dtb_addr,
        "cmdline": cmdline,
        "boot_id": boot_id,
        "boot_id_valid": boot_id == expected_id,
        "kernel": kernel,
        "ramdisk": ramdisk,
        "second": second,
        "recovery_dtbo": rec_dtbo,
        "dtb": dtb,
    }


def decompress_ramdisk(rd: bytes) -> tuple[bytes, bytes]:
    """Return (cpio_bytes, trailing_footer_bytes)."""
    if rd[:2] != b"\x1f\x8b":
        raise ValueError("expected gzip-compressed ramdisk")
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    cpio = dec.decompress(rd)
    return cpio, dec.unused_data


def parse_cpio(blob: bytes) -> list[tuple[bytes, list[int], bytes]]:
    entries: list[tuple[bytes, list[int], bytes]] = []
    pos = 0
    total = len(blob)
    while pos + 110 <= total:
        magic = blob[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            raise ValueError(f"bad CPIO magic {magic!r} at {pos}")
        fields = [int(blob[pos + 6 + i * 8 : pos + 14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name_start = pos + 110
        name = blob[name_start : name_start + namesize - 1]
        data_start = align4(name_start + namesize)
        data = blob[data_start : data_start + filesize]
        pos = align4(data_start + filesize)
        if name == CPIO_TRAILER:
            break
        entries.append((name, fields, data))
    return entries


def build_cpio_record(name: bytes, fields: list[int], data: bytes) -> bytes:
    f = list(fields)
    f[6] = len(data)
    f[11] = len(name) + 1
    hdr = b"070701" + "".join(f"{v:08x}" for v in f).encode("ascii")
    rec = hdr + name + b"\x00"
    rec += b"\x00" * (-len(rec) % 4)
    rec += data
    rec += b"\x00" * (-len(rec) % 4)
    return rec


def serialize_cpio(entries: list[tuple[bytes, list[int], bytes]]) -> bytes:
    parts = [build_cpio_record(name, fields, data) for name, fields, data in entries]
    trailer_fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(CPIO_TRAILER) + 1, 0]
    parts.append(build_cpio_record(CPIO_TRAILER, trailer_fields, b""))
    raw = b"".join(parts)
    rem = len(raw) % 512
    if rem:
        raw += b"\x00" * (512 - rem)
    return raw


def _parse_fstab_active_lines(lines: list[str]) -> list[tuple[int, list[str]]]:
    active: list[tuple[int, list[str]]] = []
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if len(fields) >= 5:
            active.append((idx, fields))
    return active


def _extract_avb_flags(fs_mgr_flags: list[str]) -> list[str]:
    return [
        tok for tok in fs_mgr_flags
        if tok == "avb" or tok.startswith("avb=") or tok.startswith("avb_keys=")
    ]


def _infer_vendor_anchor_slotselect(active: list[tuple[int, list[str]]]) -> bool | None:
    vendor_rows = [
        fields for _idx, fields in active
        if fields[0] == "vendor" and fields[1] == "/vendor"
    ]
    if not vendor_rows:
        return None
    slot_flags = {
        "slotselect" in [tok for tok in fields[4].split(",") if tok]
        for fields in vendor_rows
    }
    if len(slot_flags) != 1:
        raise ValueError("ambiguous slotselect flag across /vendor fstab entries")
    return next(iter(slot_flags))


def has_valid_vendor_dlkm_fstab_entry(
    text: str,
    *,
    expected_slotselect: bool | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Validate whether an fstab contains one valid first-stage ext4 /vendor_dlkm entry."""
    lines = text.splitlines()
    active = _parse_fstab_active_lines(lines)
    matches = [
        (idx, fields)
        for idx, fields in active
        if fields[0] == "vendor_dlkm"
        or fields[0].startswith("vendor_dlkm_")
        or fields[1] == "/vendor_dlkm"
    ]
    if not matches:
        return False, None
    if len(matches) > 1:
        raise ValueError("fstab contains duplicate or conflicting /vendor_dlkm entries")

    idx, fields = matches[0]
    src, mnt, fstype, mnt_opts_raw, fs_flags_raw = fields[:5]
    if src != "vendor_dlkm":
        raise ValueError(f"vendor_dlkm fstab src must be 'vendor_dlkm' without slot suffix, got {src!r}")
    if mnt != "/vendor_dlkm":
        raise ValueError(f"vendor_dlkm fstab mount point must be '/vendor_dlkm', got {mnt!r}")
    if fstype != "ext4":
        raise ValueError(f"vendor_dlkm fstab filesystem must be 'ext4', got {fstype!r}")
    mnt_opts = [tok for tok in mnt_opts_raw.split(",") if tok]
    if "ro" not in mnt_opts:
        raise ValueError(f"vendor_dlkm fstab mount options must include 'ro', got {mnt_opts_raw!r}")
    fs_flags = [tok for tok in fs_flags_raw.split(",") if tok]
    fs_flag_set = set(fs_flags)
    missing = sorted(REQUIRED_VENDOR_DLKM_BASE_FLAGS - fs_flag_set)
    if missing:
        raise ValueError(f"vendor_dlkm fstab missing required fs_mgr flags: {missing}")
    forbidden = sorted(FORBIDDEN_VENDOR_DLKM_FLAGS & fs_flag_set)
    if forbidden:
        raise ValueError(f"vendor_dlkm fstab contains forbidden fs_mgr flags: {forbidden}")

    anchor_slotselect = _infer_vendor_anchor_slotselect(active)
    if expected_slotselect is not None:
        if anchor_slotselect is not None and anchor_slotselect != expected_slotselect:
            raise ValueError(
                f"fstab /vendor slotselect={anchor_slotselect} conflicts with expected slotselect={expected_slotselect}"
            )
        want_slotselect: bool | None = expected_slotselect
    else:
        want_slotselect = anchor_slotselect

    has_slotselect = "slotselect" in fs_flag_set
    if want_slotselect is True and not has_slotselect:
        raise ValueError("vendor_dlkm fstab missing required fs_mgr flag 'slotselect' for A/B layout")
    if want_slotselect is False and has_slotselect:
        raise ValueError("vendor_dlkm fstab must not include 'slotselect' for A-only layout")

    return True, {
        "line_number": idx + 1,
        "line": lines[idx].strip(),
        "fstype": fstype,
        "mnt_opts": mnt_opts,
        "fs_mgr_flags": fs_flags,
        "slotselect": has_slotselect,
        "avb_flags": _extract_avb_flags(fs_flags),
    }


def patch_first_stage_fstab_vendor_dlkm(
    text: str,
    *,
    avb_mode: str = "match-vendor",
    expected_slotselect: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Insert a first-stage ext4 /vendor_dlkm entry after /vendor and before /odm."""
    if avb_mode not in ("match-vendor", "none", "avb"):
        raise ValueError(f"unsupported vendor_dlkm avb_mode: {avb_mode!r}")

    newline = "\r\n" if "\r\n" in text else "\n"
    trailing_nl = text.endswith("\n")
    lines = text.splitlines()
    active = _parse_fstab_active_lines(lines)

    vendor_indices = [
        idx for idx, fields in active
        if fields[0] == "vendor" and fields[1] == "/vendor"
    ]
    if not vendor_indices:
        raise ValueError("fstab is missing a /vendor anchor entry")
    active_pos = {idx: pos for pos, (idx, _f) in enumerate(active)}
    vendor_positions = [active_pos[idx] for idx in vendor_indices]
    if vendor_positions != list(range(vendor_positions[0], vendor_positions[-1] + 1)):
        raise ValueError("fstab /vendor entries are not contiguous; refusing ambiguous anchor")

    odm_indices = [
        idx for idx, fields in active
        if fields[0] == "odm" and fields[1] == "/odm"
    ]
    if odm_indices and max(vendor_indices) >= min(odm_indices):
        raise ValueError("fstab /vendor anchor does not precede /odm")

    vendor_slotselect = _infer_vendor_anchor_slotselect(active)
    assert vendor_slotselect is not None
    if expected_slotselect is not None and vendor_slotselect != expected_slotselect:
        raise ValueError(
            f"fstab /vendor slotselect={vendor_slotselect} conflicts with target slotselect={expected_slotselect}"
        )

    vendor_avb_sets = {
        tuple(_extract_avb_flags(lines[idx].split()[4].split(",")))
        for idx in vendor_indices
    }
    if avb_mode == "match-vendor":
        if len(vendor_avb_sets) != 1:
            raise ValueError("ambiguous avb flags across /vendor fstab entries")
        avb_flags = list(next(iter(vendor_avb_sets)))
    elif avb_mode == "avb":
        avb_flags = ["avb"]
    else:
        avb_flags = []

    present, existing = has_valid_vendor_dlkm_fstab_entry(
        text, expected_slotselect=vendor_slotselect
    )
    if present:
        assert existing is not None
        if existing["avb_flags"] != avb_flags:
            raise ValueError(
                f"existing /vendor_dlkm fstab entry avb flags {existing['avb_flags']!r} "
                f"conflict with requested {avb_flags!r}"
            )
        existing_idx = existing["line_number"] - 1
        if existing_idx <= max(vendor_indices) or (odm_indices and existing_idx >= min(odm_indices)):
            raise ValueError("existing /vendor_dlkm fstab entry is not ordered after /vendor and before /odm")
        return text, {**existing, "changed": False, "already_present": True, "avb_mode": avb_mode}

    fs_mgr_tokens = ["wait", "logical", "first_stage_mount"]
    if vendor_slotselect:
        fs_mgr_tokens.append("slotselect")
    fs_mgr_tokens.extend(avb_flags)
    new_line = (
        f"{'vendor_dlkm':<56}"
        f"{'/vendor_dlkm':<23}"
        f"{'ext4':<8}"
        f"{'noatime,ro,errors=panic':<53}"
        f"{','.join(fs_mgr_tokens)}"
    )
    insert_at = max(vendor_indices) + 1
    updated = list(lines)
    updated.insert(insert_at, new_line)
    out_text = newline.join(updated) + (newline if trailing_nl else "")
    ok, verified = has_valid_vendor_dlkm_fstab_entry(
        out_text, expected_slotselect=vendor_slotselect
    )
    if not ok or verified is None:
        raise ValueError("patched fstab failed /vendor_dlkm readback validation")
    return out_text, {**verified, "changed": True, "already_present": False, "avb_mode": avb_mode}


def build_bootconfig_trailer(bootconfig: str) -> bytes:
    bc = bootconfig.encode("utf-8")
    if not bc.endswith(b"\n"):
        bc += b"\n"
    bc += b"\x00"
    pad = (-len(bc)) % 4
    bc_padded = bc + (b"\x00" * pad)
    csum = sum(bc_padded) & 0xFFFFFFFF
    return bc_padded + struct.pack("<II", len(bc_padded), csum) + b"#BOOTCONFIG\n"


def rebuild_ramdisk(
    stock_ramdisk: bytes,
    ksu_init: Path | None = None,
    ksu_ko: Path | None = None,
    bootconfig: str | None = None,
    *,
    vendor_dlkm_fstab: bool = False,
    vendor_dlkm_avb: str = "match-vendor",
    expected_slotselect: bool | None = None,
) -> bytes:
    cpio_in, _old_footer = decompress_ramdisk(stock_ramdisk)
    entries = parse_cpio(cpio_in)

    # Keep 6.18 ramdisk clean of stale kernel modules while retaining empty lib/modules dir.
    filtered: list[tuple[bytes, list[int], bytes]] = []
    has_lib = False
    has_lib_modules = False
    max_ino = 1
    fstab_found = False

    for name, fields, data in entries:
        max_ino = max(max_ino, fields[0])
        if name.startswith(b"lib/modules/"):
            continue
        if name == b"lib":
            has_lib = True
        elif name == b"lib/modules":
            has_lib_modules = True
        if vendor_dlkm_fstab and name == VENDOR_DLKM_FSTAB_NAME:
            fstab_found = True
            patched_text, _info = patch_first_stage_fstab_vendor_dlkm(
                data.decode("utf-8", errors="replace"),
                avb_mode=vendor_dlkm_avb,
                expected_slotselect=expected_slotselect,
            )
            data = patched_text.encode("utf-8")
        filtered.append((name, fields, data))

    if vendor_dlkm_fstab and not fstab_found:
        raise ValueError("stock ramdisk missing fstab.qcom required for --vendor-dlkm-fstab")

    def make_dir(dname: bytes, ino: int) -> tuple[bytes, list[int], bytes]:
        return (dname, [ino, stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 0, 0, 0, 0, len(dname) + 1, 0], b"")

    if not has_lib:
        max_ino += 1
        filtered.append(make_dir(b"lib", max_ino))
    if not has_lib_modules:
        max_ino += 1
        filtered.append(make_dir(b"lib/modules", max_ino))

    if ksu_init is not None and ksu_ko is not None:
        ksu_init_bytes = ksu_init.read_bytes()
        ksu_ko_bytes = ksu_ko.read_bytes()
        existing_names = {n for n, _f, _d in filtered}
        if b"init" not in existing_names:
            raise ValueError("ramdisk missing /init required for KSU LKM injection")
        if b"init.real" in existing_names:
            # Update existing KSU LKM in place while preserving /init.real
            updated: list[tuple[bytes, list[int], bytes]] = []
            for name, fields, data in filtered:
                if name in (b"init", b"kernelsu.ko"):
                    continue
                updated.append((name, fields, data))
            filtered = updated
        else:
            updated = []
            for name, fields, data in filtered:
                if name == b"init":
                    rf = list(fields)
                    rf[11] = len(b"init.real") + 1
                    updated.append((b"init.real", rf, data))
                else:
                    updated.append((name, fields, data))
            filtered = updated

        def make_exec(ename: bytes, payload: bytes, ino: int) -> tuple[bytes, list[int], bytes]:
            f = [ino, stat.S_IFREG | 0o755, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(ename) + 1, 0]
            return (ename, f, payload)

        max_ino += 1
        filtered.append(make_exec(b"init", ksu_init_bytes, max_ino))
        max_ino += 1
        filtered.append(make_exec(b"kernelsu.ko", ksu_ko_bytes, max_ino))

    rd_gz = gzip.compress(serialize_cpio(filtered), compresslevel=9, mtime=0)
    if bootconfig is not None:
        return rd_gz + build_bootconfig_trailer(bootconfig)
    return rd_gz


def pack_boot_v2(meta: dict[str, Any], kernel: bytes, ramdisk: bytes, cmdline: str) -> bytes:
    ps, dtb = meta["ps"], meta["dtb"]
    cmd_b = cmdline.encode("ascii")
    if len(cmd_b) > 1534:
        raise ValueError(f"cmdline too long for Boot v2 ({len(cmd_b)} > 1534)")
    z = b"\x00"
    cmd_main = cmd_b[:511].ljust(512, z)
    cmd_extra = cmd_b[511:1534].ljust(1024, z)
    digest = compute_boot_id(
        kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb
    )
    hdr = struct.pack(
        HEADER_V2_FMT, BOOT_MAGIC, len(kernel), meta["kaddr"], len(ramdisk),
        meta["raddr"], 0, meta["saddr"], meta["taddr"], ps, 2, meta["os_ver"],
        meta["name"], cmd_main, digest, cmd_extra, 0, 0, HEADER_V2_SIZE,
        len(dtb), meta["dtb_addr"],
    )
    return b"".join([pad_to(hdr, ps), pad_to(kernel, ps), pad_to(ramdisk, ps), pad_to(dtb, ps)])


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Pure-Python Boot v2 packer for SM8250 Linux 6.18.")
    p.add_argument("--target", required=True)
    p.add_argument("--stock-boot", required=True, type=Path)
    p.add_argument("--kernel-image", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--cmdline", default=None, help="Explicit Boot v2 cmdline override")
    p.add_argument(
        "--bootconfig-profile",
        choices=("none", "default"),
        default="none",
        help="none omits bootconfig token and #BOOTCONFIG ramdisk trailer (default); default emits legacy #BOOTCONFIG",
    )
    p.add_argument("--enforcing", choices=("yes", "no"), default="yes")
    p.add_argument(
        "--vendor-dlkm-fstab",
        action="store_true",
        help="Insert/verify first-stage ext4 /vendor_dlkm entry in ramdisk fstab.qcom",
    )
    p.add_argument(
        "--vendor-dlkm-avb",
        choices=("match-vendor", "none", "avb"),
        default="match-vendor",
        help="AVB flag policy for patched /vendor_dlkm fstab entry (default: match-vendor)",
    )
    p.add_argument("--ksu-init", type=Path)
    p.add_argument("--ksu-ko", type=Path)
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_arg_parser()
    args = p.parse_args(argv)
    if bool(args.ksu_init) != bool(args.ksu_ko):
        p.error("--ksu-init and --ksu-ko must be provided together")

    kernel_bytes = args.kernel_image.read_bytes()
    validate_arm64_image(kernel_bytes)
    meta = unpack_boot_v2(args.stock_boot)

    if args.cmdline is not None:
        cmdline = args.cmdline.strip()
        if args.bootconfig_profile == "none" and "bootconfig" in cmdline.split():
            p.error("--bootconfig-profile none cannot be combined with 'bootconfig' in --cmdline")
    elif args.bootconfig_profile == "none":
        toks = list(UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG)
        if b"androidboot.sm8250_kernel=6.18" not in kernel_bytes:
            toks.append("androidboot.sm8250_kernel=6.18")
        if args.enforcing != "yes":
            toks.append("androidboot.selinux=permissive")
        cmdline = " ".join(toks)
    else:
        cmdline = DEFAULT_CMDLINE

    bootconfig_text: str | None = None
    if args.bootconfig_profile == "default":
        bootconfig_text = DEFAULT_BOOTCONFIG
        if args.enforcing != "yes":
            bootconfig_text += 'androidboot.selinux = "permissive"\n'

    expected_slotselect = target_expected_slotselect(args.target)
    ramdisk = rebuild_ramdisk(
        meta["ramdisk"],
        ksu_init=args.ksu_init,
        ksu_ko=args.ksu_ko,
        bootconfig=bootconfig_text,
        vendor_dlkm_fstab=args.vendor_dlkm_fstab,
        vendor_dlkm_avb=args.vendor_dlkm_avb,
        expected_slotselect=expected_slotselect,
    )
    out_img = pack_boot_v2(meta, kernel_bytes, ramdisk, cmdline)
    if len(out_img) > BOOT_CAP_BYTES:
        raise ValueError(f"packed Boot v2 exceeds 96 MiB cap: {len(out_img)} B")

    # Readback self-verification gate
    rb = unpack_boot_v2(out_img)
    if not rb["boot_id_valid"]:
        raise ValueError("packed Boot v2 failed boot_id readback verification")
    rb_cpio, rb_footer = decompress_ramdisk(rb["ramdisk"])
    if args.bootconfig_profile == "none":
        if "bootconfig" in rb["cmdline"].split() or rb_footer:
            raise ValueError("bootconfig-free Boot v2 unexpectedly retained bootconfig token or footer")
    else:
        if "bootconfig" not in rb["cmdline"].split() or not rb_footer.endswith(b"#BOOTCONFIG\n"):
            raise ValueError("default Boot v2 missing bootconfig token or #BOOTCONFIG footer")
    rb_entries = parse_cpio(rb_cpio)
    rb_names = {n for n, _f, _d in rb_entries}
    if any(n.startswith(b"lib/modules/") and n.endswith(b".ko") for n in rb_names):
        raise ValueError("packed 6.18 ramdisk unexpectedly contains .ko modules")
    if args.vendor_dlkm_fstab:
        fstab_raw = next((d for n, _f, d in rb_entries if n == VENDOR_DLKM_FSTAB_NAME), None)
        if fstab_raw is None:
            raise ValueError("readback ramdisk missing fstab.qcom")
        ok_fs, _ = has_valid_vendor_dlkm_fstab_entry(
            fstab_raw.decode("utf-8", errors="replace"),
            expected_slotselect=expected_slotselect,
        )
        if not ok_fs:
            raise ValueError("readback ramdisk fstab.qcom failed /vendor_dlkm verification")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(out_img)
    print(
        f"Packed Boot v2 ({args.target}, bootconfig={args.bootconfig_profile}, "
        f"vendor_dlkm_fstab={args.vendor_dlkm_fstab}): "
        f"{args.out} ({len(out_img)} B, sha256={hashlib.sha256(out_img).hexdigest()})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
