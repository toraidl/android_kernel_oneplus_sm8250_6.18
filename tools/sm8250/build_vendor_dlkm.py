#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a deterministic journal-free ext4 vendor_dlkm image for SM8250 Linux 6.18.

Stages stripped 6.18 .ko modules + modules.{alias,dep,load,options,softdep}
under /vendor_dlkm/lib/modules/6.18 with Android fs_config and SELinux
u:object_r:vendor_file:s0 xattrs using mke2fs + e2fsdroid.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from export_kernel_bundle import (  # noqa: E402
    DEFAULT_618_MODULES,
    MODULE_SUBDIR,
    SERIES,
    _compute_modules_metadata,
    _find_llvm_strip,
    _load_symvers,
    _parse_elf64_ko,
    _strip_debug_bytes,
    sha256_file,
)

DEFAULT_VENDOR_DLKM_SIZE_BYTES = 100_663_296  # 96 MiB (matches ColorOS vendor_dlkm split)
FAKE_TIMESTAMP = "1648635685"
_FC_META_RE = re.compile(r"([.+*?^$()\[\]{}|\\])")

_ISOLATED_MKE2FS_CONF = """[defaults]
\tbase_features = sparse_super,large_file,filetype,dir_index,ext_attr
\tdefault_mntopts = acl,user_xattr
\tenable_periodic_fsck = 0
\tblocksize = 4096
\tinode_size = 256
\tinode_ratio = 16384

[fs_types]
\text4 = {
\t\tfeatures = extent,huge_file,flex_bg,dir_nlink,extra_isize
\t\tinode_size = 256
\t}
\tsmall = {
\t\tinode_ratio = 16384
\t}
"""


class VendorDlkmBuildError(RuntimeError):
    """Raised when 6.18 vendor_dlkm staging or ext4 packing fails."""


def _escape_fc_rel(rel: str) -> str:
    if not rel:
        return "/vendor_dlkm"
    return "/vendor_dlkm/" + _FC_META_RE.sub(r"\\\1", rel)


def _find_host_tool(name: str, explicit: Path | None = None) -> Path:
    if explicit is not None:
        p = explicit.resolve()
        if not p.is_file() or not os.access(p, os.X_OK):
            raise VendorDlkmBuildError(f"{name} is not executable: {p}")
        return p
    env_val = os.environ.get(name.upper(), "").strip()
    if env_val:
        p = Path(env_val).resolve()
        if p.is_file() and os.access(p, os.X_OK):
            return p
    found = shutil.which(name)
    if found:
        return Path(found)
    for extra in ("/sbin", "/usr/sbin"):
        cand = Path(extra) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise VendorDlkmBuildError(f"required host tool '{name}' not found in PATH")


def _discover_module_list(
    modules_dir: Path,
    explicit_modules: list[str],
    all_modules: bool,
) -> list[Path]:
    if explicit_modules:
        out: list[Path] = []
        for raw in explicit_modules:
            kfile = raw if raw.endswith(".ko") else f"{raw}.ko"
            p = Path(kfile) if Path(kfile).is_absolute() else (modules_dir / kfile)
            out.append(p)
        return out
    if all_modules:
        load_txt = modules_dir / "modules.load"
        if load_txt.is_file():
            ordered = [
                modules_dir / ln.strip()
                for ln in load_txt.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if ordered:
                return ordered
        found = sorted(p for p in modules_dir.glob("*.ko") if p.is_file() and not p.is_symlink())
        if not found:
            raise VendorDlkmBuildError(f"no .ko modules found in {modules_dir}")
        return found
    return [modules_dir / m for m in DEFAULT_618_MODULES]


def build_vendor_dlkm_image(
    *,
    modules: list[Path],
    out_img: Path,
    kernel_release: str,
    symvers_path: Path | None = None,
    size_bytes: int = DEFAULT_VENDOR_DLKM_SIZE_BYTES,
    strip_debug: bool = True,
    llvm_strip: str | None = None,
    mke2fs: Path | None = None,
    e2fsdroid: Path | None = None,
    verify_fsck: bool = True,
) -> dict[str, Any]:
    if not kernel_release.startswith(f"{SERIES}."):
        raise VendorDlkmBuildError(f"kernel_release must start with '{SERIES}.', got {kernel_release!r}")
    if size_bytes <= 0 or size_bytes % 4096 != 0:
        raise VendorDlkmBuildError(f"size_bytes must be a positive 4096-byte multiple, got {size_bytes}")
    if not modules:
        raise VendorDlkmBuildError("at least one 6.18 .ko module is required")

    mke2fs_bin = _find_host_tool("mke2fs", mke2fs)
    e2fsdroid_bin = _find_host_tool("e2fsdroid", e2fsdroid)
    strip_bin = _find_llvm_strip(llvm_strip) if strip_debug else None

    sym_providers: set[str] = set()
    if symvers_path is not None:
        sym_providers.update(_load_symvers(symvers_path))

    want_vermagic = f"{kernel_release} "
    ko_bytes_map: dict[str, bytes] = {}
    ko_elfs: dict[str, dict[str, Any]] = {}
    ordered_kos: list[str] = []

    for src_ko in modules:
        if src_ko.is_symlink() or not src_ko.is_file():
            raise VendorDlkmBuildError(f"6.18 module missing or symlink: {src_ko}")
        if src_ko.name in ko_elfs:
            continue
        blob = src_ko.read_bytes()
        info = _parse_elf64_ko(blob)
        if not info["has_symtab"]:
            raise VendorDlkmBuildError(f"module missing symtab: {src_ko}")
        if info["debug_sections"] and strip_debug:
            if not strip_bin:
                raise VendorDlkmBuildError(f"llvm-strip required to strip debug sections from {src_ko.name}")
            blob = _strip_debug_bytes(strip_bin, blob, src_ko.name)
            info = _parse_elf64_ko(blob)
        if not info["vermagic"].startswith(want_vermagic):
            raise VendorDlkmBuildError(
                f"vermagic mismatch for {src_ko.name}: got {info['vermagic']!r}, expected prefix {want_vermagic!r}"
            )
        ko_bytes_map[src_ko.name] = blob
        ko_elfs[src_ko.name] = info
        ordered_kos.append(src_ko.name)
        sym_providers.update(info["exported_names"])

    if symvers_path is not None:
        missing_syms: list[str] = []
        for kname, info in sorted(ko_elfs.items()):
            for sym in sorted(info["undef_globals"]):
                if sym not in sym_providers:
                    missing_syms.append(f"{kname}:{sym}")
        if missing_syms:
            raise VendorDlkmBuildError(f"unresolved symbols in 6.18 modules: {missing_syms[:8]}")

    meta_files = _compute_modules_metadata(ko_elfs, ordered_kos)

    out_img.parent.mkdir(parents=True, exist_ok=True)
    tmp_img = out_img.parent / f".{out_img.name}.tmp.{os.getpid()}"
    tmp_img.unlink(missing_ok=True)

    try:
        with tempfile.TemporaryDirectory(prefix="sm8250-618-vdlkm-") as td:
            tp = Path(td)
            stage_root = tp / "vendor_dlkm"
            mod_dir = stage_root / MODULE_SUBDIR
            mod_dir.mkdir(parents=True)

            staged_rels: list[str] = []
            for kname in ordered_kos:
                dst = mod_dir / kname
                dst.write_bytes(ko_bytes_map[kname])
                os.chmod(dst, 0o644)
                staged_rels.append(f"{MODULE_SUBDIR}/{kname}")
            for mname, mdata in sorted(meta_files.items()):
                dst = mod_dir / mname
                dst.write_bytes(mdata)
                os.chmod(dst, 0o644)
                staged_rels.append(f"{MODULE_SUBDIR}/{mname}")

            fs_cfg_lines = [
                "/ 0 0 0755",
                "lost+found 0 0 0700",
                "vendor_dlkm 0 0 0755",
                "vendor_dlkm/lost+found 0 0 0700",
                "vendor_dlkm/lib 0 0 0755",
                "vendor_dlkm/lib/modules 0 0 0755",
                f"vendor_dlkm/{MODULE_SUBDIR} 0 0 0755",
            ]
            fc_lines = [
                "/ u:object_r:vendor_file:s0",
                r"/lost\+found u:object_r:vendor_file:s0",
                "/vendor_dlkm u:object_r:vendor_file:s0",
                r"/vendor_dlkm/lost\+found u:object_r:vendor_file:s0",
                "/vendor_dlkm/lib u:object_r:vendor_file:s0",
                "/vendor_dlkm/lib/modules u:object_r:vendor_file:s0",
                f"{_escape_fc_rel(MODULE_SUBDIR)} u:object_r:vendor_file:s0",
            ]
            for rel in sorted(staged_rels):
                fs_cfg_lines.append(f"vendor_dlkm/{rel} 0 0 0644")
                fc_lines.append(f"{_escape_fc_rel(rel)} u:object_r:vendor_file:s0")

            fs_cfg = tp / "vendor_dlkm_fs_config"
            fc_cfg = tp / "vendor_dlkm_file_contexts"
            mke2fs_conf = tp / "mke2fs.conf"
            fs_cfg.write_text("\n".join(fs_cfg_lines) + "\n", encoding="utf-8")
            fc_cfg.write_text("\n".join(fc_lines) + "\n", encoding="utf-8")
            mke2fs_conf.write_text(_ISOLATED_MKE2FS_CONF, encoding="utf-8")

            blocks = size_bytes // 4096
            fs_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, "android.ext4.vendor_dlkm"))
            env = {
                **os.environ,
                "MKE2FS_CONFIG": str(mke2fs_conf),
                "E2FSPROGS_FAKE_TIME": FAKE_TIMESTAMP,
            }
            subprocess.run(
                [
                    str(mke2fs_bin),
                    "-O", "^has_journal",
                    "-L", "vendor_dlkm",
                    "-U", fs_uuid,
                    "-m", "0",
                    "-b", "4096",
                    "-t", "ext4",
                    "-F",
                    str(tmp_img),
                    str(blocks),
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    str(e2fsdroid_bin),
                    "-e",
                    "-T", FAKE_TIMESTAMP,
                    "-C", str(fs_cfg),
                    "-S", str(fc_cfg),
                    "-f", str(stage_root),
                    "-a", "/vendor_dlkm",
                    str(tmp_img),
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )

        if verify_fsck:
            e2fsck = shutil.which("e2fsck") or next(
                (p for p in ("/sbin/e2fsck", "/usr/sbin/e2fsck") if os.path.isfile(p) and os.access(p, os.X_OK)),
                None,
            )
            if e2fsck:
                proc = subprocess.run([e2fsck, "-fn", str(tmp_img)], capture_output=True, text=True)
                if proc.returncode != 0:
                    raise VendorDlkmBuildError(
                        f"e2fsck failed on generated vendor_dlkm image: {proc.stderr.strip() or proc.stdout.strip()}"
                    )

        if tmp_img.stat().st_size != size_bytes:
            raise VendorDlkmBuildError(
                f"generated vendor_dlkm size mismatch: got {tmp_img.stat().st_size}, expected {size_bytes}"
            )
        os.replace(tmp_img, out_img)
    except Exception:
        tmp_img.unlink(missing_ok=True)
        raise

    return {
        "path": str(out_img),
        "size_bytes": size_bytes,
        "sha256": sha256_file(out_img),
        "kernel_release": kernel_release,
        "ko_count": len(ordered_kos),
        "modules": ordered_kos,
        "symvers_checked": symvers_path is not None,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Build ext4 vendor_dlkm image for SM8250 Linux 6.18.")
    p.add_argument("--kdir", type=Path, default=REPO_ROOT / "out/core", help="Core build output dir")
    p.add_argument("--kernel-release", type=str, default="", help="Override kernel.release string")
    p.add_argument("--modules-dir", type=Path, required=True, help="Directory containing built 6.18 .ko files")
    p.add_argument("--module", action="append", default=[], help="Explicit .ko filename or path (repeatable)")
    p.add_argument("--all-modules", action="store_true", help="Include all .ko files in --modules-dir")
    p.add_argument("--symvers", type=Path, help="Path to vmlinux.symvers (default: <kdir>/vmlinux.symvers)")
    p.add_argument("--no-symvers", action="store_true", help="Skip unresolved symbol closure check")
    p.add_argument("--size-bytes", type=int, default=DEFAULT_VENDOR_DLKM_SIZE_BYTES)
    p.add_argument("--llvm-strip", type=str, default=None)
    p.add_argument("--no-strip-debug", dest="strip_debug", action="store_false", default=True)
    p.add_argument("--mke2fs", type=Path, default=None)
    p.add_argument("--e2fsdroid", type=Path, default=None)
    p.add_argument("--out", type=Path, required=True, help="Output vendor_dlkm ext4 image path")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    krel = args.kernel_release
    if not krel and (args.kdir / "include/config/kernel.release").is_file():
        krel = (args.kdir / "include/config/kernel.release").read_text(encoding="utf-8").strip()
    if not krel:
        raise VendorDlkmBuildError("cannot determine kernel_release (pass --kernel-release or valid --kdir)")

    symvers: Path | None = None
    if not args.no_symvers:
        cand = args.symvers if args.symvers else (args.kdir / "vmlinux.symvers")
        if not cand.is_file():
            raise VendorDlkmBuildError(f"vmlinux.symvers not found: {cand} (pass --symvers or --no-symvers)")
        symvers = cand

    mods = _discover_module_list(args.modules_dir, args.module, args.all_modules)
    report = build_vendor_dlkm_image(
        modules=mods,
        out_img=args.out,
        kernel_release=krel,
        symvers_path=symvers,
        size_bytes=args.size_bytes,
        strip_debug=args.strip_debug,
        llvm_strip=args.llvm_strip,
        mke2fs=args.mke2fs,
        e2fsdroid=args.e2fsdroid,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (VendorDlkmBuildError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
