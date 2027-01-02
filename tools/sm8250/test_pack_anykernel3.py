#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host-only unit tests for 6.18 bootconfig-free Boot v2, bundles, vendor_dlkm, and AnyKernel3."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_vendor_dlkm as bvd  # noqa: E402
import export_kernel_bundle as ekb  # noqa: E402
import pack_anykernel3 as ak3  # noqa: E402
import pack_boot as pb  # noqa: E402

SAMPLE_FSTAB_AB = """\
# Android fstab
system    /system    erofs   ro   wait,slotselect,avb=vbmeta_system,logical,first_stage_mount
vendor    /vendor    erofs   ro   wait,slotselect,avb,logical,first_stage_mount
odm       /odm       erofs   ro   wait,slotselect,avb,logical,first_stage_mount
"""

SAMPLE_FSTAB_AONLY = """\
# Android fstab (A-only)
system    /system    erofs   ro   wait,avb=vbmeta_system,logical,first_stage_mount
vendor    /vendor    erofs   ro   wait,avb,logical,first_stage_mount
odm       /odm       erofs   ro   wait,avb,logical,first_stage_mount
"""

KREL = "6.18.68-android17-0-sm8250+"


def make_synthetic_arm64_image(
    release: str = KREL,
    *,
    include_cmdline: bool = True,
) -> bytes:
    buf = bytearray(4096)
    buf[56:60] = b"ARM\x64"
    banner = f"Linux version {release} (clang) #1 SMP PREEMPT\x00".encode("ascii")
    buf[128 : 128 + len(banner)] = banner
    if include_cmdline:
        cmd = (
            b"console=ttynull androidboot.vbmeta.device_state=unlocked "
            b"androidboot.sm8250_kernel=6.18 "
            b"firmware_class.path=/vendor/firmware,/vendor/firmware_mnt/image,/odm/firmware\x00"
        )
        buf[512 : 512 + len(cmd)] = cmd
    return bytes(buf)


def make_synthetic_elf64_aarch64_exec(tag: bytes = b"KSUINIT") -> bytes:
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 2, 183, 1)  # ET_EXEC, EM_AARCH64
    return bytes(ehdr) + tag


def make_synthetic_elf64_ko(
    *,
    vermagic: str = f"{KREL} SMP preempt mod_unload aarch64",
    undef_syms: tuple[str, ...] = ("_printk",),
    exported_syms: tuple[str, ...] = (),
    depends: str = "",
    include_debug: bool = False,
) -> bytes:
    """Construct a minimal valid ELF64 relocatable .ko parsed by export_kernel_bundle._parse_elf64_ko."""
    modinfo_parts = [f"vermagic={vermagic}".encode("ascii")]
    if depends:
        modinfo_parts.append(f"depends={depends}".encode("ascii"))
    modinfo_data = b"\x00".join(modinfo_parts) + b"\x00"

    strtab = bytearray(b"\x00")
    syms: list[tuple[int, int, int, int, int, int]] = [(0, 0, 0, 0, 0, 0)]

    def add_str(s: str) -> int:
        off = len(strtab)
        strtab.extend(s.encode("ascii") + b"\x00")
        return off

    for sym in undef_syms:
        syms.append((add_str(sym), (1 << 4) | 0, 0, 0, 0, 0))  # STB_GLOBAL, SHN_UNDEF
    for sym in exported_syms:
        syms.append((add_str(f"__ksymtab_{sym}"), (1 << 4) | 1, 0, 1, 0, 0))

    symtab_data = b"".join(struct.pack("<IBBHQQ", *s) for s in syms)

    sec_specs: list[tuple[str, int, bytes, int, int]] = [
        ("", 0, b"", 0, 0),
        (".modinfo", 1, modinfo_data, 0, 0),
        (".strtab", 3, bytes(strtab), 0, 0),
        (".symtab", 2, symtab_data, 2, 24),
    ]
    if include_debug:
        sec_specs.append((".debug_info", 1, b"\x00" * 16, 0, 0))
    shstr_idx = len(sec_specs)

    shstr = bytearray(b"\x00")
    name_offs: list[int] = []
    for sname, _stype, _sdata, _link, _entsz in sec_specs:
        if not sname:
            name_offs.append(0)
        else:
            name_offs.append(len(shstr))
            shstr.extend(sname.encode("ascii") + b"\x00")
    shstr_name_off = len(shstr)
    shstr.extend(b".shstrtab\x00")
    sec_specs.append((".shstrtab", 3, bytes(shstr), 0, 0))
    name_offs.append(shstr_name_off)

    body = bytearray(64)
    offsets: list[int] = []
    for _sname, _stype, sdata, _link, _entsz in sec_specs:
        while len(body) % 8:
            body.append(0)
        offsets.append(len(body))
        body.extend(sdata)
    while len(body) % 8:
        body.append(0)
    shoff = len(body)

    shdrs = bytearray()
    for idx, (_sname, stype, sdata, link, entsz) in enumerate(sec_specs):
        shdrs.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                name_offs[idx],
                stype,
                0,
                0,
                offsets[idx] if stype != 0 else 0,
                len(sdata),
                link,
                0,
                8,
                entsz,
            )
        )

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2
    ehdr[5] = 1
    ehdr[6] = 1
    struct.pack_into("<HHI", ehdr, 16, 1, 183, 1)  # ET_REL, EM_AARCH64
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 52, 64, 0, 0)
    struct.pack_into("<HHH", ehdr, 58, 64, len(sec_specs), shstr_idx)
    body[0:64] = ehdr
    body.extend(shdrs)
    return bytes(body)


def make_synthetic_ext4(size_bytes: int = 16384) -> bytes:
    buf = bytearray(size_bytes)
    struct.pack_into("<H", buf, 1024 + 56, 0xEF53)
    return bytes(buf)


def make_synthetic_boot_v2(
    *,
    kernel: bytes,
    fstab_text: str = SAMPLE_FSTAB_AB,
    cmdline: str = pb.DEFAULT_CMDLINE,
    bootconfig: str | None = pb.DEFAULT_BOOTCONFIG,
    init_bytes: bytes = b"#!/system/bin/init-real\n",
    dtb: bytes = b"\xd0\x0d\xfe\xed" + b"\x00" * 60,
) -> bytes:
    entries = [
        (b"init", [1, stat.S_IFREG | 0o755, 0, 0, 1, 0, len(init_bytes), 0, 0, 0, 0, 5, 0], init_bytes),
        (
            b"fstab.qcom",
            [2, stat.S_IFREG | 0o644, 0, 0, 1, 0, len(fstab_text), 0, 0, 0, 0, 11, 0],
            fstab_text.encode("utf-8"),
        ),
        (b"lib", [3, stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 0, 0, 0, 0, 4, 0], b""),
        (b"lib/modules", [4, stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 0, 0, 0, 0, 12, 0], b""),
    ]
    rd = gzip.compress(pb.serialize_cpio(entries), compresslevel=6, mtime=0)
    if bootconfig is not None:
        rd += pb.build_bootconfig_trailer(bootconfig)
    meta = {
        "kaddr": 0x00008000,
        "raddr": 0x01000000,
        "saddr": 0x00F00000,
        "taddr": 0x00000100,
        "ps": 4096,
        "os_ver": 0,
        "name": b"\x00" * 16,
        "dtb_addr": 0x01F00000,
        "dtb": dtb,
    }
    return pb.pack_boot_v2(meta, kernel, rd, cmdline)


def make_fake_ak3_template(root: Path) -> Path:
    tpl = root / "ak3-template"
    for rel in ak3.REQUIRED_TEMPLATE_FILES:
        dst = tpl / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(b"#!/bin/sh\n# stub\n")
        dst.chmod(0o755)
    (tpl / "LICENSE").write_text("GPL-3.0\n", encoding="utf-8")
    return tpl


class TestSm8250618AnyKernel3AndBundle(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="test-618-ak3-")
        self.root = Path(self._td.name)
        self.tpl = make_fake_ak3_template(self.root)
        self.img = self.root / "Image"
        self.img.write_bytes(make_synthetic_arm64_image())
        self.symvers = self.root / "vmlinux.symvers"
        self.symvers.write_text("0x12345678\t_printk\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
        self.vdlkm = self.root / "vendor_dlkm-6.18.img"
        self.vdlkm.write_bytes(make_synthetic_ext4())
        self.ksu_dir = self.root / "ksu-lkm"
        self.ksu_dir.mkdir()
        (self.ksu_dir / "ksuinit").write_bytes(make_synthetic_elf64_aarch64_exec())
        (self.ksu_dir / "kernelsu.ko").write_bytes(make_synthetic_elf64_ko())

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_pack_boot_nobootconfig_and_vendor_dlkm_fstab_ab_and_aonly(self) -> None:
        for board, fstab_src, expect_slot in (
            ("kebab", SAMPLE_FSTAB_AB, True),
            ("findx3", SAMPLE_FSTAB_AONLY, False),
            ("rivena", SAMPLE_FSTAB_AB, True),
        ):
            stock = self.root / f"stock-{board}.img"
            stock.write_bytes(
                make_synthetic_boot_v2(kernel=self.img.read_bytes(), fstab_text=fstab_src)
            )
            out_noksu = self.root / f"boot-{board}-noksu.img"
            out_ksu = self.root / f"boot-{board}-ksu.img"

            rc = pb.main([
                "--target", board,
                "--stock-boot", str(stock),
                "--kernel-image", str(self.img),
                "--bootconfig-profile", "none",
                "--vendor-dlkm-fstab",
                "--vendor-dlkm-avb", "none",
                "--out", str(out_noksu),
            ])
            self.assertEqual(rc, 0)
            info, warns = ekb._inspect_boot_image(
                out_noksu, "noksu", expected_slotselect=expect_slot
            )
            self.assertFalse(info["bootconfig_required"])
            self.assertTrue(info["vendor_dlkm_fstab"])
            self.assertEqual(info["ksu_mode"], "none")
            self.assertEqual(warns, [])

            rc = pb.main([
                "--target", board,
                "--stock-boot", str(stock),
                "--kernel-image", str(self.img),
                "--bootconfig-profile", "none",
                "--vendor-dlkm-fstab",
                "--vendor-dlkm-avb", "none",
                "--ksu-init", str(self.ksu_dir / "ksuinit"),
                "--ksu-ko", str(self.ksu_dir / "kernelsu.ko"),
                "--out", str(out_ksu),
            ])
            self.assertEqual(rc, 0)
            info_k, warns_k = ekb._inspect_boot_image(
                out_ksu, "ksu", expected_slotselect=expect_slot
            )
            self.assertFalse(info_k["bootconfig_required"])
            self.assertTrue(info_k["vendor_dlkm_fstab"])
            self.assertEqual(info_k["ksu_mode"], "lkm")
            self.assertEqual(warns_k, [])

    def test_export_bundle_bootconfig_free_and_vendor_dlkm_fstab(self) -> None:
        stock = self.root / "stock-kebab.img"
        stock.write_bytes(make_synthetic_boot_v2(kernel=self.img.read_bytes(), fstab_text=SAMPLE_FSTAB_AB))
        boot_noksu = self.root / "boot_noksu.img"
        boot_ksu = self.root / "boot_ksu.img"
        pb.main([
            "--target", "kebab",
            "--stock-boot", str(stock),
            "--kernel-image", str(self.img),
            "--bootconfig-profile", "none",
            "--vendor-dlkm-fstab",
            "--vendor-dlkm-avb", "none",
            "--out", str(boot_noksu),
        ])
        pb.main([
            "--target", "kebab",
            "--stock-boot", str(stock),
            "--kernel-image", str(self.img),
            "--bootconfig-profile", "none",
            "--vendor-dlkm-fstab",
            "--vendor-dlkm-avb", "none",
            "--ksu-init", str(self.ksu_dir / "ksuinit"),
            "--ksu-ko", str(self.ksu_dir / "kernelsu.ko"),
            "--out", str(boot_ksu),
        ])
        mods_dir = self.root / "mods"
        mods_dir.mkdir()
        for m in ekb.DEFAULT_618_MODULES:
            (mods_dir / m).write_bytes(make_synthetic_elf64_ko())
        out_dir = self.root / "bundles"
        rc = ekb.main([
            "--board", "kebab",
            "--bundle-id", "sm8250-kebab-6.18-test00001",
            "--kernel-release", KREL,
            "--commit", "0" * 40,
            "--modules-dir", str(mods_dir),
            "--symvers", str(self.symvers),
            "--boot-noksu", str(boot_noksu),
            "--boot-ksu", str(boot_ksu),
            "--out-dir", str(out_dir),
            "--force",
        ])
        self.assertEqual(rc, 0)
        bdir = out_dir / "sm8250-kebab-6.18-test00001"
        manifest = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["boots"]["noksu"]["bootconfig_required"])
        self.assertTrue(manifest["boots"]["noksu"]["vendor_dlkm_fstab"])
        self.assertFalse(manifest["boots"]["ksu"]["bootconfig_required"])
        self.assertTrue(manifest["boots"]["ksu"]["vendor_dlkm_fstab"])

        # Tampering bootconfig_required in manifest must fail verify_bundle
        manifest["boots"]["ksu"]["bootconfig_required"] = True
        (bdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(ekb.BundleError, "bootconfig_required mismatch"):
            ekb.verify_bundle(bdir, expected_device="OnePlus8T")

    def test_pack_anykernel3_with_ksu_lkm_and_all_ready_boards(self) -> None:
        out_zip = self.root / "AnyKernel3-6.18-test.zip"
        rep = ak3.pack_anykernel3(
            ak3_template=self.tpl,
            kernel_image=self.img,
            vendor_dlkm=self.vdlkm,
            out_zip=out_zip,
            ksu_lkm_dir=self.ksu_dir,
            vmlinux_symvers=self.symvers,
            commit_tag="deadbeef1",
        )
        self.assertTrue(rep["ksu_lkm"]["enabled"])
        self.assertTrue(rep["ksu_lkm"]["abi_verified"])
        self.assertEqual(set(rep["boards"].keys()), {"kebab", "findx3", "rivena"})

        vrep = ak3.verify_anykernel3_zip(
            out_zip,
            vmlinux_symvers=self.symvers,
            expect_ksu_lkm=True,
        )
        self.assertTrue(vrep["ok"])
        self.assertTrue(vrep["ksu_lkm_bundled"])

        with zipfile.ZipFile(out_zip) as zf:
            ak_sh = zf.read("anykernel.sh").decode("utf-8")
            self.assertIn("19805)", ak_sh)
            self.assertIn("20061)", ak_sh)
            self.assertIn("21615)", ak_sh)
            self.assertIn('sm8250_strip_cmdline_token "bootconfig"', ak_sh)
            self.assertIn('sm8250_strip_cmdline_token "androidboot.sm8250_kernel=6.18"', ak_sh)
            self.assertIn(ak3.KSUINIT_ZIP_PATH, zf.namelist())
            self.assertIn(ak3.KSU_KO_ZIP_PATH, zf.namelist())

    def test_pack_anykernel3_rejects_bad_ksu_vermagic_or_missing_sym(self) -> None:
        bad_ver_dir = self.root / "ksu-bad-ver"
        bad_ver_dir.mkdir()
        (bad_ver_dir / "ksuinit").write_bytes(make_synthetic_elf64_aarch64_exec())
        (bad_ver_dir / "kernelsu.ko").write_bytes(
            make_synthetic_elf64_ko(vermagic="5.15.197-o SMP preempt mod_unload aarch64")
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "vermagic mismatch"):
            ak3.pack_anykernel3(
                ak3_template=self.tpl,
                kernel_image=self.img,
                vendor_dlkm=self.vdlkm,
                out_zip=self.root / "bad1.zip",
                ksu_lkm_dir=bad_ver_dir,
                vmlinux_symvers=self.symvers,
            )

        bad_sym_dir = self.root / "ksu-bad-sym"
        bad_sym_dir.mkdir()
        (bad_sym_dir / "ksuinit").write_bytes(make_synthetic_elf64_aarch64_exec())
        (bad_sym_dir / "kernelsu.ko").write_bytes(
            make_synthetic_elf64_ko(undef_syms=("nonexistent_kernel_sym",))
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "unresolved symbols"):
            ak3.pack_anykernel3(
                ak3_template=self.tpl,
                kernel_image=self.img,
                vendor_dlkm=self.vdlkm,
                out_zip=self.root / "bad2.zip",
                ksu_lkm_dir=bad_sym_dir,
                vmlinux_symvers=self.symvers,
            )

    def test_pack_anykernel3_no_ksu_opt_out_and_tamper_detection(self) -> None:
        out_zip = self.root / "AnyKernel3-6.18-noksu.zip"
        rep = ak3.pack_anykernel3(
            ak3_template=self.tpl,
            kernel_image=self.img,
            vendor_dlkm=self.vdlkm,
            out_zip=out_zip,
            ksu_lkm_dir=None,
        )
        self.assertFalse(rep["ksu_lkm"]["enabled"])
        vrep = ak3.verify_anykernel3_zip(out_zip, expect_ksu_lkm=False)
        self.assertFalse(vrep["ksu_lkm_bundled"])

        # Tamper vendor_dlkm payload and verify checksum failure
        tampered = self.root / "tampered.zip"
        with zipfile.ZipFile(out_zip, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == ak3.VDLKM_ZIP_PATH:
                    data = gzip.compress(make_synthetic_ext4(20480), compresslevel=6, mtime=0)
                zout.writestr(item, data)
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "VDLKM_GZ_SHA mismatch"):
            ak3.verify_anykernel3_zip(tampered, expect_ksu_lkm=False)

    def test_magiskboot_roundtrip_if_available(self) -> None:
        mb_candidates = [
            os.environ.get("MAGISKBOOT"),
            shutil.which("magiskboot"),
        ]
        magiskboot = next((Path(p) for p in mb_candidates if p and Path(p).is_file()), None)
        if magiskboot is None:
            self.skipTest("host magiskboot binary not available")

        out_zip = self.root / "AnyKernel3-6.18-mb.zip"
        ak3.pack_anykernel3(
            ak3_template=self.tpl,
            kernel_image=self.img,
            vendor_dlkm=self.vdlkm,
            out_zip=out_zip,
            ksu_lkm_dir=self.ksu_dir,
            vmlinux_symvers=self.symvers,
        )

        verify_boots: list[tuple[str, str, Path]] = []
        for board, fstab_src in (
            ("kebab", SAMPLE_FSTAB_AB),
            ("findx3", SAMPLE_FSTAB_AONLY),
            ("rivena", SAMPLE_FSTAB_AB),
        ):
            stock = self.root / f"mb-stock-{board}.img"
            stock.write_bytes(make_synthetic_boot_v2(kernel=self.img.read_bytes(), fstab_text=fstab_src))
            b_noksu = self.root / f"mb-{board}-noksu.img"
            b_ksu = self.root / f"mb-{board}-ksu.img"
            pb.main([
                "--target", board,
                "--stock-boot", str(stock),
                "--kernel-image", str(self.img),
                "--bootconfig-profile", "default",
                "--vendor-dlkm-fstab",
                "--vendor-dlkm-avb", "none",
                "--out", str(b_noksu),
            ])
            pb.main([
                "--target", board,
                "--stock-boot", str(stock),
                "--kernel-image", str(self.img),
                "--bootconfig-profile", "none",
                "--vendor-dlkm-fstab",
                "--vendor-dlkm-avb", "none",
                "--ksu-init", str(self.ksu_dir / "ksuinit"),
                "--ksu-ko", str(self.ksu_dir / "kernelsu.ko"),
                "--out", str(b_ksu),
            ])
            verify_boots.append((board, "noksu", b_noksu))
            verify_boots.append((board, "ksu", b_ksu))

        vrep = ak3.verify_anykernel3_zip(
            out_zip,
            magiskboot=magiskboot,
            verify_boots=verify_boots,
            vmlinux_symvers=self.symvers,
            expect_ksu_lkm=True,
        )
        self.assertEqual(len(vrep["magiskboot_checks"]), 6)
        for chk in vrep["magiskboot_checks"]:
            self.assertTrue(chk["dtb_preserved"])
            self.assertTrue(chk["init_real_preserved"])
            self.assertFalse(chk["bootconfig_required"])
            self.assertTrue(chk["vendor_dlkm_fstab"])
            self.assertEqual(chk["ksu_mode"], "lkm")

    def test_build_vendor_dlkm_if_e2fs_tools_available(self) -> None:
        mke2fs_raw = os.environ.get("MKE2FS") or shutil.which("mke2fs")
        e2fsdroid_raw = os.environ.get("E2FSDROID") or shutil.which("e2fsdroid")
        if not (mke2fs_raw and e2fsdroid_raw):
            self.skipTest("host mke2fs/e2fsdroid not available")
        mke2fs = Path(mke2fs_raw)
        e2fsdroid = Path(e2fsdroid_raw)

        mods_dir = self.root / "vdlkm-mods"
        mods_dir.mkdir()
        for m in ekb.DEFAULT_618_MODULES:
            (mods_dir / m).write_bytes(make_synthetic_elf64_ko())
        out_img = self.root / "out-vendor_dlkm-6.18.img"
        rep = bvd.build_vendor_dlkm_image(
            modules=[mods_dir / m for m in ekb.DEFAULT_618_MODULES],
            out_img=out_img,
            kernel_release=KREL,
            symvers_path=self.symvers,
            size_bytes=4 * 1024 * 1024,
            strip_debug=False,
            mke2fs=mke2fs,
            e2fsdroid=e2fsdroid,
        )
        self.assertEqual(rep["ko_count"], 3)
        self.assertEqual(rep["size_bytes"], 4 * 1024 * 1024)
        self.assertTrue(rep["symvers_checked"])
        # Must pass ext4 superblock validation in pack_anykernel3
        raw = ak3.validate_ext4_image(out_img)
        self.assertEqual(len(raw), 4 * 1024 * 1024)

    def test_build_sh_pack_ak3_forwarding(self) -> None:
        out_zip = self.root / "via-build-sh.zip"
        env = dict(os.environ)
        env["AK3_TEMPLATE"] = str(self.tpl)
        env["KSU_LKM_DIR"] = str(self.ksu_dir)
        proc = subprocess.run(
            [
                str(REPO_ROOT / "build.sh"),
                "pack-ak3",
                "--kernel-image", str(self.img),
                "--vendor-dlkm", str(self.vdlkm),
                "--vmlinux-symvers", str(self.symvers),
                "--out", str(out_zip),
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertTrue(out_zip.is_file())


if __name__ == "__main__":
    unittest.main()
