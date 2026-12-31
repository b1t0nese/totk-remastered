#!/usr/bin/env python3
"""
Clean-Room ExeFS & Optional RomFS Patcher for
The Legend of Zelda: Tears of the Kingdom — Switch Remastered (v3.0.0)

Zero copyrighted Nintendo assets, binaries, or keys are distributed with this tool.
- `exefs` mode: generates the verified Atmosphère IPS32 ExeFS patch standalone
  (and bundles compiled subsdk1 if present). Works identically for both physical
  gamecards (cartridge + v1.4.3 update) and installed digital copies.
- `romfs` mode: applies 0-byte-delta surgical in-place BYML/AAMP/SARC patches
  directly to the user's own legally dumped RomFS directory (e.g. dumped via
  nxdumptool from their own cartridge or installed digital game).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path
from typing import List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent
TOTK_TITLE_ID = "0100F2C0115B6000"
DEFAULT_SPEC = REPO_ROOT / "patches" / "totk_v143_patch_spec.json"
DEFAULT_OUT = REPO_ROOT / "out_sd"

IPS32_MAGIC = b"IPS32"
IPS32_EOF = b"EEOF"


def encode_ips32(hunks: List[Tuple[int, bytes]]) -> bytes:
    buf = bytearray(IPS32_MAGIC)
    prev_end = -1
    for off, data in sorted(hunks, key=lambda x: x[0]):
        assert 0x100 <= off < 0xFFFFFFFF, f"Invalid IPS32 offset 0x{off:08X}"
        assert 1 <= len(data) <= 0xFFFF, f"Invalid hunk length {len(data)}"
        assert off >= prev_end, f"Overlapping IPS32 hunks at 0x{off:08X}"
        buf.extend(struct.pack(">IH", off, len(data)))
        buf.extend(data)
        prev_end = off + len(data)
    buf.extend(IPS32_EOF)
    return bytes(buf)


def read_nso_build_id(nso_path: Path) -> str:
    hdr = nso_path.read_bytes()[:0x100]
    if len(hdr) < 0x60 or hdr[:4] != b"NSO0":
        raise ValueError(f"{nso_path} is not a valid NSO0 binary")
    raw_bid = hdr[0x40:0x60].rstrip(b"\x00")
    return raw_bid.hex().upper()


def cmd_exefs(args: argparse.Namespace) -> int:
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    bid = spec["build_id"]
    if args.verify_main is not None:
        actual_bid = read_nso_build_id(args.verify_main)
        if actual_bid != bid:
            raise SystemExit(
                f"BuildID mismatch: {args.verify_main} has BuildID {actual_bid}, "
                f"expected {bid} (TotK v{spec['game_version']})."
            )
        print(f"  [OK] Verified dumped main NSO BuildID: {actual_bid} (v{spec['game_version']})")

    hunks = [(int(h["ips32_offset"], 16), bytes.fromhex(h["patch_hex"])) for h in spec["hunks"]]
    ips_bytes = encode_ips32(hunks)
    actual_sha = hashlib.sha256(ips_bytes).hexdigest()
    expected_sha = spec.get("ips32_sha256")
    if expected_sha and actual_sha != expected_sha:
        raise AssertionError(f"IPS32 SHA-256 mismatch: {actual_sha} != {expected_sha}")

    out_ips_dir = args.out / "atmosphere" / "exefs_patches" / "totk_switch_perf"
    out_ips_dir.mkdir(parents=True, exist_ok=True)
    out_ips = out_ips_dir / f"{bid}.ips"
    out_ips.write_bytes(ips_bytes)
    print(f"  [OK] Generated {out_ips} ({len(ips_bytes)} B, SHA256={actual_sha})")

    subsdk_src: Optional[Path] = args.subsdk
    if subsdk_src is None:
        cand = REPO_ROOT / "subsdk_plugin" / "out" / "atmosphere" / "contents" / TOTK_TITLE_ID / "exefs" / "subsdk1"
        if cand.is_file():
            subsdk_src = cand
    if subsdk_src is not None and subsdk_src.is_file():
        dst = args.out / "atmosphere" / "contents" / TOTK_TITLE_ID / "exefs" / "subsdk1"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(subsdk_src, dst)
        print(f"  [OK] Bundled subsdk1 -> {dst} ({dst.stat().st_size} B)")
    else:
        print(
            "  [INFO] No compiled subsdk1 found locally — build subsdk_plugin/ with devkitA64 "
            "or grab the clean-room ExeFS zip from GitHub Releases."
        )
    return 0


def cmd_romfs(args: argparse.Namespace) -> int:
    romfs_dir: Path = args.romfs_dir.resolve()
    if not romfs_dir.is_dir():
        raise SystemExit(f"RomFS directory not found: {romfs_dir}")

    sys.path.insert(0, str(REPO_ROOT / "romfs"))
    try:
        from lib_totk_formats import ZsDicManager
        from build_romfs_profiles import (
            ACTOR_INFO_REL_BY_VER,
            APP_PKG_REL,
            BOOTUP_REL,
            ENV_PALETTE_REL,
            ENV_SCENE_REL,
            GRASS_PACK_REL,
            PROFILES,
            RESTBL_REL_BY_VER,
            ZSDIC_REL,
            build_profile_for_version,
        )
    except ImportError as exc:
        raise SystemExit(
            f"Missing dependency for RomFS patching ({exc}). Install with: pip install zstandard pycryptodome"
        )

    zsdic_path = romfs_dir / ZSDIC_REL
    if not zsdic_path.is_file():
        raise SystemExit(
            f"Missing {ZSDIC_REL} inside {romfs_dir}. Dump your game's RomFS (cartridge + update or digital) with nxdumptool."
        )

    ver = args.game_version
    needed = [
        BOOTUP_REL,
        APP_PKG_REL,
        ENV_SCENE_REL,
        ENV_PALETTE_REL,
        GRASS_PACK_REL,
        RESTBL_REL_BY_VER[ver],
        ACTOR_INFO_REL_BY_VER[ver],
    ]
    blobs = {}
    missing = []
    for rel in needed:
        p = romfs_dir / rel
        if p.is_file():
            blobs[rel] = p.read_bytes()
        else:
            missing.append(rel)
    if missing:
        raise SystemExit(f"Missing required RomFS files in {romfs_dir} for v{ver}:\n  - " + "\n  - ".join(missing))

    prof = PROFILES[args.profile]
    zsdic = ZsDicManager(zsdic_path)
    out_romfs = args.out / "atmosphere" / "contents" / TOTK_TITLE_ID / "romfs"
    res = build_profile_for_version(ver, prof, blobs, zsdic, out_romfs, zstd_level=args.zstd_level)
    print(f"\nSUCCESS: Patched {len(res['files'])} RomFS archives (0-byte delta, no RESTBL override) -> {out_romfs}")
    for rel, meta in res["files"].items():
        print(f"  [OK] {rel} ({meta['new_zs_bytes']:,} B, {meta['bytes_changed_in_uncomp']:,} surgical scalar B changed)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="totk_patcher.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_exefs = sub.add_parser("exefs", help="Generate clean-room Atmosphère ExeFS IPS32 patch (standalone, zero game files)")
    p_exefs.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output SD-card root directory (default: ./out_sd)")
    p_exefs.add_argument("--spec", type=Path, default=DEFAULT_SPEC, help="Patch specification JSON")
    p_exefs.add_argument("--verify-main", type=Path, default=None, help="Optional dumped ExeFS `main` NSO to verify BuildID")
    p_exefs.add_argument("--subsdk", type=Path, default=None, help="Optional compiled subsdk1 path to bundle")
    p_exefs.set_defaults(func=cmd_exefs)

    p_romfs = sub.add_parser("romfs", help="Optionally patch your own legally dumped RomFS directory in-place (0-byte delta)")
    p_romfs.add_argument("--romfs-dir", type=Path, required=True, help="Path to your dumped TotK RomFS directory (from cartridge or digital)")
    p_romfs.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output SD-card root directory (default: ./out_sd)")
    p_romfs.add_argument("--game-version", choices=["1.4.3", "1.0.0"], default="1.4.3", help="Target game version (default: 1.4.3)")
    p_romfs.add_argument(
        "--profile",
        choices=["Stock-ZeroDiff-30FPS", "Stock-Remastered", "Stock-UltraCrisp", "Stock-Performance-30"],
        default="Stock-ZeroDiff-30FPS",
        help="RomFS tuning profile (default: Stock-ZeroDiff-30FPS)",
    )
    p_romfs.add_argument("--zstd-level", type=int, default=19, help="Zstd compression level (default: 19)")
    p_romfs.set_defaults(func=cmd_romfs)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
