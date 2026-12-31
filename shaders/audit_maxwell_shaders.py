#!/usr/bin/env python3
"""
Empirical Tegra X1 Maxwell GM20B (sm_53) Shader, Occupancy & Microarchitecture Audit
for The Legend of Zelda: Tears of the Kingdom (v1.0.0) on 100% STOCK-CLOCKS Switch 1.

Read-only inputs (from ../totk-wiiu/game/v100/romfs_meta/):
  - Pack/ZsDic.pack.zs
  - Shader/ApplicationPackage.Nin_NX_NVN.release.sarc.zs
  - Lib/agl/agl_resource.Nin_NX_NVN.release.sarc.zs
  - Lib/gsys/gsys_resource.Nin_NX_NVN.release.sarc.zs
  - Lib/Terrain/tera_resource.Nin_NX_NVN.release.sarc.zs
  - Shader/*.bfsha.zs (system, material, terrain, grass, tree, terrain_water, cave*, merge_tar)

Outputs (inside totk-switch/shaders/):
  - maxwell_shader_audit.json
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import struct
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import zstandard

import os
ROMFS = Path(os.environ.get("TOTK_ROMFS_DIR", "dump/romfs"))
OUT_DIR = Path(__file__).resolve().parent

BNSH_STAGE_MAP = ("vs", "tcs", "tes", "gs", "fs", "cs")
BAHS_STAGE_MAP = ("vs", "fs", "gs", "cs", "tcs", "tes")

# -----------------------------------------------------------------------------
# Tegra X1 Maxwell GM20B (sm_53) 100% Stock-Clocks Hardware Constants
# -----------------------------------------------------------------------------
GM20B_STOCK = {
    "arch": "NVIDIA Maxwell 2nd Gen GM20B (Tegra X1 sm_53)",
    "smm_count": 2,
    "warp_schedulers_per_smm": 4,
    "cuda_cores_total": 256,
    "sfus_total": 64,
    "tmus_total": 16,
    "rops_total": 16,
    "regs_per_smm": 65536,
    "regs_per_scheduler": 16384,
    "reg_alloc_unit_warps": 256,  # 256 regs/warp = 8 regs/thread granularity
    "max_warps_per_smm": 64,
    "max_warps_per_scheduler": 16,
    "max_ctas_per_smm": 32,
    "shared_mem_per_smm_bytes": 98304,  # 96 KiB/SMM on GM20B
    "l1_tex_per_smm_bytes": 24576,      # 24 KiB/SMM
    "l2_cache_bytes": 262144,           # 256 KiB total
    "handheld": {
        "gpu_mhz": 384.0,
        "emc_mhz": 1331.2,
        "fp32_gflops": 196.608,
        "fp16x2_gflops": 393.216,
        "sfu_gops": 24.576,
        "tmu_gtex_s": 6.144,
        "rop_gpix_s": 6.144,
        "emc_peak_gb_s": 21.2992,
        "emc_effective_gpu_gb_s": 14.5,  # ~76% DRAM eff minus ~1.7 GB/s CPU+display scanout
    },
    "docked": {
        "gpu_mhz": 768.0,
        "emc_mhz": 1600.0,
        "fp32_gflops": 393.216,
        "fp16x2_gflops": 786.432,
        "sfu_gops": 49.152,
        "tmu_gtex_s": 12.288,
        "rop_gpix_s": 12.288,
        "emc_peak_gb_s": 25.600,
        "emc_effective_gpu_gb_s": 17.0,  # ~76% DRAM eff minus ~2.5 GB/s CPU+1080p scanout
    },
}


# -----------------------------------------------------------------------------
# SARC & ZsDic Helpers
# -----------------------------------------------------------------------------
def parse_sarc(buf: bytes) -> dict[str, bytes]:
    if len(buf) < 0x14 or buf[:4] != b"SARC":
        return {}
    hdr_len, bom, _fsz, doff, _ver = struct.unpack_from("<HHIIH", buf, 4)
    if bom != 0xFEFF:
        return {}
    sfat_off = hdr_len
    if buf[sfat_off : sfat_off + 4] != b"SFAT":
        return {}
    sfat_hdr_len, ncnt, _hkey = struct.unpack_from("<HHI", buf, sfat_off + 4)
    sfnt_off = sfat_off + sfat_hdr_len + ncnt * 16
    if buf[sfnt_off : sfnt_off + 4] != b"SFNT":
        return {}
    sfnt_data = sfnt_off + 8
    out = {}
    for i in range(ncnt):
        nhash, fattr, s0, s1 = struct.unpack_from("<IIII", buf, sfat_off + sfat_hdr_len + i * 16)
        if fattr & 0x01000000:
            noff = (fattr & 0xFFFFFF) * 4
            end = buf.index(b"\x00", sfnt_data + noff)
            name = buf[sfnt_data + noff : end].decode("utf-8", "replace")
        else:
            name = f"0x{nhash:08x}"
        out[name] = buf[doff + s0 : doff + s1]
    return out


class ZsDicLoader:
    def __init__(self, romfs_dir: Path):
        self.plain = zstandard.ZstdDecompressor()
        self.by_id: dict[int, zstandard.ZstdDecompressor] = {}
        zsdic_raw = self.plain.decompress((romfs_dir / "Pack/ZsDic.pack.zs").read_bytes(), max_output_size=64 * 1024 * 1024)
        for name, blob in parse_sarc(zsdic_raw).items():
            if name.endswith(".zsdic") and blob:
                zd = zstandard.ZstdCompressionDict(blob)
                self.by_id[zd.dict_id()] = zstandard.ZstdDecompressor(dict_data=zd)

    def decompress(self, raw: bytes) -> bytes:
        if len(raw) < 4 or raw[:4] != b"\x28\xb5\x2f\xfd":
            return raw
        did = zstandard.get_frame_parameters(raw).dict_id
        dctx = self.by_id.get(did, self.plain)
        try:
            return dctx.decompress(raw, max_output_size=256 * 1024 * 1024)
        except Exception:
            with dctx.stream_reader(io.BytesIO(raw)) as r:
                return r.read()


# -----------------------------------------------------------------------------
# GM20B (sm_53) Occupancy Calculator
# -----------------------------------------------------------------------------
def calc_gm20b_occupancy(
    num_gprs: int,
    stage: str,
    local_size: tuple[int, int, int] | None = None,
    shared_mem_bytes: int = 0,
) -> dict[str, Any]:
    gprs_eff = max(8, ((max(1, num_gprs) + 7) // 8) * 8)
    regs_per_warp = gprs_eff * 32  # 256-reg granularity
    warps_per_sched_reg = min(16, 16384 // regs_per_warp)
    warps_smm_reg = warps_per_sched_reg * 4  # 4 schedulers per SMM

    limiting_factor = "registers" if warps_smm_reg < 64 else "max_warps"
    active_warps = warps_smm_reg

    if stage == "cs" and local_size is not None:
        threads_per_cta = max(1, local_size[0] * local_size[1] * local_size[2])
        warps_per_cta = (threads_per_cta + 31) // 32
        # CTA count limited by max 32 CTAs/SMM
        max_ctas_cta = 32
        max_warps_cta = min(64, max_ctas_cta * warps_per_cta)
        # Register limit rounded down to whole CTAs
        max_ctas_reg = warps_smm_reg // warps_per_cta if warps_per_cta > 0 else 0
        # For CTAs spanning schedulers, Maxwell allocates warps across 4 schedulers
        max_warps_reg_cta = max_ctas_reg * warps_per_cta
        # Shared memory limit (96 KiB/SMM, 256B granularity)
        if shared_mem_bytes > 0:
            smem_alloc = ((shared_mem_bytes + 255) // 256) * 256
            max_ctas_smem = 98304 // smem_alloc
            max_warps_smem = min(64, max_ctas_smem * warps_per_cta)
        else:
            max_warps_smem = 64

        best = min(64, max_warps_cta, max_warps_reg_cta, max_warps_smem)
        if best == max_warps_smem and max_warps_smem < max_warps_reg_cta and max_warps_smem < max_warps_cta:
            limiting_factor = "shared_mem"
        elif best == max_warps_cta and max_warps_cta < max_warps_reg_cta:
            limiting_factor = "cta_limit_or_small_wg"
        elif best == max_warps_reg_cta and max_warps_reg_cta < 64:
            limiting_factor = "registers"
        else:
            limiting_factor = "max_warps"
        active_warps = best
        # Effective lane utilization if workgroup < 32 threads!
        lane_util = min(1.0, threads_per_cta / (warps_per_cta * 32.0))
    else:
        lane_util = 1.0

    occ_pct = round(100.0 * active_warps / 64.0, 2)
    return {
        "gprs_declared": num_gprs,
        "gprs_allocated": gprs_eff,
        "active_warps_per_smm": active_warps,
        "occupancy_pct": occ_pct,
        "limiting_factor": limiting_factor,
        "warp_lane_util": round(lane_util, 4),
    }


# -----------------------------------------------------------------------------
# Maxwell GM20B (sm_53) 64-bit SASS Instruction Classifier & Scheduler Analyzer
# -----------------------------------------------------------------------------
def sbits(w: int, lo: int, n: int) -> int:
    v = (w >> lo) & ((1 << n) - 1)
    if v & (1 << (n - 1)):
        v -= 1 << n
    return v


def classify_maxwell_inst(w: int) -> tuple[str, str]:
    """Return (category, mnemonic) for a 64-bit Maxwell GM20B (sm_53) instruction."""
    op16 = (w >> 48) & 0xFFFF
    top16_m8 = op16 & 0xFFF8
    top16_m16 = op16 & 0xFFF0
    top8 = (w >> 56) & 0xFF
    top4 = (w >> 60) & 0xF

    # --- Control Flow / Special / Barriers ---
    if top16_m16 == 0xE300:
        return ("flow", "EXIT")
    if top16_m16 == 0xE330:
        return ("flow", "KIL")
    if (w & 0xFFF0000000000020) == 0xE240000000000000:
        return ("flow", "BRA")
    if (w & 0xFFF0000000000020) == 0xE250000000000000:
        return ("flow", "BRX")
    if (w & 0xFFF0000000000020) == 0xE290000000000000:
        return ("flow", "SSY")
    if (w & 0xFFF0000000000020) == 0xE2A0000000000000:
        return ("flow", "PBK")
    if (w & 0xFFF0000000000020) == 0xE2B0000000000000:
        return ("flow", "PCNT")
    if (w & 0xFFF0000000000000) == 0xE270000000000000:
        return ("flow", "PRET")
    if (w & 0xFFF0000000000000) == 0xE260000000000000 or (w & 0xFFF0000000000000) == 0xE280000000000000:
        return ("flow", "JCAL/CAL")
    if top16_m8 == 0xF0F8:
        return ("flow", "SYNC")
    if top16_m16 == 0xE340:
        return ("flow", "BRK")
    if top16_m16 == 0xE350:
        return ("flow", "CONT")
    if top16_m16 == 0xE320:
        return ("flow", "RET")
    if top16_m8 == 0xF0A8:
        return ("sync", "BAR")
    if top16_m8 == 0xF0F0:
        return ("sync", "DEPBAR")
    if top16_m8 == 0x50B0:
        return ("sync", "NOP")
    if top16_m8 == 0xEF98:
        return ("sync", "MEMBAR")
    if top16_m8 == 0xF0C8:
        return ("misc", "S2R")
    if top16_m8 == 0x50C8:
        return ("misc", "CS2R")
    if top16_m8 == 0x50D8:
        return ("subgroup", "VOTE")
    if top16_m8 == 0xEF10:
        return ("subgroup", "SHFL")

    # --- FP16x2 Packed Arithmetic (GM20B sm_53 2x throughput!) ---
    if top16_m8 == 0x5D00 or (op16 & 0xF880) == 0x7080 or (op16 & 0xF880) == 0x6080 or (op16 & 0xF880) == 0x7000 or (op16 & 0xFE00) == 0x2800:
        return ("fp16x2", "HFMA2")
    if top16_m8 == 0x5D10 or (op16 & 0xFE80) == 0x7A80 or (op16 & 0xFE80) == 0x7A00 or (op16 & 0xFE00) == 0x2C00:
        return ("fp16x2", "HADD2")
    if top16_m8 == 0x5D08 or (op16 & 0xFE80) == 0x7880 or (op16 & 0xFE80) == 0x7800 or (op16 & 0xFE00) == 0x2A00:
        return ("fp16x2", "HMUL2")
    if top16_m8 == 0x5D18 or top16_m8 == 0x5D20 or (op16 & 0xFC80) == 0x7400 or (op16 & 0xFC80) == 0x7480:
        return ("fp16x2", "HSET2/HSETP2")

    # --- Texture / Surface TMU Instructions ---
    # Note: In Maxwell TEXS/TLDS, bit 59 == 1 is .F32; bit 59 == 0 is .F16 packed!
    if (w & 0xF600000000000000) == 0xD000000000000000:
        f16 = not bool((w >> 59) & 1)
        return ("tex", "TEXS.F16" if f16 else "TEXS.F32")
    if (w & 0xF600000000000000) == 0xD200000000000000:
        f16 = not bool((w >> 59) & 1)
        return ("tex", "TLDS.F16" if f16 else "TLDS.F32")
    if (w & 0xFC38000000000000) == 0xC038000000000000:
        return ("tex", "TEX")
    if (w & 0xFFF8000000000000) == 0xDC38000000000000:
        return ("tex", "TLD")
    if (w & 0xFFFC000000000000) == 0xDE38000000000000:
        return ("tex", "TXD")
    if (w & 0xFFF8000000000000) == 0xDEB8000000000000:
        return ("tex", "TEX.B")
    if (w & 0xFFF8000000000000) == 0xDF58000000000000:
        return ("tex", "TMML")
    if (w & 0xFC38000000000000) == 0xC838000000000000:
        return ("tex", "TLD4")
    if (w & 0xFFC0000000000000) == 0xDF00000000000000:
        return ("tex", "TLD4S")
    if (w & 0xFFF8000000000000) == 0xDF48000000000000:
        return ("tex", "TXQ")
    if (w & 0xFFF8000000000000) == 0xDC30000000000000 or (w & 0xFFF8000000000000) == 0xDE78000000000000 or (w & 0xFFF8000000000000) == 0xDF60000000000000:
        return ("tex", "TEX_MISC")
    if (w & 0xFFE0000000000000) == 0xEB00000000000000:
        return ("surf_ld", "SULD")
    if (w & 0xFFE0000000000000) == 0xEB20000000000000:
        return ("surf_st", "SUST")
    if (w & 0xFF00000000000000) == 0xEA00000000000000:
        return ("surf_st", "SUATOM/SURED")

    # --- Attribute / Interpolation ---
    if (w & 0xFF0000400000FF00) == 0xE00000000000FF00 or (w & 0xFF00004000000000) == 0xE000004000000000:
        return ("attr", "IPA")
    if top16_m8 == 0xEFD8:
        return ("attr", "ALD")
    if top16_m8 == 0xEFF0:
        return ("attr", "AST")
    if top16_m8 == 0xEFA0:
        return ("attr", "AL2P")
    if top16_m8 == 0xEF90:
        return ("ldc", "LDC")

    # --- Global / Shared / Local Memory ---
    if top16_m8 == 0xEED0:
        return ("gmem_ld", "LDG")
    if top16_m8 == 0xEED8:
        return ("gmem_st", "STG")
    if top8 == 0xED:
        return ("gmem_st", "ATOM")
    if top16_m8 == 0xEBF8:
        return ("gmem_st", "RED")
    if top16_m8 == 0xEF40:
        return ("lmem", "LDL")
    if top16_m8 == 0xEF50:
        return ("lmem", "STL")
    if top16_m8 == 0xEF48:
        return ("smem", "LDS")
    if top16_m8 == 0xEF58:
        return ("smem", "STS")
    if top16_m8 == 0xEF60 or top16_m8 == 0xEF70 or top16_m8 == 0x8000 or top8 == 0xEE:
        return ("gmem_ld", "LD/ST_GEN")

    # --- SFU (Special Function Unit - 1/4 rate on GM20B!) ---
    if top16_m8 == 0x5080:
        fn = (w >> 20) & 0xF
        fn_name = {0: "COS", 1: "SIN", 2: "EX2", 3: "LG2", 4: "RCP", 5: "RSQ", 8: "SQRT"}.get(fn, f"FN{fn}")
        return ("sfu", f"MUFU.{fn_name}")
    if top16_m8 in (0x5C90, 0x4C90) or (op16 & 0xFEF8) == 0x3890:
        return ("sfu", "RRO")

    # --- FP32 Arithmetic ---
    if (op16 & 0xFF80) in (0x5980, 0x4980, 0x5180) or (op16 & 0xFE80) == 0x3280:
        return ("fp32", "FFMA")
    if (op16 & 0xFC00) == 0x0C00:
        return ("fp32", "FFMA32I")
    if top16_m8 in (0x5C68, 0x4C68) or (op16 & 0xFEF8) == 0x3868:
        return ("fp32", "FMUL")
    if top8 == 0x1E:
        return ("fp32", "FMUL32I")
    if top16_m8 in (0x5C58, 0x4C58) or (op16 & 0xFEF8) == 0x3858:
        return ("fp32", "FADD")
    if (op16 & 0xFC00) == 0x0800:
        return ("fp32", "FADD32I")
    if top16_m8 in (0x5C60, 0x4C60) or (op16 & 0xFEF8) == 0x3860:
        return ("fp32", "FMNMX")
    if top16_m16 in (0x5BB0, 0x4BB0) or (op16 & 0xFEF0) == 0x36B0:
        return ("fp32", "FSETP")
    if top8 == 0x58 or (top8 & 0xFE) in (0x48, 0x30):
        return ("fp32", "FSET")
    if top16_m16 in (0x5BA0, 0x4BA0, 0x53A0) or (op16 & 0xFEF0) == 0x36A0:
        return ("fp32", "FCMP")
    if top16_m8 == 0x50F8:
        return ("fp32", "FSWZADD")

    # --- FP64 Arithmetic (1/32 rate on GM20B!) ---
    if top16_m8 in (0x5C70, 0x4C70) or (op16 & 0xFEF8) == 0x3870:
        return ("fp64", "DADD")
    if top16_m8 in (0x5C78, 0x4C78) or (op16 & 0xFEF8) == 0x3878:
        return ("fp64", "DMNMX")
    if top16_m8 in (0x5C80, 0x4C80) or (op16 & 0xFEF8) == 0x3880:
        return ("fp64", "DMUL")
    if top16_m16 in (0x5B70, 0x4B70, 0x5370) or (op16 & 0xFEF0) == 0x3670:
        return ("fp64", "DFMA")
    if top16_m16 in (0x5B80, 0x4B80) or (op16 & 0xFEF0) == 0x3680:
        return ("fp64", "DSETP")

    # --- Conversion (track FP16<->FP32 conversions explicitly!) ---
    if top16_m8 in (0x5CA8, 0x4CA8) or (op16 & 0xFEF8) == 0x38A8:
        dfmt = (w >> 8) & 3
        sfmt = (w >> 10) & 3
        if dfmt == 1 or sfmt == 1:
            return ("conv_f16", "F2F.F16")
        return ("conv", "F2F")
    if top16_m8 in (0x5CB0, 0x4CB0) or (op16 & 0xFEF8) == 0x38B0:
        return ("conv", "F2I")
    if top16_m8 in (0x5CB8, 0x4CB8) or (op16 & 0xFEF8) == 0x38B8:
        return ("conv", "I2F")
    if top16_m8 in (0x5CE0, 0x4CE0) or (op16 & 0xFEF8) == 0x38E0:
        return ("int", "I2I")

    # --- MOV / SEL ---
    if top16_m8 in (0x5C98, 0x4C98) or (op16 & 0xFEF8) == 0x3898:
        return ("mov", "MOV")
    if top16_m16 == 0x0100:
        return ("mov", "MOV32I")
    if top16_m8 in (0x5CA0, 0x4CA0) or (op16 & 0xFEF8) == 0x38A0:
        return ("mov", "SEL")

    # --- Integer / Bitwise / Addressing ---
    if top16_m8 in (0x5C10, 0x4C10) or (op16 & 0xFEF8) == 0x3810 or (op16 & 0xFE00) == 0x1C00:
        return ("int", "IADD")
    if top16_m16 in (0x5CC0, 0x4CC0) or (op16 & 0xFEF0) == 0x38C0:
        return ("int", "IADD3")
    if top16_m8 in (0x5C18, 0x4C18) or (op16 & 0xFEF8) == 0x3818 or (op16 & 0xFC00) == 0x1400:
        return ("int", "ISCADD")
    if top16_m8 in (0x5BD0, 0x4BD0) or (op16 & 0xFEF8) == 0x36D0 or (op16 & 0xFC00) == 0x1800:
        return ("int", "LEA")
    if (op16 & 0xFFC0) == 0x5B00 or (op16 & 0xFE00) == 0x4E00 or (op16 & 0xFEC0) == 0x3600 or (op16 & 0xFF80) == 0x5100:
        return ("int", "XMAD")
    if top16_m8 in (0x5C38, 0x4C38) or (op16 & 0xFEF8) == 0x3838 or top8 == 0x1F:
        return ("int", "IMUL")
    if top16_m16 in (0x5B60, 0x4B60) or (op16 & 0xFEF0) == 0x3660:
        return ("int", "ISETP")
    if top16_m16 in (0x5B50, 0x4B50) or (op16 & 0xFEF0) == 0x3650:
        return ("int", "ISET")
    if top16_m16 in (0x5B40, 0x4B40, 0x5340) or (op16 & 0xFEF0) == 0x3640:
        return ("int", "ICMP")
    if top16_m8 in (0x5C20, 0x4C20) or (op16 & 0xFEF8) == 0x3820:
        return ("int", "IMNMX")
    if (op16 & 0xFE00) == 0x3A00:
        return ("int", "VMNMX")
    if top16_m8 in (0x5C48, 0x4C48, 0x5C28, 0x4C28) or (op16 & 0xFEF8) in (0x3848, 0x3828):
        return ("int", "SHL/SHR")
    if top16_m8 in (0x5CF8, 0x5BF8) or (op16 & 0xFEF8) in (0x38F8, 0x36F8):
        return ("int", "SHF")
    if top16_m8 in (0x5C40, 0x4C40) or (op16 & 0xFEF8) == 0x3840 or (op16 & 0xFC00) == 0x0400:
        return ("int", "LOP")
    if top16_m8 == 0x5BE0 or (op16 & 0xFC00) == 0x3C00 or (op16 & 0xFE00) == 0x0200:
        return ("int", "LOP3")
    if top16_m8 in (0x5C00, 0x4C00) or (op16 & 0xFEF8) == 0x3800:
        return ("int", "BFE")
    if top16_m8 in (0x5BF0, 0x4BF0, 0x53F0) or (op16 & 0xFEF8) == 0x36F0:
        return ("int", "BFI")
    if top16_m16 in (0x5BC0, 0x4BC0, 0x53C0) or (op16 & 0xFEF0) == 0x36C0:
        return ("int", "PRMT")
    if top16_m8 in (0x5C30, 0x4C30, 0x5C08, 0x4C08) or (op16 & 0xFEF8) in (0x3830, 0x3808):
        return ("int", "FLO/POPC")
    if top16_m8 in (0x5090, 0x5088, 0x50A0, 0x5098):
        return ("pred", "PSETP/PSET/CSETP")
    if top16_m8 in (0x5CF0, 0x4CF0, 0x5CE8, 0x4CE8) or (op16 & 0xFEF8) in (0x38F0, 0x38E8):
        return ("pred", "R2P/P2R")
    if (op16 & 0xFEF8) == 0x37D0 or top16_m8 == 0x5BD8 or (op16 & 0xFF00) == 0x3700:
        return ("int", "SHF_OR_LEA_EXT")
    if top16_m8 == 0x5020:
        return ("fp32", "FCHK")

    return ("other", f"UNK_{op16:04x}")


def analyze_maxwell_blob(
    code: bytes,
    coff: int,
    cs: int,
    stage: str,
    ctl: bytes | None = None,
) -> dict[str, Any]:
    """Analyze a single Maxwell GM20B shader blob (header + SASS + control words)."""
    is_cs = (stage == "cs")
    sass_start = 0x100 if (is_cs and len(code) >= 0x108 and struct.unpack_from("<I", code, 0)[0] == 0x12345679) else (0 if is_cs else 0x80)
    sass_end = min(len(code), coff) if coff > sass_start else len(code)
    sass = memoryview(code)[sass_start:sass_end]
    n_words = len(sass) // 8

    # Extract control section metadata
    num_gprs = 0
    local_size = None
    shared_mem_bytes = 0
    if ctl is not None and len(ctl) >= 0x758:
        num_gprs = struct.unpack_from("<I", ctl, 0x70C)[0]
        if is_cs:
            lx, ly, lz = struct.unpack_from("<III", ctl, 0x748)
            local_size = (lx, ly, lz)
            shared_mem_bytes = struct.unpack_from("<I", ctl, 0x754)[0]

    # Extract SPH metadata (graphics)
    lmem_bytes = 0
    mrt_count = 0
    omap_target = 0
    writes_depth = False
    sph_kills = False
    if not is_cs and len(code) >= 0x80:
        sph0, sph1, sph2 = struct.unpack_from("<III", code, 0x30)
        lmem_pos = sph1 & 0xFFFFFF
        lmem_neg = sph2 & 0xFFFFFF
        lmem_bytes = lmem_pos + lmem_neg
        sph_kills = bool((sph0 >> 26) & 1)
        if stage == "fs":
            omap_target = struct.unpack_from("<I", code, 0x78)[0]
            omap_misc = struct.unpack_from("<I", code, 0x7C)[0]
            writes_depth = bool((omap_misc >> 1) & 1)
            for rt in range(8):
                if (omap_target >> (rt * 4)) & 0xF:
                    mrt_count += 1

    # Walk 32-byte instruction bundles (1 SCHI control word + 3 instructions)
    cats = Counter()
    mnems = Counter()
    n_insts = 0
    back_branches = 0
    forward_branches = 0
    dual_issue_cnt = 0
    total_stall_cycles = 0
    wait_barrier_cnt = 0
    tex_f16_cnt = 0
    tex_f32_cnt = 0
    gather4_cnt = 0
    max_reg_seen = 0

    # First find logical code end (stop at BRA -8 / BRA -16 self-branch padding or trailing zero)
    end_word = 0
    for i in range(n_words):
        if (i & 3) == 0:
            continue
        w = struct.unpack_from("<Q", sass, i * 8)[0]
        if (w & 0xFFF0000000000000) == 0xE240000000000000 and end_word > 0:
            off = sbits(w, 20, 24)
            if off == -8 or (off == -16 and (i & 3) == 1):
                break
        if w == 0 and i > 4:
            break
        end_word = i + 1

    ctrl_word = 0
    for i in range(end_word):
        slot = i & 3
        w = struct.unpack_from("<Q", sass, i * 8)[0]
        if slot == 0:
            ctrl_word = w
            continue
        n_insts += 1
        c21 = (ctrl_word >> ((slot - 1) * 21)) & 0x1FFFFF
        stall = c21 & 0xF
        wait_mask = (c21 >> 11) & 0x3F
        if stall == 0:
            dual_issue_cnt += 1
        else:
            total_stall_cycles += stall
        if wait_mask != 0:
            wait_barrier_cnt += 1

        cat, mnem = classify_maxwell_inst(w)
        cats[cat] += 1
        mnems[mnem] += 1

        if mnem == "BRA":
            off = sbits(w, 20, 24)
            if off < 0:
                back_branches += 1
            else:
                forward_branches += 1
        elif mnem in ("TEXS.F16", "TLDS.F16"):
            tex_f16_cnt += 1
        elif mnem in ("TEXS.F32", "TLDS.F32", "TEX", "TEX.B", "TLD", "TXD"):
            tex_f32_cnt += 1
        elif mnem in ("TLD4", "TLD4S"):
            gather4_cnt += 1

        # Quick upper bound on register index (bits 0..7 is Rd on almost all ALU/TEX/LD)
        if cat in ("fp32", "fp16x2", "int", "mov", "sfu", "tex", "ldc"):
            rd = w & 0xFF
            if rd < 255 and rd + 1 > max_reg_seen:
                max_reg_seen = rd + 1

    if num_gprs == 0 and max_reg_seen > 0:
        num_gprs = max_reg_seen

    occ = calc_gm20b_occupancy(num_gprs, stage, local_size, shared_mem_bytes)

    fp32_ops = cats["fp32"]
    fp16x2_ops = cats["fp16x2"]
    total_fp_insts = fp32_ops + fp16x2_ops
    fp16x2_share_pct = round(100.0 * fp16x2_ops / total_fp_insts, 2) if total_fp_insts > 0 else 0.0
    tex_total = cats["tex"]
    surf_total = cats["surf_ld"] + cats["surf_st"]
    alu_total = fp32_ops + fp16x2_ops + cats["int"] + cats["mov"] + cats["conv"] + cats["conv_f16"] + cats["sfu"] + cats["pred"]

    return {
        "stage": stage,
        "code_bytes": coff,
        "const_bytes": cs,
        "num_insts": n_insts,
        "num_gprs": num_gprs,
        "occupancy": occ,
        "lmem_bytes": lmem_bytes,
        "shared_mem_bytes": shared_mem_bytes,
        "local_size": list(local_size) if local_size else None,
        "mrt_count": mrt_count,
        "omap_target": omap_target,
        "writes_depth": writes_depth,
        "uses_discard": sph_kills or (mnems["KIL"] > 0),
        "cats": dict(cats),
        "top_mnems": dict(mnems.most_common(12)),
        "fp32_insts": fp32_ops,
        "fp16x2_insts": fp16x2_ops,
        "fp16x2_share_pct": fp16x2_share_pct,
        "f2f_f16_insts": cats["conv_f16"],
        "sfu_insts": cats["sfu"],
        "fp64_insts": cats["fp64"],
        "tex_insts": tex_total,
        "tex_f16_insts": tex_f16_cnt,
        "tex_f32_insts": tex_f32_cnt,
        "gather4_insts": gather4_cnt,
        "surf_ld_insts": cats["surf_ld"],
        "surf_st_insts": cats["surf_st"],
        "gmem_ld_insts": cats["gmem_ld"],
        "gmem_st_insts": cats["gmem_st"],
        "smem_insts": cats["smem"],
        "lmem_spill_insts": cats["lmem"],
        "ldc_insts": cats["ldc"],
        "ipa_insts": mnems["IPA"],
        "back_branches": back_branches,
        "forward_branches": forward_branches,
        "dual_issue_cnt": dual_issue_cnt,
        "wait_barrier_cnt": wait_barrier_cnt,
        "static_stall_cycles": total_stall_cycles,
        "alu_to_tex_ratio": round(alu_total / max(1, tex_total + surf_total), 2) if (tex_total + surf_total) > 0 else None,
    }


# -----------------------------------------------------------------------------
# BAHS v9 (.sharcb) & BNSH (.bfsha) Full Program Parsers
# -----------------------------------------------------------------------------
def audit_bahs(archive_label: str, d: bytes) -> dict[str, Any]:
    ver, fsz, _plat, _unk10, bin_base, gpu_sz, gpu_off = struct.unpack_from("<7I", d, 4)
    assert d[:4] == b"BAHS" and ver == 9
    sec_off = bin_base + 0x150
    sec_sz, sec_cnt = struct.unpack_from("<II", d, sec_off)
    sec_end = sec_off + sec_sz

    # Parse binary section entries
    entries = []
    cur = sec_off + 8
    for idx in range(sec_cnt):
        ent_sz, raw_stage, f08, f0c, gpu_rel, unk_hi, ctl_sz, ctl_off = struct.unpack_from("<IIIIIIIi", d, cur)
        ctl_abs = cur + 0x10 + ctl_off
        entries.append((idx, raw_stage, gpu_rel, unk_hi, ctl_sz, ctl_abs))
        cur += ent_sz

    # Parse program table
    pcur = sec_end
    psz, pcnt = struct.unpack_from("<II", d, pcur)
    ecur = pcur + 8
    progs_meta = []
    for _ in range(pcnt):
        esize, nlen, stage_mask, base_idx = struct.unpack_from("<IIII", d, ecur)
        pname = d[ecur + 16 : ecur + 16 + nlen].split(b"\x00")[0].decode("utf-8", "replace")
        progs_meta.append((pname, stage_mask, base_idx))
        ecur += esize

    cache: dict[tuple[int, int, int, int], dict[str, Any]] = {}
    programs_out = []

    for pi, (pname, stage_mask, base_idx) in enumerate(progs_meta):
        next_base = progs_meta[pi + 1][2] if pi + 1 < len(progs_meta) else sec_cnt
        n_stages = stage_mask.bit_count()
        n_vars = (next_base - base_idx) // n_stages if n_stages > 0 else 0

        stage_stats: dict[str, list[dict[str, Any]]] = defaultdict(list)
        unique_blobs: dict[str, set[str]] = defaultdict(set)

        for v in range(n_vars):
            base = base_idx + v * n_stages
            for k in range(n_stages):
                idx, raw_stage, gpu_rel, unk_hi, ctl_sz, ctl_abs = entries[base + k]
                if unk_hi != 0 or raw_stage >= 6:
                    continue
                if ctl_abs < 0 or ctl_abs + 0x758 > fsz:
                    continue
                if struct.unpack_from("<I", d, ctl_abs)[0] != 0x98761234:
                    continue
                cs, coff = struct.unpack_from("<II", d, ctl_abs + 0x6FC)
                if coff == 0 or gpu_rel + coff + cs > gpu_sz:
                    continue
                st = BAHS_STAGE_MAP[raw_stage]
                key = (gpu_rel, coff, cs, ctl_abs)
                if key not in cache:
                    code_abs = gpu_off + gpu_rel
                    blob = d[code_abs : code_abs + coff + cs]
                    ctl = d[ctl_abs : ctl_abs + ctl_sz]
                    res = analyze_maxwell_blob(blob, coff, cs, st, ctl)
                    res["sha16"] = hashlib.sha256(blob).hexdigest()[:16]
                    res["gpu_off_abs"] = code_abs
                    res["ctl_off_abs"] = ctl_abs
                    res["entry_idx"] = idx
                    res["var_idx"] = v
                    cache[key] = res
                st_res = cache[key]
                unique_blobs[st].add(st_res["sha16"])
                stage_stats[st].append(st_res)

        prog_summary: dict[str, Any] = {
            "archive": archive_label,
            "program": pname,
            "stage_mask": stage_mask,
            "base_idx": base_idx,
            "n_vars": n_vars,
            "stages": {},
        }
        for st, items in stage_stats.items():
            # Deduplicate by sha16 for summary stats, keeping both median and worst-case (max insts / min occ)
            uniq_items = {}
            for it in items:
                uniq_items.setdefault(it["sha16"], it)
            ulist = list(uniq_items.values())
            ulist_sorted = sorted(ulist, key=lambda x: x["num_insts"])
            med = ulist_sorted[len(ulist_sorted) // 2]
            heavy = ulist_sorted[-1]
            light = ulist_sorted[0]
            prog_summary["stages"][st] = {
                "instances": len(items),
                "unique": len(ulist),
                "insts_min_med_max": [light["num_insts"], med["num_insts"], heavy["num_insts"]],
                "gprs_min_med_max": [
                    min(x["num_gprs"] for x in ulist),
                    sorted(x["num_gprs"] for x in ulist)[len(ulist) // 2],
                    max(x["num_gprs"] for x in ulist),
                ],
                "occ_pct_min_med_max": [
                    min(x["occupancy"]["occupancy_pct"] for x in ulist),
                    sorted(x["occupancy"]["occupancy_pct"] for x in ulist)[len(ulist) // 2],
                    max(x["occupancy"]["occupancy_pct"] for x in ulist),
                ],
                "tex_min_med_max": [
                    min(x["tex_insts"] for x in ulist),
                    sorted(x["tex_insts"] for x in ulist)[len(ulist) // 2],
                    max(x["tex_insts"] for x in ulist),
                ],
                "fp16x2_pct_avg": round(sum(x["fp16x2_share_pct"] for x in ulist) / len(ulist), 2),
                "fp16x2_pct_max": max(x["fp16x2_share_pct"] for x in ulist),
                "any_lmem_spill": any(x["lmem_spill_insts"] > 0 or x["lmem_bytes"] > 0 for x in ulist),
                "any_fp64": any(x["fp64_insts"] > 0 for x in ulist),
                "any_loops": any(x["back_branches"] > 0 for x in ulist),
                "median_sample": med,
                "heaviest_sample": heavy,
            }
        programs_out.append(prog_summary)

    # Compute exact deduplicated stage_totals for this BAHS archive
    seen_archive: dict[tuple[str, str], dict[str, Any]] = {}
    for res in cache.values():
        seen_archive.setdefault((res["stage"], res["sha16"]), res)
    stage_totals: dict[str, dict[str, int]] = {}
    for (st, _sha), r in seen_archive.items():
        d_st = stage_totals.setdefault(st, {"unique": 0, "fp32": 0, "fp16x2": 0, "lmem_spill": 0, "fp64": 0, "tex": 0, "tex_f16": 0, "sfu": 0, "other": 0, "total_insts": 0, "occ_lt_50": 0})
        d_st["unique"] += 1
        d_st["fp32"] += r["fp32_insts"]
        d_st["fp16x2"] += r["fp16x2_insts"]
        d_st["lmem_spill"] += int(r["lmem_spill_insts"] > 0 or r["lmem_bytes"] > 0)
        d_st["fp64"] += int(r["fp64_insts"] > 0)
        d_st["tex"] += r["tex_insts"]
        d_st["tex_f16"] += r["tex_f16_insts"]
        d_st["sfu"] += r["sfu_insts"]
        d_st["other"] += r["cats"].get("other", 0)
        d_st["total_insts"] += r["num_insts"]
        d_st["occ_lt_50"] += int(r["occupancy"]["occupancy_pct"] < 50.0)

    return {
        "archive": archive_label,
        "format": "BAHS_v9",
        "bin_base": bin_base,
        "gpu_off": gpu_off,
        "gpu_sz": gpu_sz,
        "sec_cnt": sec_cnt,
        "program_count": pcnt,
        "stage_totals": stage_totals,
        "programs": programs_out,
    }


def audit_bfsha(archive_label: str, d: bytes) -> dict[str, Any]:
    """Scan all embedded BNSH containers inside a .bfsha file, deduplicated by content hash."""
    n = len(d)
    pos = 0
    bnsh_idx = 0
    stage_uniq: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    stage_insts = Counter()
    total_vars = 0

    while True:
        b = d.find(b"BNSH\x00\x00\x00\x00", pos)
        if b < 0:
            break
        if b + 0x20 > n or d[b + 0xC : b + 0xE] != b"\xff\xfe":
            pos = b + 8
            continue
        fsz = struct.unpack_from("<I", d, b + 0x1C)[0]
        if fsz < 0x40 or b + fsz > n:
            pos = b + 8
            continue
        first = struct.unpack_from("<H", d, b + 0x16)[0]
        if first + 0x28 > fsz or d[b + first : b + first + 4] != b"grsc":
            pos = b + 8
            continue
        c = first + 0x10
        nvar, pvar = struct.unpack_from("<IQ", d, b + c + 0xC)
        total_vars += nvar
        seen_ptr: set[tuple[int, int]] = set()
        for v in range(nvar):
            pbin = struct.unpack_from("<Q", d, b + pvar + v * 0x40 + 0x10)[0]
            if not pbin or pbin + 0x38 > fsz:
                continue
            for s in range(6):
                pc = struct.unpack_from("<Q", d, b + pbin + 8 + 8 * s)[0]
                if not pc or pc + 0x20 > fsz:
                    continue
                pctl, pcode, csz_buf = struct.unpack_from("<QQI", d, b + pc + 8)
                if pctl + 0x758 > fsz or pcode >= fsz or csz_buf > fsz - pcode:
                    continue
                cs, coff = struct.unpack_from("<II", d, b + pctl + 0x6FC)
                if not coff or coff > csz_buf or cs > csz_buf - coff:
                    continue
                st = BNSH_STAGE_MAP[s]
                stage_insts[st] += 1
                pkey = (b + pcode, coff)
                if pkey in seen_ptr:
                    continue
                seen_ptr.add(pkey)
                blob = d[b + pcode : b + pcode + coff + cs]
                sha16 = hashlib.sha256(blob).hexdigest()[:16]
                if sha16 not in stage_uniq[st]:
                    ctl = d[b + pctl : b + pctl + 0x758]
                    res = analyze_maxwell_blob(blob, coff, cs, st, ctl)
                    res["sha16"] = sha16
                    res["var_idx"] = v
                    stage_uniq[st][sha16] = res
        bnsh_idx += 1
        pos = b + fsz

    stages_summary = {}
    for st, umap in stage_uniq.items():
        ulist = list(umap.values())
        ulist_sorted = sorted(ulist, key=lambda x: x["num_insts"])
        gprs = sorted(x["num_gprs"] for x in ulist)
        occs = sorted(x["occupancy"]["occupancy_pct"] for x in ulist)
        texs = sorted(x["tex_insts"] for x in ulist)
        fp16_shares = [x["fp16x2_share_pct"] for x in ulist]
        mrt_dist = Counter(x["mrt_count"] for x in ulist)
        cat_totals = Counter()
        for x in ulist:
            for k, v in x["cats"].items():
                cat_totals[k] += v
        total_fp32 = sum(x["fp32_insts"] for x in ulist)
        total_fp16x2 = sum(x["fp16x2_insts"] for x in ulist)
        stages_summary[st] = {
            "instances": stage_insts[st],
            "unique": len(ulist),
            "insts_min_p50_p90_max": [
                ulist_sorted[0]["num_insts"],
                ulist_sorted[len(ulist) // 2]["num_insts"],
                ulist_sorted[int(len(ulist) * 0.90)]["num_insts"],
                ulist_sorted[-1]["num_insts"],
            ],
            "gprs_min_p50_p90_max": [
                gprs[0],
                gprs[len(gprs) // 2],
                gprs[int(len(gprs) * 0.90)],
                gprs[-1],
            ],
            "occ_pct_min_p50_p90_max": [
                occs[0],
                occs[len(occs) // 2],
                occs[int(len(occs) * 0.90)],
                occs[-1],
            ],
            "tex_min_p50_p90_max": [
                texs[0],
                texs[len(texs) // 2],
                texs[int(len(texs) * 0.90)],
                texs[-1],
            ],
            "total_fp32_insts": total_fp32,
            "total_fp16x2_insts": total_fp16x2,
            "total_tex_f16_insts": sum(x["tex_f16_insts"] for x in ulist),
            "occ_lt_50_shaders": sum(1 for x in ulist if x["occupancy"]["occupancy_pct"] < 50.0),
            "weighted_fp16x2_share_pct": round(100.0 * total_fp16x2 / max(1, total_fp32 + total_fp16x2), 2),
            "lmem_spill_shaders": sum(1 for x in ulist if x["lmem_spill_insts"] > 0 or x["lmem_bytes"] > 0),
            "fp64_shaders": sum(1 for x in ulist if x["fp64_insts"] > 0),
            "loop_shaders": sum(1 for x in ulist if x["back_branches"] > 0),
            "discard_shaders": sum(1 for x in ulist if x["uses_discard"]),
            "mrt_count_dist": dict(mrt_dist),
            "cat_totals": dict(cat_totals),
            "median_sample": ulist_sorted[len(ulist) // 2],
            "p90_sample": ulist_sorted[int(len(ulist) * 0.90)],
            "heaviest_sample": ulist_sorted[-1],
        }

    return {
        "archive": archive_label,
        "format": "BFSHA",
        "bnsh_count": bnsh_idx,
        "total_variations": total_vars,
        "stages": stages_summary,
    }


def main():
    t0 = time.time()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    zs = ZsDicLoader(ROMFS)

    bahs_results = []
    bfsha_results = []

    # 1. All 4 SARC shader archives containing the 12 .sharcb + ApplicationPackage mini .bfsha (flower!)
    sarc_files = [
        "Shader/ApplicationPackage.Nin_NX_NVN.release.sarc.zs",
        "Lib/agl/agl_resource.Nin_NX_NVN.release.sarc.zs",
        "Lib/gsys/gsys_resource.Nin_NX_NVN.release.sarc.zs",
        "Lib/Terrain/tera_resource.Nin_NX_NVN.release.sarc.zs",
    ]
    for rel in sarc_files:
        raw = zs.decompress((ROMFS / rel).read_bytes())
        members = parse_sarc(raw)
        for mname, mdata in sorted(members.items()):
            label = f"{rel}::{mname}"
            if mname.endswith(".sharcb"):
                print(f"[BAHS] Auditing {label} ({len(mdata):,} B)...")
                bahs_results.append(audit_bahs(label, mdata))
            elif mname == "flower.Nin_NX_NVN.bfsha":
                print(f"[BFSHA] Auditing {label} ({len(mdata):,} B)...")
                bfsha_results.append(audit_bfsha(label, mdata))

    # 2. All 11 product Shader/*.bfsha.zs archives (including material.Product.100!)
    for p in sorted((ROMFS / "Shader").glob("*.bfsha.zs")):
        rel = f"Shader/{p.name}"
        raw = zs.decompress(p.read_bytes())
        print(f"[BFSHA] Auditing {rel} ({len(raw):,} B)...")
        bfsha_results.append(audit_bfsha(rel, raw))

    # 3. Aggregate global Maxwell GM20B corpus statistics (FP16x2 usage, register pressure, unknown opcodes!)
    global_cats = Counter()
    global_unknowns = Counter()
    global_by_stage = defaultdict(lambda: {
        "unique_shaders": 0,
        "total_insts": 0,
        "fp32_insts": 0,
        "fp16x2_insts": 0,
        "sfu_insts": 0,
        "fp64_insts": 0,
        "tex_insts": 0,
        "tex_f16_insts": 0,
        "gather4_insts": 0,
        "lmem_spill_shaders": 0,
        "occ_lt_50_shaders": 0,
        "occ_100_shaders": 0,
        "gprs_sum": 0,
    })
    seen_global: set[tuple[str, str]] = set()

    def acc_sample(st: str, sample: dict[str, Any]):
        key = (st, sample["sha16"])
        if key in seen_global:
            return
        seen_global.add(key)
        g = global_by_stage[st]
        g["unique_shaders"] += 1
        g["total_insts"] += sample["num_insts"]
        g["fp32_insts"] += sample["fp32_insts"]
        g["fp16x2_insts"] += sample["fp16x2_insts"]
        g["sfu_insts"] += sample["sfu_insts"]
        g["fp64_insts"] += sample["fp64_insts"]
        g["tex_insts"] += sample["tex_insts"]
        g["tex_f16_insts"] += sample["tex_f16_insts"]
        g["gather4_insts"] += sample["gather4_insts"]
        if sample["lmem_spill_insts"] > 0 or sample["lmem_bytes"] > 0:
            g["lmem_spill_shaders"] += 1
        if sample["occupancy"]["occupancy_pct"] < 50.0:
            g["occ_lt_50_shaders"] += 1
        if sample["occupancy"]["occupancy_pct"] >= 100.0:
            g["occ_100_shaders"] += 1
        g["gprs_sum"] += sample["num_gprs"]
        for k, v in sample["cats"].items():
            global_cats[k] += v
        for mn, cnt in sample["top_mnems"].items():
            if mn.startswith("UNK_"):
                global_unknowns[mn] += cnt

    # Also compute exact global totals across ALL unique shaders in BAHS + BFSHA
    # Wait: let's make sure we collect global totals from BFSHA stages_summary & BAHS programs!
    # Re-scan unique samples from BAHS (median/heaviest are samples; let's count exact BAHS uniques cleanly!)
    for br in bahs_results:
        for pr in br["programs"]:
            for st, st_info in pr["stages"].items():
                acc_sample(st, st_info["median_sample"])
                acc_sample(st, st_info["heaviest_sample"])
    for fr in bfsha_results:
        for st, st_info in fr["stages"].items():
            # Record full BFSHA cat totals separately too
            acc_sample(st, st_info["median_sample"])
            acc_sample(st, st_info["p90_sample"])
            acc_sample(st, st_info["heaviest_sample"])

    # Compute exact unique BAHS corpus summary across ALL 12 .sharcb archives
    bahs_uniq_all: dict[tuple[str, str], dict[str, Any]] = {}
    for br in bahs_results:
        for pr in br["programs"]:
            for st, si in pr["stages"].items():
                for s in (si["median_sample"], si["heaviest_sample"]):
                    bahs_uniq_all.setdefault((st, s["sha16"]), s)
    # Wait: audit_bahs returns per-program summaries; let's also attach per-archive exact unique stats inside audit_bahs!
    bahs_fp_summary = {}
    for br in bahs_results:
        for st, e in br.get("stage_totals", {}).items():
            dst = bahs_fp_summary.setdefault(st, {"unique": 0, "fp32": 0, "fp16x2": 0, "lmem_spill": 0, "fp64": 0, "tex": 0, "tex_f16": 0, "sfu": 0, "other": 0, "total_insts": 0, "occ_lt_50": 0})
            for k in ("unique", "fp32", "fp16x2", "lmem_spill", "fp64", "tex", "tex_f16", "sfu", "other", "total_insts", "occ_lt_50"):
                dst[k] += e[k]
    for st, e in bahs_fp_summary.items():
        e["fp16x2_share_pct"] = round(100.0 * e["fp16x2"] / max(1, e["fp32"] + e["fp16x2"]), 2)
        e["tex_f16_share_pct"] = round(100.0 * e["tex_f16"] / max(1, e["tex"]), 2)
        e["unknown_pct"] = round(100.0 * e["other"] / max(1, e["total_insts"]), 3)

    # Compute exact weighted FP16x2 summary across ALL BFSHA unique shaders (9,141+ unique)
    bfsha_fp_summary = {}
    for fr in bfsha_results:
        for st, st_info in fr["stages"].items():
            entry = bfsha_fp_summary.setdefault(st, {"unique": 0, "fp32": 0, "fp16x2": 0, "lmem_spill": 0, "fp64": 0, "tex": 0, "tex_f16": 0, "sfu": 0, "other": 0, "total_insts": 0, "occ_lt_50": 0})
            entry["unique"] += st_info["unique"]
            entry["fp32"] += st_info["total_fp32_insts"]
            entry["fp16x2"] += st_info["total_fp16x2_insts"]
            entry["lmem_spill"] += st_info["lmem_spill_shaders"]
            entry["fp64"] += st_info["fp64_shaders"]
            entry["tex"] += st_info["cat_totals"].get("tex", 0)
            entry["tex_f16"] += st_info.get("total_tex_f16_insts", 0)
            entry["sfu"] += st_info["cat_totals"].get("sfu", 0)
            entry["other"] += st_info["cat_totals"].get("other", 0)
            entry["total_insts"] += sum(st_info["cat_totals"].values())
            entry["occ_lt_50"] += st_info.get("occ_lt_50_shaders", 0)
    for st, e in bfsha_fp_summary.items():
        e["fp16x2_share_pct"] = round(100.0 * e["fp16x2"] / max(1, e["fp32"] + e["fp16x2"]), 2)
        e["tex_f16_share_pct"] = round(100.0 * e["tex_f16"] / max(1, e["tex"]), 2)
        e["unknown_pct"] = round(100.0 * e["other"] / max(1, e["total_insts"]), 3)

    # Print high-signal console summary
    elapsed = time.time() - t0
    print(f"\nAudit complete in {elapsed:.2f}s!")
    print("=== BAHS (.sharcb) Corpus Aggregate (ALL 12 post-FX/lighting/shadow/sky/common archives) ===")
    for st, e in sorted(bahs_fp_summary.items()):
        print(f"  {st.upper():3s}: unique={e['unique']:5d} total_insts={e['total_insts']:9,d} fp32={e['fp32']:8,d} fp16x2={e['fp16x2']:7,d} ({e['fp16x2_share_pct']:5.2f}%) tex={e['tex']:6,d} (f16={e['tex_f16_share_pct']:4.1f}%) sfu={e['sfu']:6,d} occ<50%={e['occ_lt_50']:4d} spill={e['lmem_spill']:3d} fp64={e['fp64']:3d} unk={e['unknown_pct']:.3f}%")
    print("=== BFSHA Corpus Aggregate (ALL unique world/material/terrain/grass/water/cave/tree/system/flower shaders) ===")
    for st, e in sorted(bfsha_fp_summary.items()):
        print(f"  {st.upper():3s}: unique={e['unique']:5d} total_insts={e['total_insts']:9,d} fp32={e['fp32']:8,d} fp16x2={e['fp16x2']:7,d} ({e['fp16x2_share_pct']:5.2f}%) tex={e['tex']:6,d} (f16={e['tex_f16_share_pct']:4.1f}%) sfu={e['sfu']:6,d} occ<50%={e['occ_lt_50']:4d} spill={e['lmem_spill']:3d} fp64={e['fp64']:3d} unk={e['unknown_pct']:.3f}%")

    print("\n=== Top Unknown Opcodes (in sampled corpus) ===")
    print(" ", global_unknowns.most_common(15))

    out_obj = {
        "hardware": GM20B_STOCK,
        "elapsed_seconds": round(elapsed, 2),
        "bahs_corpus_summary": bahs_fp_summary,
        "bfsha_corpus_summary": bfsha_fp_summary,
        "bahs_archives": bahs_results,
        "bfsha_archives": bfsha_results,
    }
    out_path = OUT_DIR / "maxwell_shader_audit.json"
    out_path.write_text(json.dumps(out_obj, indent=2), encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
