#!/usr/bin/env python3
"""
End-to-end ARM64 Unicorn CPU emulation test for compiled totk-engine-hook v2.0 (subsdk1 NSO0).

Proves on real compiled ARM64 machine code (ZERO mocks of plugin code):
  1. Exact Switch rtld relocation (DT_RELACOUNT R_AARCH64_RELATIVE) at 64-bit ASLR base
     + .bss zeroing + 0xD0-byte rtld::ModuleObject preservation + DT_INIT discovery
     (main v1.0.0 + aligned_alloc, sdk + nvnBootstrapLoader + SetCpuBoostMode + GetPerformanceMode).
  2. nvnBootstrapLoader & nvnDeviceGetProcAddress hook all 24 NVN procs & cache 18 helpers.
  3. Tegra GOB Texture Audit + Top-8 Live Tegra GOB Offender Table (0x360..0x4FF).
  4. Separated Outdoor Directional Sun (layers==3, D32F) vs Cave Point-Light (layers==2/4)
     Shadow Detection: shadow_amort_mode=1 ONLY skips sun cascades 1 & 2, NEVER cave point lights!
  5. Live Hot-Toggles (AF16x, global LOD bias, anti-20fps-cliff present_interval_override=-1).
  6. Selective terrain_lod_bias_override (-0.4f): sharpens tiled mipmapped world/terrain samplers
     ONLY, leaving CLAMP_TO_EDGE / non-mipmapped bloom, reflection, and UI samplers 100% untouched!
  7. STRICT 4 KiB GUARD-PAGE FAULT TEST for NEON SIMD strcmp & strncmp:
     - Tests every single byte offset 0xFE0..0xFFF right up to an UNMAPPED 0x1000 guard page,
     - All 16x16 relative misalignments across 48B strings, cross-page strings, unsigned 0x80..0xFF,
       and strncmp edge lengths (0, 1, 15, 16, 17, 31, 32, 1000) across multiple tpidrro_el0 threads!
  8. NVN Hardware GPU Pass Timer end-to-end (lazy 4 KiB HOS-Heap aligned_alloc + 0x22 pool,
     4-frame retired timestamp ring, exact gpu_shadow_us / gpu_world_us / gpu_post_us / gpu_frame_us,
     phase guard preventing late UI 3D depth passes from stretching Shadow/World!).
  9. Official nn::oe::SetCpuBoostMode FastLoad duration tracking + auto-FastLoad on 0-draw fades.
 10. Auto-Adaptive Clock / Headroom Governor (nn::oe::GetPerformanceMode safe post-init polling,
     detected_perf_tier 0..3, Mode 1 Auto-Stock-Smart hysteresis, Mode 2 Auto-OC-Dynamic60 30<->60).
 11. Secondary v1.0.0 writable .bss fallback (totk_hook_on_nvn_loaded).
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import lz4.block
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_S0,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_TPIDRRO_EL0,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_W2,
    UC_ARM64_REG_W3,
    UC_ARM64_REG_W4,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
)

# Realistic 64-bit Switch ASLR layout
RTLD_BASE     = 0x7100000000
MAIN_BASE     = 0x7100010000
MAIN_TEXTSZ   = 0x02AA7000
SUB1_BASE     = 0x7108000000
SDK_BASE      = 0x7109000000
STUB_BASE     = 0x710A000000
STACK_BASE    = 0x710B000000
STACK_SIZE    = 0x00020000
DATA_SCRATCH  = 0x710C000000
GUARD_PAGE_A  = 0x710D000000  # 4 KiB mapped [0x710D000000..0x710D001000); 0x710D001000 UNMAPPED!
CROSS_PAGE_B  = 0x710E000000  # 8 KiB mapped [0x710E000000..0x710E002000) for cross-page tests
GPU_HEAP_BASE = 0x710F000000  # 16 KiB HOS Heap returned by mock main::aligned_alloc
GPU_VA_BASE   = 0x0000004000000000
RET_SENTINEL  = 0x710A00F000


def elf_sysv_hash(name: str) -> int:
    h = 0
    for ch in name.encode("ascii"):
        h = ((h << 4) + ch) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= (g >> 24)
        h &= (~g & 0xFFFFFFFF)
    return h


def elf_gnu_hash(name: str) -> int:
    h = 5381
    for ch in name.encode("ascii"):
        h = ((h << 5) + h + ch) & 0xFFFFFFFF
    return h


def build_gnu_hash_only_mod0_image(export_syms: list[tuple[str, int]]) -> bytearray:
    """Build a Switch SDK 21.4.1 (v1.4.3 sdk) MOD0 image with ONLY DT_GNU_HASH (NO DT_HASH!)."""
    img = bytearray(0x4000)
    struct.pack_into("<II", img, 0, 0xD503201F, 8)
    dyn_off = 0x2000
    struct.pack_into("<4siiiiii", img, 8, b"MOD0", dyn_off - 8, 0x3000 - 8, 0x3200 - 8, 0, 0, 0x3000 - 8)

    nbuckets = 4
    symoffset = 1
    bloom_size = 2
    bloom_shift = 26

    # Sort symbols by GNU hash bucket (required by ELF DT_GNU_HASH spec!)
    grouped = sorted(export_syms, key=lambda kv: elf_gnu_hash(kv[0]) % nbuckets)
    strtab = bytearray(b"\x00")
    syms = [(0, 0, 0, 0, 0, 0)]
    bloom = [0] * bloom_size
    buckets = [0] * nbuckets
    chains = []

    for idx, (sym_name, sym_val) in enumerate(grouped, start=symoffset):
        name_off = len(strtab)
        strtab += sym_name.encode("ascii") + b"\x00"
        syms.append((name_off, 0x12, 0, 1, sym_val, 0x20))
        h = elf_gnu_hash(sym_name)
        b = h % nbuckets
        if buckets[b] == 0:
            buckets[b] = idx
        bloom[(h // 64) % bloom_size] |= (1 << (h & 63)) | (1 << ((h >> bloom_shift) & 63))
        chains.append(h & ~1)

    # Mark end-of-chain bit (bit 0) for the last entry in each bucket
    for i in range(len(grouped)):
        cur_b = elf_gnu_hash(grouped[i][0]) % nbuckets
        nxt_b = (elf_gnu_hash(grouped[i + 1][0]) % nbuckets) if (i + 1 < len(grouped)) else -1
        if cur_b != nxt_b:
            chains[i] |= 1

    # Write DT_GNU_HASH @ 0x1000, DT_SYMTAB @ 0x1100, DT_STRTAB @ 0x1200
    pos = 0x1000
    struct.pack_into("<IIII", img, pos, nbuckets, symoffset, bloom_size, bloom_shift)
    pos += 16
    for w in bloom:
        struct.pack_into("<Q", img, pos, w)
        pos += 8
    for b in buckets:
        struct.pack_into("<I", img, pos, b)
        pos += 4
    for c in chains:
        struct.pack_into("<I", img, pos, c)
        pos += 4

    for i, s in enumerate(syms):
        struct.pack_into("<IBBHQQ", img, 0x1100 + i * 24, *s)
    img[0x1500 : 0x1500 + len(strtab)] = strtab

    dyn = [
        (0x6FFFFEF5, 0x1000),  # DT_GNU_HASH ONLY (NO DT_HASH!)
        (5, 0x1500),           # DT_STRTAB
        (6, 0x1100),           # DT_SYMTAB
        (10, len(strtab)),
        (11, 24),
        (0, 0),
    ]
    for i, (t, v) in enumerate(dyn):
        struct.pack_into("<QQ", img, dyn_off + i * 16, t, v)
    return img


def load_nso_image(nso_path: Path):
    raw = nso_path.read_bytes()
    assert raw[:4] == b"NSO0"
    flags = struct.unpack_from("<I", raw, 0x0C)[0]
    t_foff, t_moff, t_size = struct.unpack_from("<III", raw, 0x10)
    r_foff, r_moff, r_size = struct.unpack_from("<III", raw, 0x20)
    d_foff, d_moff, d_size = struct.unpack_from("<III", raw, 0x30)
    bss_size = struct.unpack_from("<I", raw, 0x3C)[0]
    t_csize, r_csize, d_csize = struct.unpack_from("<III", raw, 0x60)

    memsz = (d_moff + d_size + bss_size + 0xFFF) & ~0xFFF
    image = bytearray(memsz)
    for foff, moff, dsz, csz, bit in [
        (t_foff, t_moff, t_size, t_csize, 0),
        (r_foff, r_moff, r_size, r_csize, 1),
        (d_foff, d_moff, d_size, d_csize, 2),
    ]:
        chunk = raw[foff : foff + csz]
        dec = lz4.block.decompress(chunk, uncompressed_size=dsz) if (flags & (1 << bit)) else chunk
        image[moff : moff + dsz] = dec
    return image, (t_moff, t_size, r_moff, r_size, d_moff, d_size, bss_size)


def build_minimal_mod0_image(export_syms: list[tuple[str, int]] | None = None) -> bytearray:
    """Build a valid minimal Switch MOD0 NSO image exporting 0..N GLOBAL symbols."""
    img = bytearray(0x4000)
    struct.pack_into("<II", img, 0, 0xD503201F, 8)
    dyn_off = 0x2000
    struct.pack_into("<4siiiiii", img, 8, b"MOD0", dyn_off - 8, 0x3000 - 8, 0x3200 - 8, 0, 0, 0x3000 - 8)

    strtab = bytearray(b"\x00")
    syms = [(0, 0, 0, 0, 0, 0)]
    for sym_name, sym_val in (export_syms or []):
        name_off = len(strtab)
        strtab += sym_name.encode("ascii") + b"\x00"
        syms.append((name_off, 0x12, 0, 1, sym_val, 0x20))

    nbucket = 8
    nchain = len(syms)
    buckets = [0] * nbucket
    chains = [0] * nchain
    for idx, (sym_name, _) in enumerate(export_syms or [], start=1):
        b = elf_sysv_hash(sym_name) % nbucket
        chains[idx] = buckets[b]
        buckets[b] = idx

    struct.pack_into(f"<II{nbucket}I{nchain}I", img, 0x1000, nbucket, nchain, *buckets, *chains)
    for i, s in enumerate(syms):
        struct.pack_into("<IBBHQQ", img, 0x1100 + i * 24, *s)
    img[0x1500 : 0x1500 + len(strtab)] = strtab

    dyn = [
        (4, 0x1000),  # DT_HASH
        (5, 0x1500),  # DT_STRTAB
        (6, 0x1100),  # DT_SYMTAB
        (10, len(strtab)),
        (11, 24),
        (0, 0),
    ]
    for i, (t, v) in enumerate(dyn):
        struct.pack_into("<QQ", img, dyn_off + i * 16, t, v)
    return img


def ref_strcmp(a: bytes, b: bytes) -> int:
    for ca, cb in zip(a, b):
        if ca != cb:
            return ca - cb
        if ca == 0:
            return 0
    return 0


def ref_strncmp(a: bytes, b: bytes, n: int) -> int:
    for i in range(n):
        ca = a[i]
        cb = b[i]
        if ca != cb:
            return ca - cb
        if ca == 0:
            return 0
    return 0


def s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def run_test(nso_path: Path) -> None:
    image, (t_moff, t_size, r_moff, r_size, d_moff, d_size, bss_size) = load_nso_image(nso_path)

    # Replay exact Switch rtld relocation + BSS zeroing + ModuleObject fill on image
    mod0_off = struct.unpack_from("<I", image, 4)[0]
    dyn_rel, bss_s_rel, bss_e_rel, _, _, mod_obj_rel = struct.unpack_from("<iiiiii", image, mod0_off + 4)
    dyn_va = mod0_off + dyn_rel
    bss_s_va = mod0_off + bss_s_rel
    bss_e_va = mod0_off + bss_e_rel
    mod_obj_va = mod0_off + mod_obj_rel

    dyn = {}
    pos = dyn_va
    while True:
        tag, val = struct.unpack_from("<QQ", image, pos)
        if tag == 0:
            break
        dyn[tag] = val
        pos += 16

    image[bss_s_va:bss_e_va] = b"\x00" * (bss_e_va - bss_s_va)
    image[mod_obj_va : mod_obj_va + 0xD0] = b"\xA5" * 0xD0
    rela_va = dyn[7]
    relacount = dyn[0x6FFFFFF9]
    for i in range(relacount):
        r_off, r_info, r_add = struct.unpack_from("<QQq", image, rela_va + i * 24)
        assert (r_info & 0xFFFFFFFF) == 0x403
        struct.pack_into("<Q", image, r_off, SUB1_BASE + r_add)

    symtab_va, strtab_va, strsz = dyn[6], dyn[5], dyn[10]
    _, nchain = struct.unpack_from("<II", image, dyn[4])
    exports = {}
    for idx in range(1, nchain):
        st_name, st_info, _, st_shndx, st_val, _ = struct.unpack_from("<IBBHQQ", image, symtab_va + idx * 24)
        if st_shndx != 0 and (st_info >> 4) != 0:
            end = image.find(b"\x00", strtab_va + st_name, strtab_va + strsz)
            sname = bytes(image[strtab_va + st_name : end]).decode("ascii")
            exports[sname] = SUB1_BASE + st_val

    init_va = SUB1_BASE + dyn[12]
    shared_va = exports["g_totk_hook_shared"]
    boot_va = exports["nvnBootstrapLoader"]
    fallback_va = exports["totk_hook_on_nvn_loaded"]
    strcmp_va = exports["strcmp"]
    strncmp_va = exports["strncmp"]
    boost_hook_va = exports["_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE"]
    mount_hook_va = exports["_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE"]
    unmount_hook_va = exports["_ZN2nn2fs7UnmountEPKc"]
    ui_open_va = exports["totk_ui_on_options_open"]
    ui_get_prof_va = exports["totk_ui_get_profile"]
    ui_set_prof_va = exports["totk_ui_set_profile"]
    ui_is_oc_va = exports["totk_ui_is_oc_detected"]
    ui_mhz_va = exports["totk_ui_get_measured_cpu_mhz"]

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu.reg_write(UC_ARM64_REG_TPIDRRO_EL0, 0x7100000200)

    mu.mem_map(SUB1_BASE, len(image))
    mu.mem_write(SUB1_BASE, bytes(image))

    rtld_img = build_minimal_mod0_image()
    mu.mem_map(RTLD_BASE, 0x4000)
    mu.mem_write(RTLD_BASE, bytes(rtld_img))

    # Mock main exporting aligned_alloc + v1.0.0 signature page + NVN .bss table
    main_alloc_off = 0x200
    main_hdr = build_minimal_mod0_image([("aligned_alloc", main_alloc_off)])
    mu.mem_map(MAIN_BASE, 0x4000)
    mu.mem_write(MAIN_BASE, bytes(main_hdr))
    mu.mem_write(MAIN_BASE + main_alloc_off, struct.pack("<I", 0xD65F03C0))  # ret
    mu.mem_map(MAIN_BASE + 0x008F6000, 0x2000)
    mu.mem_write(MAIN_BASE + 0x008F6BEC, struct.pack("<II", 0xD10183FF, 0xA9027BFD))  # unpatched stock VFRMgr::update
    mu.mem_map(MAIN_BASE + 0x00E9D000, 0x2000)
    mu.mem_write(MAIN_BASE + 0x00E9D530, struct.pack("<I", 0x94701F2C))  # v1.0.0 signature!
    mu.mem_map(MAIN_BASE + 0x04597000, 0x3000)

    # Mock sdk exporting nvnBootstrapLoader, OE, and all nn::fs symbols
    sdk_syms_list = [
        ("nvnBootstrapLoader", 0x100),
        ("_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE", 0x140),
        ("_ZN2nn2oe18GetPerformanceModeEv", 0x180),
        ("_ZN2nn2oe27SetPerformanceConfigurationENS0_15PerformanceModeEi", 0x1C0),
        ("_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE", 0x200),
        ("_ZN2nn2fs7UnmountEPKc", 0x240),
        ("_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc", 0x280),
        ("_ZN2nn2fs10CreateFileEPKcl", 0x2C0),
        ("_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci", 0x300),
        ("_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm", 0x340),
        ("_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE", 0x380),
        ("_ZN2nn2fs9FlushFileENS0_10FileHandleE", 0x3C0),
        ("_ZN2nn2fs9CloseFileENS0_10FileHandleE", 0x400),
        ("_ZN2nn2fs6CommitEPKc", 0x440),
        ("_ZN2nn2oe18GetDesiredLanguageEv", 0x480),
    ]
    sdk_img = build_minimal_mod0_image(sdk_syms_list)
    mu.mem_map(SDK_BASE, 0x4000)
    mu.mem_write(SDK_BASE, bytes(sdk_img))
    for _, off in sdk_syms_list:
        mu.mem_write(SDK_BASE + off, struct.pack("<I", 0xD65F03C0))

    mu.mem_map(STUB_BASE, 0x10000)
    for off in range(0, 0x10000, 4):
        mu.mem_write(STUB_BASE + off, struct.pack("<I", 0xD65F03C0))

    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(DATA_SCRATCH, 0x10000)
    mu.mem_map(GUARD_PAGE_A, 0x1000)   # Intentionally ONLY 1 page -> GUARD_PAGE_A + 0x1000 is UNMAPPED!
    mu.mem_map(CROSS_PAGE_B, 0x2000)   # 2 contiguous pages for cross-page NEON tests
    mu.mem_map(GPU_HEAP_BASE, 0x4000)  # HOS Heap backing for NVN timer pool

    vmap = [
        (0x0, RTLD_BASE, 0, 0),
        (RTLD_BASE, 0x2000, 3, 5),
        (RTLD_BASE + 0x2000, 0x2000, 3, 1),
        (RTLD_BASE + 0x4000, MAIN_BASE - (RTLD_BASE + 0x4000), 0, 0),
        (MAIN_BASE, MAIN_TEXTSZ, 3, 5),
        (MAIN_BASE + MAIN_TEXTSZ, SUB1_BASE - (MAIN_BASE + MAIN_TEXTSZ), 0, 0),
        (SUB1_BASE, (t_size + 0xFFF) & ~0xFFF, 3, 5),
        (SUB1_BASE + ((t_size + 0xFFF) & ~0xFFF), len(image) - ((t_size + 0xFFF) & ~0xFFF), 3, 3),
        (SUB1_BASE + len(image), SDK_BASE - (SUB1_BASE + len(image)), 0, 0),
        (SDK_BASE, 0x2000, 3, 5),
        (SDK_BASE + 0x2000, 0x2000, 3, 1),
        (SDK_BASE + 0x4000, 0x1000000000, 0, 0),
    ]

    stub_fns = [
        "nvnDeviceInitialize",
        "nvnDeviceGetProcAddress",
        "nvnDeviceGetTimestampInNanoseconds",
        "nvnQueuePresentTexture",
        "nvnCommandBufferBeginRecording",
        "nvnCommandBufferEndRecording",
        "nvnCommandBufferSetRenderTargets",
        "nvnCommandBufferClearDepthStencil",
        "nvnCommandBufferSetScissor",
        "nvnCommandBufferDrawElements",
        "nvnCommandBufferDrawElementsBaseVertex",
        "nvnCommandBufferDrawElementsInstanced",
        "nvnCommandBufferDrawArrays",
        "nvnCommandBufferDrawArraysInstanced",
        "nvnCommandBufferReportCounter",
        "nvnTextureBuilderSetSize2D",
        "nvnTextureBuilderSetSize3D",
        "nvnTextureBuilderSetTarget",
        "nvnTextureInitialize",
        "nvnTextureGetStorageSize",
        "nvnTextureGetWidth",
        "nvnTextureGetHeight",
        "nvnTextureGetDepth",
        "nvnTextureGetLevels",
        "nvnTextureGetFormat",
        "nvnTextureGetTarget",
        "nvnTextureViewGetLayers",
        "nvnSamplerBuilderSetMaxAnisotropy",
        "nvnSamplerBuilderSetLodBias",
        "nvnSamplerBuilderGetMinMagFilter",
        "nvnSamplerBuilderGetWrapMode",
        "nvnSamplerBuilderGetLodClamp",
        "nvnWindowSetPresentInterval",
        "nvnWindowBuilderSetTextures",
        "nvnProgramSetShaders",
        "nvnMemoryPoolBuilderSetDefaults",
        "nvnMemoryPoolBuilderSetDevice",
        "nvnMemoryPoolBuilderSetFlags",
        "nvnMemoryPoolBuilderSetStorage",
        "nvnMemoryPoolInitialize",
        "nvnMemoryPoolMap",
        "nvnMemoryPoolGetBufferAddress",
        "nvnMemoryPoolGetSize",
        "nvnSyncInitialize",
        "nvnSyncFinalize",
        "nvnQueueFenceSync",
        "nvnSyncWait",
        "nvnUnknownProc",
    ]
    stub_va_by_name = {nm: STUB_BASE + (i + 1) * 0x40 for i, nm in enumerate(stub_fns)}
    stub_name_by_va = {v: k for k, v in stub_va_by_name.items()}
    main_alloc_va = MAIN_BASE + main_alloc_off
    sdk_va_by_name = {nm: SDK_BASE + off for nm, off in sdk_syms_list}
    sdk_name_by_va = {v: k for k, v in sdk_va_by_name.items()}

    real_calls = []
    mock_tex_meta = {}
    mock_view_layers = {}
    mock_pool_size = {}
    mock_sampler_cfg = {}
    mock_perf_mode = [0]             # 0=Handheld, 1=Docked
    perf_mode_calls = [0]
    perf_cfg_calls = []              # list of (mode, cfg)
    mock_desired_lang = [0x7572]     # "ru" (0x7572ULL)
    desired_lang_calls = [0]
    pool_builder_state = {}          # builder -> {flags, storage, size}
    timer_pool_cpu_va = [0]
    fake_gpu_ns = [1_000_000_000]    # synthetic GPU clock in nanoseconds
    fake_tick = [19_200_000 * 10]    # 10s at 19.2 MHz
    mock_cpu_bench_ticks = [617]     # 617 ticks @ 19.2 MHz == 1020 MHz Stock!
    mock_sync_wait_ticks = [19200]   # 1.0 ms synthetic nvnSyncWait duration
    mock_sync_wait_result = [1]      # NVN_SYNC_WAIT_RESULT_CONDITION_SATISFIED
    sleep_calls = []                 # list of ns passed to svc #0x0b (svcSleepThread)
    vfs_mounted = [False]
    vfs_files: dict[str, bytearray] = {}
    vfs_handles: dict[int, tuple[str, int]] = {}
    vfs_next_fd = [1]
    vfs_commits = [0]

    def read_cstr(uc: Uc, va: int) -> str:
        buf = uc.mem_read(va, 96)
        end = buf.find(b"\x00")
        return bytes(buf[: end if end >= 0 else 96]).decode("ascii")

    def hook_code(uc: Uc, address: int, size: int, _user):
        if SUB1_BASE <= address < SUB1_BASE + t_size:
            word = struct.unpack("<I", uc.mem_read(address, 4))[0]
            if word == 0xD53BE020:  # mrs x0, cntpct_el0
                uc.reg_write(UC_ARM64_REG_X0, fake_tick[0])
                uc.reg_write(UC_ARM64_REG_PC, address + 4)
            elif word == 0xD53BE022:  # mrs x2, cntpct_el0 (start of totk_bench_cpu_chain_ticks)
                uc.reg_write(UC_ARM64_REG_X2, fake_tick[0])
                uc.reg_write(UC_ARM64_REG_PC, address + 4)
            elif word == 0xD53BE023:  # mrs x3, cntpct_el0 (end of totk_bench_cpu_chain_ticks)
                uc.reg_write(UC_ARM64_REG_X3, fake_tick[0] + mock_cpu_bench_ticks[0])
                uc.reg_write(UC_ARM64_REG_PC, address + 4)
            return

        if address == main_alloc_va:
            align = uc.reg_read(UC_ARM64_REG_X0)
            sz = uc.reg_read(UC_ARM64_REG_X1)
            assert align == 4096 and sz == 4096, f"Unexpected aligned_alloc({align}, {sz})"
            real_calls.append(("main::aligned_alloc", align, sz))
            uc.reg_write(UC_ARM64_REG_X0, GPU_HEAP_BASE)
            return

        if address in sdk_name_by_va:
            snm = sdk_name_by_va[address]
            if snm == "nvnBootstrapLoader":
                name = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                real_calls.append(("sdk::nvnBootstrapLoader", name))
                uc.reg_write(UC_ARM64_REG_X0, stub_va_by_name.get(name, 0))
            elif snm == "_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE":
                real_calls.append(("sdk::SetCpuBoostMode", uc.reg_read(UC_ARM64_REG_W0)))
            elif snm == "_ZN2nn2oe18GetPerformanceModeEv":
                perf_mode_calls[0] += 1
                uc.reg_write(UC_ARM64_REG_W0, mock_perf_mode[0])
            elif snm == "_ZN2nn2oe18GetDesiredLanguageEv":
                desired_lang_calls[0] += 1
                uc.reg_write(UC_ARM64_REG_X0, mock_desired_lang[0])
            elif snm == "_ZN2nn2oe27SetPerformanceConfigurationENS0_15PerformanceModeEi":
                pm = uc.reg_read(UC_ARM64_REG_W0)
                pc = uc.reg_read(UC_ARM64_REG_W1)
                assert pm in (0, 1) and pc in (0x00010001, 0x00020003, 0x00020004, 0x92220008), (
                    f"INVALID SetPerformanceConfiguration({pm}, 0x{pc:x}) would ABORT on Switch!"
                )
                perf_cfg_calls.append((pm, pc))
            elif snm == "_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE":
                mname = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                if mname == "save":
                    vfs_mounted[0] = True
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs7UnmountEPKc":
                mname = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                if mname == "save":
                    vfs_mounted[0] = False
            elif snm == "_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc":
                out_t = uc.reg_read(UC_ARM64_REG_X0)
                path = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
                assert vfs_mounted[0], f"nn::fs::GetEntryType('{path}') BEFORE MountSaveData('save') -> ABORT!"
                assert path == "save:/totk_remaster.cfg", f"Unexpected save path touched: {path}"
                if path in vfs_files:
                    uc.mem_write(out_t, struct.pack("<I", 1))
                    uc.reg_write(UC_ARM64_REG_W0, 0)
                else:
                    uc.reg_write(UC_ARM64_REG_W0, 0x202)
            elif snm == "_ZN2nn2fs10CreateFileEPKcl":
                path = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                sz = uc.reg_read(UC_ARM64_REG_X1)
                assert vfs_mounted[0], "nn::fs::CreateFile before MountSaveData('save') -> ABORT!"
                assert path == "save:/totk_remaster.cfg" and sz == 16
                vfs_files[path] = bytearray(sz)
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci":
                out_fh = uc.reg_read(UC_ARM64_REG_X0)
                path = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
                mode = uc.reg_read(UC_ARM64_REG_W2)
                assert vfs_mounted[0], "nn::fs::OpenFile before MountSaveData('save') -> ABORT!"
                assert path == "save:/totk_remaster.cfg"
                if path not in vfs_files:
                    uc.reg_write(UC_ARM64_REG_W0, 0x202)
                else:
                    fd = vfs_next_fd[0]
                    vfs_next_fd[0] += 1
                    vfs_handles[fd] = (path, mode)
                    uc.mem_write(out_fh, struct.pack("<Q", fd))
                    uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm":
                out_sz = uc.reg_read(UC_ARM64_REG_X0)
                fd = uc.reg_read(UC_ARM64_REG_X1)
                off = uc.reg_read(UC_ARM64_REG_X2)
                buf = uc.reg_read(UC_ARM64_REG_X3)
                sz = uc.reg_read(UC_ARM64_REG_X4)
                path, _ = vfs_handles[fd]
                chunk = bytes(vfs_files[path][off : off + sz])
                uc.mem_write(buf, chunk)
                uc.mem_write(out_sz, struct.pack("<Q", len(chunk)))
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE":
                fd = uc.reg_read(UC_ARM64_REG_X0)
                off = uc.reg_read(UC_ARM64_REG_X1)
                buf = uc.reg_read(UC_ARM64_REG_X2)
                sz = uc.reg_read(UC_ARM64_REG_X3)
                path, mode = vfs_handles[fd]
                assert (mode & 2) != 0
                data = bytes(uc.mem_read(buf, sz))
                vfs_files[path][off : off + sz] = data
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs9FlushFileENS0_10FileHandleE":
                assert uc.reg_read(UC_ARM64_REG_X0) in vfs_handles
                uc.reg_write(UC_ARM64_REG_W0, 0)
            elif snm == "_ZN2nn2fs9CloseFileENS0_10FileHandleE":
                vfs_handles.pop(uc.reg_read(UC_ARM64_REG_X0), None)
            elif snm == "_ZN2nn2fs6CommitEPKc":
                mname = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X0))
                assert vfs_mounted[0] and mname == "save"
                vfs_commits[0] += 1
                uc.reg_write(UC_ARM64_REG_W0, 0)
            return

        if address in stub_name_by_va:
            fn = stub_name_by_va[address]
            if fn == "nvnDeviceGetProcAddress":
                name = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
                uc.reg_write(UC_ARM64_REG_X0, stub_va_by_name.get(name, 0))
                return
            elif fn == "nvnDeviceInitialize":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X0)))
                uc.reg_write(UC_ARM64_REG_W0, 1)
                return
            elif fn == "nvnDeviceGetTimestampInNanoseconds":
                cdata_va = uc.reg_read(UC_ARM64_REG_X1)
                _cnt, ts_ns = struct.unpack("<QQ", uc.mem_read(cdata_va, 16))
                uc.reg_write(UC_ARM64_REG_X0, ts_ns)
                return
            elif fn == "nvnMemoryPoolBuilderSetDefaults":
                pool_builder_state[uc.reg_read(UC_ARM64_REG_X0)] = {}
                return
            elif fn == "nvnMemoryPoolBuilderSetDevice":
                pool_builder_state.setdefault(uc.reg_read(UC_ARM64_REG_X0), {})["dev"] = uc.reg_read(UC_ARM64_REG_X1)
                return
            elif fn == "nvnMemoryPoolBuilderSetFlags":
                pool_builder_state.setdefault(uc.reg_read(UC_ARM64_REG_X0), {})["flags"] = uc.reg_read(UC_ARM64_REG_W1)
                return
            elif fn == "nvnMemoryPoolBuilderSetStorage":
                st = pool_builder_state.setdefault(uc.reg_read(UC_ARM64_REG_X0), {})
                st["storage"] = uc.reg_read(UC_ARM64_REG_X1)
                st["size"] = uc.reg_read(UC_ARM64_REG_X2)
                return
            elif fn == "nvnMemoryPoolInitialize":
                pool = uc.reg_read(UC_ARM64_REG_X0)
                bldr = uc.reg_read(UC_ARM64_REG_X1)
                if bldr in pool_builder_state:
                    st = pool_builder_state[bldr]
                    assert st.get("flags") == 0x22, f"Expected CPU_UNCACHED|GPU_CACHED (0x22), got {st}"
                    assert st.get("storage") == GPU_HEAP_BASE and st.get("size") == 4096
                    timer_pool_cpu_va[0] = st["storage"]
                real_calls.append((fn, pool))
                uc.reg_write(UC_ARM64_REG_W0, 1)
                return
            elif fn == "nvnMemoryPoolMap":
                uc.reg_write(UC_ARM64_REG_X0, timer_pool_cpu_va[0])
                return
            elif fn == "nvnMemoryPoolGetBufferAddress":
                uc.reg_write(UC_ARM64_REG_X0, GPU_VA_BASE)
                return
            elif fn == "nvnMemoryPoolGetSize":
                uc.reg_write(UC_ARM64_REG_X0, mock_pool_size.get(uc.reg_read(UC_ARM64_REG_X0), 0))
                return
            elif fn == "nvnCommandBufferReportCounter":
                ctype = uc.reg_read(UC_ARM64_REG_W1)
                gpu_addr = uc.reg_read(UC_ARM64_REG_X2)
                assert ctype == 0, f"Expected NVN_COUNTER_TYPE_TIMESTAMP (0), got {ctype}"
                if GPU_VA_BASE <= gpu_addr < GPU_VA_BASE + 4096 and timer_pool_cpu_va[0]:
                    off = gpu_addr - GPU_VA_BASE
                    uc.mem_write(timer_pool_cpu_va[0] + off, struct.pack("<QQ", 1, fake_gpu_ns[0]))
                real_calls.append((fn, ctype, gpu_addr))
                return
            elif fn == "nvnTextureInitialize":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X0)))
                uc.reg_write(UC_ARM64_REG_W0, 1)
                return
            elif fn == "nvnProgramSetShaders":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_W1)))
                uc.reg_write(UC_ARM64_REG_W0, 1)
                return
            elif fn == "nvnTextureGetWidth":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["w"])
                return
            elif fn == "nvnTextureGetHeight":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["h"])
                return
            elif fn == "nvnTextureGetDepth":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["d"])
                return
            elif fn == "nvnTextureGetLevels":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["levels"])
                return
            elif fn == "nvnTextureGetFormat":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["fmt"])
                return
            elif fn == "nvnTextureGetTarget":
                uc.reg_write(UC_ARM64_REG_W0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["target"])
                return
            elif fn == "nvnTextureGetStorageSize":
                uc.reg_write(UC_ARM64_REG_X0, mock_tex_meta[uc.reg_read(UC_ARM64_REG_X0)]["storage"])
                return
            elif fn == "nvnTextureViewGetLayers":
                vptr = uc.reg_read(UC_ARM64_REG_X0)
                p_min, p_num = uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)
                if vptr in mock_view_layers:
                    mn, nm = mock_view_layers[vptr]
                    uc.mem_write(p_min, struct.pack("<i", mn))
                    uc.mem_write(p_num, struct.pack("<i", nm))
                    uc.reg_write(UC_ARM64_REG_W0, 1)
                else:
                    uc.reg_write(UC_ARM64_REG_W0, 0)
                return
            elif fn == "nvnSamplerBuilderGetMinMagFilter":
                cfg = mock_sampler_cfg[uc.reg_read(UC_ARM64_REG_X0)]
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X1), struct.pack("<i", cfg["min"]))
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X2), struct.pack("<i", cfg["mag"]))
                return
            elif fn == "nvnSamplerBuilderGetWrapMode":
                cfg = mock_sampler_cfg[uc.reg_read(UC_ARM64_REG_X0)]
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X1), struct.pack("<i", cfg["ws"]))
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X2), struct.pack("<i", cfg["wt"]))
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X3), struct.pack("<i", cfg["wr"]))
                return
            elif fn == "nvnSamplerBuilderGetLodClamp":
                cfg = mock_sampler_cfg[uc.reg_read(UC_ARM64_REG_X0)]
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X1), struct.pack("<f", cfg["min_lod"]))
                uc.mem_write(uc.reg_read(UC_ARM64_REG_X2), struct.pack("<f", cfg["max_lod"]))
                return
            elif fn == "nvnCommandBufferSetRenderTargets":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_W1), uc.reg_read(UC_ARM64_REG_X4)))
                return
            elif fn == "nvnCommandBufferSetScissor":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_W1), uc.reg_read(UC_ARM64_REG_W2),
                                   uc.reg_read(UC_ARM64_REG_W3), uc.reg_read(UC_ARM64_REG_W4)))
                return
            elif fn == "nvnCommandBufferClearDepthStencil":
                real_calls.append((fn,))
                return
            elif fn == "nvnCommandBufferDrawElements":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_W3)))
                return
            elif fn == "nvnSamplerBuilderSetMaxAnisotropy":
                s0 = struct.unpack("<f", struct.pack("<I", uc.reg_read(UC_ARM64_REG_S0) & 0xFFFFFFFF))[0]
                real_calls.append((fn, s0))
                return
            elif fn == "nvnSamplerBuilderSetLodBias":
                s0 = struct.unpack("<f", struct.pack("<I", uc.reg_read(UC_ARM64_REG_S0) & 0xFFFFFFFF))[0]
                real_calls.append((fn, s0))
                return
            elif fn == "nvnWindowSetPresentInterval":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_W1)))
                return
            elif fn == "nvnQueuePresentTexture":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_W2)))
                return
            elif fn == "nvnSyncInitialize":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)))
                uc.reg_write(UC_ARM64_REG_W0, 1)
                return
            elif fn == "nvnSyncFinalize":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X0)))
                return
            elif fn == "nvnQueueFenceSync":
                real_calls.append((fn, uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_W2), uc.reg_read(UC_ARM64_REG_W3)))
                return
            elif fn == "nvnSyncWait":
                sync_p = uc.reg_read(UC_ARM64_REG_X0)
                t_ns = uc.reg_read(UC_ARM64_REG_X1)
                real_calls.append((fn, sync_p, t_ns))
                # Simulate 1.0 ms (19,200 ticks) GPU sync wait
                fake_tick[0] += 19200
                uc.reg_write(UC_ARM64_REG_W0, 1)  # NVN_SYNC_WAIT_RESULT_CONDITION_SATISFIED
                return
            else:
                real_calls.append((fn,))
                return

    def hook_intr(uc: Uc, intno: int, _user):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        insn = struct.unpack("<I", uc.mem_read(pc - 4, 4))[0]
        if insn == 0xD40000C1:  # svc #6 (svcQueryMemory)
            out_info = uc.reg_read(UC_ARM64_REG_X0)
            addr = uc.reg_read(UC_ARM64_REG_X2)
            found = None
            for base, sz, mtype, perm in vmap:
                if base <= addr < base + sz:
                    found = (base, sz, mtype, perm)
                    break
            if found is None:
                uc.reg_write(UC_ARM64_REG_W0, 0xCE01)
                return
            base, sz, mtype, perm = found
            uc.mem_write(out_info, struct.pack("<QQIIIIII", base, sz, mtype, 0, perm, 0, 0, 0))
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_W1, 0)
            return
        if insn == 0xD4000161:  # svc #0xb (svcSleepThread)
            ns = uc.reg_read(UC_ARM64_REG_X0)
            sleep_calls.append(ns)
            if ns > 0:
                fake_tick[0] += (ns * 12) // 625
            return
        raise RuntimeError(f"Unexpected interrupt {intno} at PC=0x{pc:x} insn=0x{insn:08x}")

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_INTR, hook_intr)

    def call_fn(va: int, args=(), f0: float | None = None) -> int:
        mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        mu.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
        regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]
        for r, val in zip(regs, args):
            mu.reg_write(r, val)
        if f0 is not None:
            mu.reg_write(UC_ARM64_REG_S0, struct.unpack("<I", struct.pack("<f", f0))[0])
        mu.emu_start(va, RET_SENTINEL, count=500000)
        return mu.reg_read(UC_ARM64_REG_X0)

    def put_str(off: int, s: str) -> int:
        va = DATA_SCRATCH + off
        mu.mem_write(va, s.encode("ascii") + b"\x00")
        return va

    # === TEST 1: Execute DT_INIT (_totk_subsdk_init) ===
    call_fn(init_va)
    hdr = struct.unpack("<IIIIQQQQIIII", mu.mem_read(shared_va, 64))
    magic, abi, sz, flags, self_b, main_b, sdk_b, sb_va, procs, hooks, dev_cnt, ver = hdr
    assert magic == 0x4B4F4854 and abi == 2 and sz == 2048
    assert self_b == SUB1_BASE and main_b == MAIN_BASE and sdk_b == SDK_BASE and sb_va == shared_va
    # Check bits: INIT(0), SDK(1), MAIN(2), V100(6), BOOST(9), ALIGNED_ALLOC(11), PERF_MODE(12), PERF_CFG(15), FS_READY(16) = 0x19A47
    # Stock main MUST NOT set DYNFPS_DETECTED (bit 13) or auto-enable hybrid_fps_cap!
    assert ver == 100 and (flags & 0x1BA47) == 0x19A47, f"Bad init flags=0x{flags:x} ver={ver}"
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 0, "Stock build must keep hybrid_fps_cap=0!"
    assert struct.unpack("<i", mu.mem_read(shared_va + 0x74, 4))[0] == 0, "Stock build must keep present_interval_override=0!"
    # CRITICAL: GetPerformanceMode / SetPerformanceConfiguration / nn::fs MUST NOT be called in DT_INIT!
    assert perf_mode_calls[0] == 0 and len(perf_cfg_calls) == 0, "OE IPC must NEVER be called during DT_INIT!"
    assert bytes(mu.mem_read(SUB1_BASE + mod_obj_va, 0xD0)) == b"\xA5" * 0xD0
    print(f"[PASS] Unicorn Test  1: DT_INIT clean (abi=2, sz=2048, flags=0x{flags:x}), ModuleObject intact, 0 early OE/FS IPC!")

    # === TEST 2: nvnBootstrapLoader & nvnDeviceGetProcAddress ===
    hook_dev_init = call_fn(boot_va, (put_str(0, "nvnDeviceInitialize"),))
    hook_get_proc = call_fn(boot_va, (put_str(0x40, "nvnDeviceGetProcAddress"),))
    passthrough_fn = call_fn(boot_va, (put_str(0x80, "nvnUnknownProc"),))
    assert SUB1_BASE <= hook_dev_init < SUB1_BASE + t_size
    assert SUB1_BASE <= hook_get_proc < SUB1_BASE + t_size
    assert passthrough_fn == stub_va_by_name["nvnUnknownProc"]
    assert (call_fn(hook_dev_init, (0x1000, 0x2000)) & 0xFF) == 1

    resolved_hooks = {}
    for pname in stub_fns:
        if pname == "nvnDeviceGetProcAddress":
            continue
        resolved_hooks[pname] = call_fn(hook_get_proc, (0x1000, put_str(0x100, pname)))
    hooks_installed = struct.unpack("<I", mu.mem_read(shared_va + 0x34, 4))[0]
    assert hooks_installed == 24, f"Expected 24 installed NVN hooks, got {hooks_installed}"
    print(f"[PASS] Unicorn Test  2: nvnBootstrapLoader & nvnLoadCProcs hooked all {hooks_installed}/24 NVN procs + 18 helpers!")

    # === TEST 3: Tegra GOB Texture Audit + Top-8 Live Offender Table (0x360..0x4FF) ===
    TEX_680 = 0x500001
    TEX_1024 = 0x500002
    TEX_900P = 0x500003
    TEX_PT6 = 0x500004
    TEX_PT2 = 0x500005
    TEX_SUN4 = 0x500006
    mock_tex_meta[TEX_680]  = {"w": 680,  "h": 680,  "d": 3, "levels": 1, "fmt": 0x34, "target": 4, "storage": 6291456}
    mock_tex_meta[TEX_1024] = {"w": 1024, "h": 1024, "d": 3, "levels": 1, "fmt": 0x34, "target": 4, "storage": 12582912}
    mock_tex_meta[TEX_900P] = {"w": 900,  "h": 506,  "d": 1, "levels": 1, "fmt": 0x25, "target": 1, "storage": 2097152}
    mock_tex_meta[TEX_PT6]  = {"w": 512,  "h": 512,  "d": 6, "levels": 1, "fmt": 0x34, "target": 4, "storage": 6291456}
    mock_tex_meta[TEX_PT2]  = {"w": 512,  "h": 512,  "d": 2, "levels": 1, "fmt": 0x34, "target": 4, "storage": 2097152}
    mock_tex_meta[TEX_SUN4] = {"w": 720,  "h": 720,  "d": 4, "levels": 1, "fmt": 0x34, "target": 4, "storage": 8388608}

    for t in (TEX_680, TEX_680, TEX_1024, TEX_900P, TEX_900P, TEX_900P):
        assert (call_fn(resolved_hooks["nvnTextureInitialize"], (t, 0x9000)) & 0xFF) == 1

    gob_seen, gob_mis = struct.unpack("<II", mu.mem_read(shared_va + 0x118, 8))
    gob_waste, tot_tex = struct.unpack("<QQ", mu.mem_read(shared_va + 0x120, 16))
    off_cnt, off_ovf = struct.unpack("<II", mu.mem_read(shared_va + 0x4E0, 8))
    assert gob_seen == 6 and gob_mis == 5 and off_cnt == 2 and off_ovf == 0
    off0 = struct.unpack("<IIIIIIQQQ", mu.mem_read(shared_va + 0x360, 48))
    off1 = struct.unpack("<IIIIIIQQQ", mu.mem_read(shared_va + 0x360 + 48, 48))
    w680 = 6291456 - 680 * 680 * 4 * 3
    w900 = 2097152 - 900 * 506 * 4
    assert off0 == (680, 680, 3, 0x34, 4, 2, w680, 6291456, w680 * 2), f"Bad offender 0: {off0}"
    assert off1 == (900, 506, 1, 0x25, 1, 3, w900, 2097152, w900 * 3), f"Bad offender 1: {off1}"
    assert gob_waste == (w680 * 2 + w900 * 3)

    POOL_A = 0x600001
    mock_pool_size[POOL_A] = 0x06000000
    assert (call_fn(resolved_hooks["nvnMemoryPoolInitialize"], (POOL_A, 0x9100)) & 0xFF) == 1
    tot_pool, max_pool = struct.unpack("<QQ", mu.mem_read(shared_va + 0x130, 16))
    assert tot_pool == 0x06000000 and max_pool == 0x06000000
    print(f"[PASS] Unicorn Test  3: Tegra GOB Top-8 offender table exact (680x680x3 x2 waste={w680:,}B, 900x506x1 x3 waste={w900:,}B)!")

    # === TEST 4: Separated Sun (layers==3) vs Cave Point-Light (layers==6 & 2) Shadow Amortization ===
    VIEW_L = [0x700000 + i for i in range(6)]
    for i, vp in enumerate(VIEW_L):
        mock_view_layers[vp] = (i, 1)
    CMDBUF = 0x800040
    # Temporarily disable GPU timer for pure shadow amortization test
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 0))
    mu.mem_write(shared_va + 0x70, struct.pack("<I", 1))  # shadow_amort_mode = 1

    for frame_i in range(4):
        real_calls.clear()
        # 3 outdoor sun cascades (680x680x3 D32F)
        for ci in range(3):
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_680, VIEW_L[ci]))
            call_fn(resolved_hooks["nvnCommandBufferClearDepthStencil"], (CMDBUF, 1, 0, 0), f0=1.0)
            call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 1200, 0x123400))
        # 6 cave cubemap point-light shadow faces (512x512x6 D32F) — MUST NEVER BE SKIPPED!
        for pi in range(6):
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_PT6, VIEW_L[pi]))
            call_fn(resolved_hooks["nvnCommandBufferClearDepthStencil"], (CMDBUF, 1, 0, 0), f0=1.0)
            call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 300, 0x123400))
        # 2 spot shadow slices (512x512x2 D32F) — MUST NEVER BE SKIPPED!
        for si in range(2):
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_PT2, VIEW_L[si]))
            call_fn(resolved_hooks["nvnCommandBufferClearDepthStencil"], (CMDBUF, 1, 0, 0), f0=1.0)
            call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 200, 0x123400))

        fake_tick[0] += 640000  # 33,333 us
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, frame_i % 3))

    upd = struct.unpack("<4I", mu.mem_read(shared_va + 0xD0, 16))
    skp = struct.unpack("<4I", mu.mem_read(shared_va + 0xE0, 16))
    sun_w, sun_h, sun_l, pt_passes, sun_passes = struct.unpack("<5I", mu.mem_read(shared_va + 0x16C, 20))
    assert upd[:3] == (4, 2, 1) and skp[:3] == (0, 2, 3), f"Bad sun amort: upd={upd}, skp={skp}"
    assert (sun_w, sun_h, sun_l) == (680, 680, 3)
    assert sun_passes == 3 and pt_passes == 8, f"Bad pass split: sun={sun_passes}, point={pt_passes}"
    # On frame 3: sun C1 & C2 skipped (1 sun clear+draw runs) + ALL 8 point-light clears+draws MUST run = 9!
    clears_f3 = [c for c in real_calls if c[0] == "nvnCommandBufferClearDepthStencil"]
    draws_f3 = [c for c in real_calls if c[0] == "nvnCommandBufferDrawElements"]
    assert len(clears_f3) == 9 and len(draws_f3) == 9, f"Cave point lights accidentally skipped! clears={len(clears_f3)}"
    assert perf_mode_calls[0] == 1, "GetPerformanceMode should have been polled cleanly once at frame 1!"
    print(f"[PASS] Unicorn Test  4: Sun (680x680x3) amortized {skp[:3]}; ALL 8 cave point-light shadows (512x6, 512x2) 100% preserved!")

    # Reset shadow_amort_mode = 0
    mu.mem_write(shared_va + 0x70, struct.pack("<I", 0))

    # === TEST 5: Live Hot-Toggles (AF16x, global LOD bias, anti-20fps-cliff) ===
    real_calls.clear()
    mu.mem_write(shared_va + 0x64, struct.pack("<I", 1))
    mu.mem_write(shared_va + 0x6C, struct.pack("<I", 1))
    mu.mem_write(shared_va + 0x74, struct.pack("<i", -1))
    call_fn(resolved_hooks["nvnSamplerBuilderSetMaxAnisotropy"], (0x1000,), f0=1.0)
    call_fn(resolved_hooks["nvnSamplerBuilderSetLodBias"], (0x1000,), f0=0.0)
    call_fn(resolved_hooks["nvnWindowSetPresentInterval"], (0x90002, 3))
    assert ("nvnSamplerBuilderSetMaxAnisotropy", 16.0) in real_calls
    assert ("nvnSamplerBuilderSetLodBias", -0.5) in real_calls
    assert ("nvnWindowSetPresentInterval", 2) in real_calls
    mu.mem_write(shared_va + 0x6C, struct.pack("<I", 0))  # turn off global LOD override
    mu.mem_write(shared_va + 0x74, struct.pack("<i", 0))
    print("[PASS] Unicorn Test  5: Live hot-toggles verified (AF 1->16x, LOD 0->-0.5, PresentInterval 3->2 anti-cliff)!")

    # === TEST 6: Selective terrain_lod_bias_override (-0.4f) ===
    real_calls.clear()
    mu.mem_write(shared_va + 0x94, struct.pack("<I", 1))  # terrain_lod_bias_override = 1 (-0.4f default)
    SB_TERRAIN = 0x2001
    SB_BLOOM   = 0x2002
    SB_UI      = 0x2003
    mock_sampler_cfg[SB_TERRAIN] = {"min": 5, "mag": 1, "ws": 1, "wt": 1, "wr": 1, "min_lod": 0.0, "max_lod": 12.0}
    mock_sampler_cfg[SB_BLOOM]   = {"min": 5, "mag": 1, "ws": 2, "wt": 2, "wr": 2, "min_lod": 0.0, "max_lod": 8.0}
    mock_sampler_cfg[SB_UI]      = {"min": 1, "mag": 1, "ws": 1, "wt": 1, "wr": 1, "min_lod": 0.0, "max_lod": 0.0}
    call_fn(resolved_hooks["nvnSamplerBuilderSetLodBias"], (SB_TERRAIN,), f0=0.0)
    call_fn(resolved_hooks["nvnSamplerBuilderSetLodBias"], (SB_BLOOM,), f0=0.0)
    call_fn(resolved_hooks["nvnSamplerBuilderSetLodBias"], (SB_UI,), f0=0.0)
    bias_calls = [round(c[1], 3) for c in real_calls if c[0] == "nvnSamplerBuilderSetLodBias"]
    terr_cnt = struct.unpack("<I", mu.mem_read(shared_va + 0x554, 4))[0]
    assert bias_calls == [-0.4, 0.0, 0.0] and terr_cnt == 1, f"Bad terrain bias filter: {bias_calls}, cnt={terr_cnt}"
    mu.mem_write(shared_va + 0x94, struct.pack("<I", 0))
    print("[PASS] Unicorn Test  6: Selective terrain_lod_bias (-0.4f) sharpened terrain ONLY; bloom & UI 100% untouched!")

    # === TEST 7: STRICT 4 KiB GUARD-PAGE FAULT TEST FOR NEON SIMD strcmp & strncmp ===
    # GUARD_PAGE_A + 0x1000 is UNMAPPED -> any 1-byte overread triggers Unicorn UC_ERR_READ_UNMAPPED!
    strcmp_cases = 0
    strncmp_cases = 0

    # 7A: Exhaustive page-end test across EVERY offset 0xFE0..0xFFF right up to UNMAPPED 0x1000!
    for off_a in range(0xFE0, 0x1000):
        max_len = 0x1000 - off_a - 1  # room for NUL at 0xFFF
        s_base = bytes((0x41 + (i % 26)) for i in range(max_len))
        # Test equal, diff at last byte before NUL, empty/prefix, and high-bit unsigned 0x80 vs 0x7F
        variants = [
            (s_base + b"\x00", s_base + b"\x00"),
            (s_base + b"\x00", (s_base[:-1] + b"\x7E" if max_len > 0 else b"A") + b"\x00"),
            ((s_base[:-1] + b"\x80" if max_len > 0 else b"\x80") + b"\x00",
             (s_base[:-1] + b"\x7F" if max_len > 0 else b"\x7F") + b"\x00"),
            (b"\x00", b"\x00"),
        ]
        for va_b in (0xFE0, off_a, 0xFF0, 0xFF1, 0xFFF):
            for ba, bb in variants:
                if off_a + len(ba) > 0x1000 or va_b + len(bb) > 0x1000:
                    continue
                # Put ba at GUARD_PAGE_A + off_a, bb at DATA_SCRATCH + va_b (and also reversed!)
                mu.mem_write(GUARD_PAGE_A + off_a, ba)
                mu.mem_write(DATA_SCRATCH + 0x2000 + (va_b & 0xFF), bb)
                # Switch thread slots via tpidrro_el0
                mu.reg_write(UC_ARM64_REG_TPIDRRO_EL0, 0x7100000000 + ((strcmp_cases & 3) << 9))
                got = s32(call_fn(strcmp_va, (GUARD_PAGE_A + off_a, DATA_SCRATCH + 0x2000 + (va_b & 0xFF))))
                exp = ref_strcmp(ba, bb)
                assert (got > 0) == (exp > 0) and (got < 0) == (exp < 0) and (got == 0) == (exp == 0), (
                    f"strcmp mismatch off_a=0x{off_a:x} got={got} exp={exp}"
                )
                strcmp_cases += 1

                # strncmp right up against guard page with various n! (write ba back before reverse overwrite)
                for n in (0, 1, 15, 16, 17, 32, 1000):
                    got_n = s32(call_fn(strncmp_va, (GUARD_PAGE_A + off_a, DATA_SCRATCH + 0x2000 + (va_b & 0xFF), n)))
                    exp_n = ref_strncmp(ba, bb, min(n, len(ba), len(bb)))
                    assert (got_n > 0) == (exp_n > 0) and (got_n < 0) == (exp_n < 0) and (got_n == 0) == (exp_n == 0), (
                        f"strncmp mismatch off_a=0x{off_a:x} n={n} got={got_n} exp={exp_n}"
                    )
                    strncmp_cases += 1

                # Reverse: second arg right against unmapped guard page!
                mu.mem_write(GUARD_PAGE_A + va_b, bb)
                mu.mem_write(DATA_SCRATCH + 0x2200 + (off_a & 0xFF), ba)
                got2 = s32(call_fn(strcmp_va, (DATA_SCRATCH + 0x2200 + (off_a & 0xFF), GUARD_PAGE_A + va_b)))
                assert (got2 > 0) == (exp > 0) and (got2 < 0) == (exp < 0) and (got2 == 0) == (exp == 0)
                strcmp_cases += 1
                got2_n = s32(call_fn(strncmp_va, (DATA_SCRATCH + 0x2200 + (off_a & 0xFF), GUARD_PAGE_A + va_b, 1000)))
                assert (got2_n > 0) == (exp > 0) and (got2_n < 0) == (exp < 0) and (got2_n == 0) == (exp == 0)
                strncmp_cases += 1

    # 7B: strncmp(NULL, NULL, 0) must return 0 without touching memory!
    assert s32(call_fn(strncmp_va, (0, 0, 0))) == 0
    strncmp_cases += 1

    # 7C: All 16x16 relative alignments + diff in every lane 0..47 (exercises NEON vec loop + shrn/rbit/clz!)
    base48 = bytes((0x30 + (i % 40)) for i in range(48)) + b"\x00"
    for al_a in range(16):
        for al_b in range(16):
            mu.mem_write(DATA_SCRATCH + 0x3000 + al_a, base48)
            mu.mem_write(DATA_SCRATCH + 0x3100 + al_b, base48)
            assert s32(call_fn(strcmp_va, (DATA_SCRATCH + 0x3000 + al_a, DATA_SCRATCH + 0x3100 + al_b))) == 0
            strcmp_cases += 1
    for diff_pos in range(48):
        mut = bytearray(base48)
        mut[diff_pos] ^= 0x05
        mu.mem_write(DATA_SCRATCH + 0x3203, base48)
        mu.mem_write(DATA_SCRATCH + 0x3307, bytes(mut))
        got = s32(call_fn(strcmp_va, (DATA_SCRATCH + 0x3203, DATA_SCRATCH + 0x3307)))
        exp = ref_strcmp(base48, bytes(mut))
        assert got == exp, f"Lane {diff_pos} diff mismatch: got={got}, exp={exp}"
        strcmp_cases += 1

    # 7D: Cross-page 80-byte string spanning CROSS_PAGE_B + 0xFE0 .. +0x1030 (scalar bridge -> NEON resume!)
    s80_a = b"Actor/Link_TearsOfTheKingdom_CrossPage_NEON_SIMD_Verification_Buffer_0123456789A\x00"
    s80_b = b"Actor/Link_TearsOfTheKingdom_CrossPage_NEON_SIMD_Verification_Buffer_0123456789Z\x00"
    mu.mem_write(CROSS_PAGE_B + 0xFE0, s80_a)
    mu.mem_write(DATA_SCRATCH + 0x4005, s80_b)
    assert s32(call_fn(strcmp_va, (CROSS_PAGE_B + 0xFE0, DATA_SCRATCH + 0x4005))) == (ord("A") - ord("Z"))
    assert s32(call_fn(strncmp_va, (CROSS_PAGE_B + 0xFE0, DATA_SCRATCH + 0x4005, 79))) == 0
    assert s32(call_fn(strncmp_va, (CROSS_PAGE_B + 0xFE0, DATA_SCRATCH + 0x4005, 80))) == (ord("A") - ord("Z"))
    strcmp_cases += 1
    strncmp_cases += 2
    print(f"[PASS] Unicorn Test  7: STRICT 4K GUARD-PAGE NEON strcmp ({strcmp_cases} cases) & strncmp ({strncmp_cases} cases) = 0 faults, 100% exact!")

    # === TEST 8: NVN Hardware GPU Pass Timer End-to-End (with late UI depth phase guard!) ===
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 1))  # re-enable gpu_timer_enabled = 1
    TEX_COLOR = 0x500010
    TEX_DEPTH = 0x500011
    COLOR_PTR_ARRAY = DATA_SCRATCH + 0x5000
    mu.mem_write(COLOR_PTR_ARRAY, struct.pack("<Q", TEX_COLOR))

    def render_timed_frame(sdw_us: int, wld_us: int, pst_us: int, ui_extra_us: int = 500, cpu_dt_us: int = 33333):
        call_fn(resolved_hooks["nvnCommandBufferBeginRecording"], (CMDBUF,))
        # Pass 1: Shadow (numColors=0, depth!=0)
        call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_680, VIEW_L[0]))
        fake_gpu_ns[0] += sdw_us * 1000
        # Pass 2: World G-Buffer (numColors=1, depth!=0)
        call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 1, COLOR_PTR_ARRAY, 0, TEX_DEPTH, 0))
        fake_gpu_ns[0] += wld_us * 1000
        # Pass 3: Post-Process (numColors=1, depth==0)
        call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 1, COLOR_PTR_ARRAY, 0, 0, 0))
        fake_gpu_ns[0] += pst_us * 1000
        # Late UI 3D depth-only pass AFTER Post (phase guard MUST NOT overwrite kTsShadowEnd/kTsWorldEnd!)
        if ui_extra_us > 0:
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_DEPTH, 0))
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 1, COLOR_PTR_ARRAY, 0, 0, 0))
            fake_gpu_ns[0] += ui_extra_us * 1000
        call_fn(resolved_hooks["nvnCommandBufferEndRecording"], (CMDBUF,))
        fake_tick[0] += (cpu_dt_us * 96) // 5
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))

    # Run 4 frames so 2-frame retired ring retires frames 0 & 1 cleanly
    for _ in range(4):
        render_timed_frame(4000, 12000, 3000, ui_extra_us=500, cpu_dt_us=33333)

    gpu_fr, gpu_sdw, gpu_wld, gpu_pst, gpu_samples = struct.unpack("<5I", mu.mem_read(shared_va + 0x158, 20))
    pool_st, gmin, gmax, gavg = struct.unpack("<4I", mu.mem_read(shared_va + 0x528, 16))
    flags_now = struct.unpack("<I", mu.mem_read(shared_va + 0x0C, 4))[0]
    strcmp_tot, strncmp_tot = struct.unpack("<QQ", mu.mem_read(shared_va + 0x500, 16))
    assert pool_st == 1 and (flags_now & (1 << 8)) != 0, f"GPU timer pool failed: status={pool_st}"
    assert gpu_sdw == 4000 and gpu_wld == 12000 and gpu_pst == 3500 and gpu_fr == 19500, (
        f"GPU pass timings wrong: frame={gpu_fr}, sdw={gpu_sdw}, wld={gpu_wld}, pst={gpu_pst}"
    )
    assert gpu_samples >= 2 and gmin == 19500 and gmax == 19500 and gavg == 19500
    assert strcmp_tot == strcmp_cases and strncmp_tot == strncmp_cases and (flags_now & (1 << 10)) != 0
    print(f"[PASS] Unicorn Test  8: NVN GPU Timer exact (pool=0x22 HOS-Heap, frame={gpu_fr}us = sdw:{gpu_sdw} + wld:{gpu_wld} + pst:{gpu_pst}us; strcmp={strcmp_tot}, strncmp={strncmp_tot})!")

    # === TEST 9: nn::oe::SetCpuBoostMode FastLoad Telemetry + Auto-FastLoad on 0-draw fades ===
    real_calls.clear()
    call_fn(boost_hook_va, (1,))
    fake_tick[0] += 19_200_000 * 2 + 9_600_000  # 2.5 seconds = 2500 ms
    call_fn(boost_hook_va, (0,))
    b_calls, l_cnt, in_fl, last_ms, tot_ms, auto_act = struct.unpack("<6I", mu.mem_read(shared_va + 0x510, 24))
    assert (b_calls, l_cnt, in_fl, last_ms, tot_ms) == (2, 1, 0, 2500, 2500), (
        f"Bad FastLoad stats: {(b_calls, l_cnt, in_fl, last_ms, tot_ms)}"
    )
    assert ("sdk::SetCpuBoostMode", 1) in real_calls and ("sdk::SetCpuBoostMode", 0) in real_calls

    # Test cpu_boost_override = 2 (Auto-FastLoad after 4 consecutive 0-draw frames, releases on 3D!)
    real_calls.clear()
    mu.mem_write(shared_va + 0x8C, struct.pack("<I", 2))
    for _ in range(4):
        fake_tick[0] += 640000
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x518, 4))[0] == 1  # in_fast_load == 1
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x524, 4))[0] == 1  # auto_boost_activations == 1
    # Resume 3D rendering -> immediate release!
    call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x518, 4))[0] == 0
    mu.mem_write(shared_va + 0x8C, struct.pack("<I", 0))
    print(f"[PASS] Unicorn Test  9: SetCpuBoostMode FastLoad exact (last_load_ms={last_ms}ms) + Auto-FastLoad 0-draw engage/release!")

    # === TEST 10: Auto-Adaptive Clock / Headroom Governor (Mode 1 Stock-Smart & Mode 2 OC-Dynamic60) ===
    # 10A: Tier detection from OE PerformanceMode + Host clocks
    mu.mem_write(shared_va + 0x538, struct.pack("<III", 1785, 768, 1600))  # Handheld OC
    render_timed_frame(3000, 7000, 2000, ui_extra_us=0, cpu_dt_us=33333)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x548, 4))[0] == 3  # Tier 3 OC!
    mu.mem_write(shared_va + 0x538, struct.pack("<III", 0, 0, 0))          # Standalone offline

    # 10B: Mode 1 (Auto-Stock-Smart): heavy 26ms GPU -> keeps present_iv=-1 AND NEVER enables shadow flicker (sa==0)!
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 1))
    for _ in range(18):
        render_timed_frame(6000, 16000, 4000, ui_extra_us=0, cpu_dt_us=33333)
    eff_sa, eff_iv = struct.unpack("<Ii", mu.mem_read(shared_va + 0x54C, 8))
    assert eff_sa == 0 and eff_iv == -1, f"Mode 1 heavy failed (shadow_amort MUST stay 0): sa={eff_sa}, iv={eff_iv}"
    # Light 15ms GPU for 20 frames -> still sa==0, iv==-1
    for _ in range(20):
        render_timed_frame(3000, 9000, 3000, ui_extra_us=0, cpu_dt_us=33333)
    eff_sa, eff_iv = struct.unpack("<Ii", mu.mem_read(shared_va + 0x54C, 8))
    assert eff_sa == 0 and eff_iv == -1, f"Mode 1 light failed: sa={eff_sa}, iv={eff_iv}"

    # 10C: Mode 2 (Auto-OC-Dynamic60): starts at 30 FPS (2), promotes to 60 FPS (1) after 60 frames < 14.5ms!
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 2))
    for _ in range(63):
        render_timed_frame(2000, 6000, 2000, ui_extra_us=0, cpu_dt_us=16666)
    eff_sa, eff_iv = struct.unpack("<Ii", mu.mem_read(shared_va + 0x54C, 8))
    act_iv = struct.unpack("<I", mu.mem_read(shared_va + 0x104, 4))[0]
    assert eff_sa == 0 and eff_iv == 1 and act_iv == 1, f"Mode 2 failed to promote to 60 FPS: sa={eff_sa}, eff_iv={eff_iv}, act_iv={act_iv}"
    # Heavy 21ms GPU for 18 frames -> falls back smoothly to 30 FPS (2) with ZERO shadow flicker (sa==0)!
    for _ in range(18):
        render_timed_frame(5000, 12000, 4000, ui_extra_us=0, cpu_dt_us=22000)
    eff_sa, eff_iv = struct.unpack("<Ii", mu.mem_read(shared_va + 0x54C, 8))
    act_iv = struct.unpack("<I", mu.mem_read(shared_va + 0x104, 4))[0]
    switches = struct.unpack("<I", mu.mem_read(shared_va + 0x558, 4))[0]
    assert eff_sa == 0 and eff_iv == 2 and act_iv == 2 and switches >= 2, f"Mode 2 fallback failed: sa={eff_sa}, eff_iv={eff_iv}, sw={switches}"
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 0))
    print(f"[PASS] Unicorn Test 10: Auto-Adaptive Governor verified (Tier 3 OC, Mode 1 Stock-Smart, Mode 2 Dynamic 30<->60, switches={switches})!")

    # === TEST 11: Secondary v1.0.0 writable .bss Fallback (totk_hook_on_nvn_loaded) ===
    mu.mem_write(MAIN_BASE + 0x04597F70, struct.pack("<Q", stub_va_by_name["nvnQueuePresentTexture"]))
    call_fn(fallback_va)
    patched_ptr = struct.unpack("<Q", mu.mem_read(MAIN_BASE + 0x04597F70, 8))[0]
    assert patched_ptr == resolved_hooks["nvnQueuePresentTexture"], "v1.0.0 .bss fallback did not swap slot!"
    print("[PASS] Unicorn Test 11: Secondary v1.0.0 writable .bss fallback verified (zero W^X)!")

    # === TEST 12: v2.2 Post-Present Reflex Hybrid Pacer + Dynamic-60FPS-SyncSafe Auto-Detection ===
    # 12A: Live MEM_POKE hybrid_fps_cap = 30 -> exact post-present svcSleepThread pacing, heavy-frame 0-sleep, & safety guards!
    real_calls.clear()
    sleep_calls.clear()
    mu.mem_write(shared_va + 0x40, struct.pack("<I", 0))   # reflex_mode = 0 first to test pure post-present pacer math
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 30))  # hybrid_fps_cap = 30

    # Prime reference tick + verify PresentInterval forced to 1
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 640000  # 33.333 ms (>= 32.833 ms -> 0 sleep)
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert ("nvnWindowSetPresentInterval", 1) in real_calls, "hybrid_fps_cap=30 must force PresentInterval=1!"
    assert len(sleep_calls) == 0

    # Light frame: 18.0 ms (345,600 ticks) work -> target = 640,000 - 9,600 = 630,400 ticks (32.833 ms)
    # Expected post-present sleep = (630,400 - 345,600) * 625 / 12 = 14,833,333 ns!
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 345600
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 1))
    assert len(sleep_calls) == 1 and sleep_calls[0] == 14_833_333, f"Bad hybrid sleep_ns: {sleep_calls}"
    h_cnt, h_last_us, h_cap = struct.unpack("<III", mu.mem_read(shared_va + 0x55C, 12))
    assert h_cnt == 1 and h_last_us == 14833 and h_cap == 30, f"Bad hybrid telemetry: {(h_cnt, h_last_us, h_cap)}"

    # Heavy frame: 35.0 ms (672,000 ticks >= 630,400) -> MUST sleep 0 ns (no 20 FPS lock!)
    sleep_calls.clear()
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 672000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 2))
    assert len(sleep_calls) == 0 and struct.unpack("<I", mu.mem_read(shared_va + 0x560, 4))[0] == 0

    # Guard 1: in_fast_load == 1 -> MUST NOT sleep!
    call_fn(boost_hook_va, (1,))
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 192000  # 10 ms
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert len(sleep_calls) == 0, "Must NEVER sleep when in_fast_load != 0!"
    call_fn(boost_hook_va, (0,))

    # Guard 2: blank fade (draws=3 < 10, rts=0 < 10) -> MUST NOT sleep!
    for _ in range(3):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 192000  # 10 ms
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 1))
    assert len(sleep_calls) == 0, "Must NEVER sleep on <10-draw blank fade!"

    # Guard 3: Hard 33 ms clamp on cap=25 (target 39.5 ms) with tiny 100 us elapsed -> clamped to 33,000,000 ns!
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 25))
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 1920  # 100 us
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 2))
    assert len(sleep_calls) == 1 and sleep_calls[0] == 33_000_000, f"Hard 33ms clamp failed: {sleep_calls}"

    # Unlocked cap=60 -> PI=1, 0 ns sleep!
    sleep_calls.clear()
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 60))
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 192000  # 10 ms
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert len(sleep_calls) == 0

    # === TEST 13: v2.2 Switch-Reflex (FenceSync BEFORE Present, SyncWait(N-1) AFTER Present, Post-Present Sleep!) ===
    real_calls.clear()
    sleep_calls.clear()
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 0))   # manual mode
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 30))  # hybrid_fps_cap = 30
    mu.mem_write(shared_va + 0x40, struct.pack("<I", 1))   # reflex_mode = 1
    # Frame A: initializes 2 NVNsyncs, fences slot 0 before Present, no prev slot wait yet
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 384000  # 20 ms
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    seq_a = [c[0] for c in real_calls if c[0] in ("nvnSyncInitialize", "nvnQueueFenceSync", "nvnQueuePresentTexture", "nvnSyncWait")]
    assert seq_a == ["nvnSyncInitialize", "nvnSyncInitialize", "nvnQueueFenceSync", "nvnQueuePresentTexture"], f"Bad Reflex frame A seq: {seq_a}"
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x568, 4))[0] == 1, "reflex_fence_ready should be 1!"

    # Frame B: fences slot 1 BEFORE Present, waits on slot 0 (1.0 ms) AFTER Present, then sleeps 32.833 - (15.0 + 1.0) = 16.833 ms!
    real_calls.clear()
    sleep_calls.clear()
    for _ in range(15):
        call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
    fake_tick[0] += 288000  # 15.0 ms CPU work
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 1))
    seq_b = [c[0] for c in real_calls if c[0] in ("nvnQueueFenceSync", "nvnQueuePresentTexture", "nvnSyncWait")]
    assert seq_b == ["nvnQueueFenceSync", "nvnQueuePresentTexture", "nvnSyncWait"], f"Bad Reflex frame B seq: {seq_b}"
    wait_calls = [c for c in real_calls if c[0] == "nvnSyncWait"]
    assert wait_calls[0][2] == 50_000_000, f"Expected 50ms hard timeout, got {wait_calls[0]}"
    rf_rdy, rf_wait_us, rf_work_us, rf_tmo = struct.unpack("<4I", mu.mem_read(shared_va + 0x568, 16))
    assert rf_rdy == 1 and rf_wait_us == 1000 and rf_work_us == 16000 and rf_tmo == 0, f"Bad Reflex telemetry: {(rf_rdy, rf_wait_us, rf_work_us, rf_tmo)}"
    assert len(sleep_calls) == 1 and sleep_calls[0] == 16_833_333, f"Bad Reflex post-present sleep: {sleep_calls}"
    mu.mem_write(shared_va + 0x40, struct.pack("<I", 0))  # turn off reflex before Mode 2 test
    print(f"[PASS] Unicorn Test 13: v2.2 Switch-Reflex verified (Fence->Present->SyncWait(N-1,50ms)={rf_wait_us}us -> Post-Present sleep={sleep_calls[0]//1000}us, 0 pre-present lag)!")

    # === TEST 14: v2.2 4-Layer Sun Shadow (720x720x4) + Mode 3 Zero-Visual-Diff Far-Cascade Amortization ===
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 0))
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 0))
    mu.mem_write(shared_va + 0x70, struct.pack("<I", 3))  # shadow_amort_mode = 3 (C0@1x, C1@1x, C2@2x, C3@4x)
    upd_before = struct.unpack("<4I", mu.mem_read(shared_va + 0xD0, 16))
    skp_before = struct.unpack("<4I", mu.mem_read(shared_va + 0xE0, 16))
    for fi in range(4):
        for ci in range(4):
            call_fn(resolved_hooks["nvnCommandBufferSetRenderTargets"], (CMDBUF, 0, 0, 0, TEX_SUN4, VIEW_L[ci]))
            call_fn(resolved_hooks["nvnCommandBufferClearDepthStencil"], (CMDBUF, 1, 0, 0), f0=1.0)
            call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 600, 0x123400))
        fake_tick[0] += 640000
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, fi % 3))
    upd_after = struct.unpack("<4I", mu.mem_read(shared_va + 0xD0, 16))
    skp_after = struct.unpack("<4I", mu.mem_read(shared_va + 0xE0, 16))
    du = tuple(a - b for a, b in zip(upd_after, upd_before))
    ds = tuple(a - b for a, b in zip(skp_after, skp_before))
    sun_w4, sun_h4, sun_l4, pt4, sun4 = struct.unpack("<5I", mu.mem_read(shared_va + 0x16C, 20))
    assert (sun_w4, sun_h4, sun_l4) == (720, 720, 4) and sun4 == 4, f"Bad 4-layer sun detect: {(sun_w4, sun_h4, sun_l4, sun4)}"
    assert du == (4, 4, 2, 1) and ds == (0, 0, 2, 3), f"Bad Mode 3 far-cascade amort: du={du}, ds={ds}"
    mu.mem_write(shared_va + 0x70, struct.pack("<I", 0))
    print(f"[PASS] Unicorn Test 14: v2.2 4-Layer Sun (720x720x4) + Mode 3 Zero-Diff Amortization exact (upd={du}, skp={ds})!")

    # 12B: auto_adaptive_mode == 2 with hybrid_fps_cap = 30 -> 30f <14ms promotes to 60; 15f >16.5ms drops to 30!
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 1))  # re-enable GPU timers
    mu.mem_write(shared_va + 0x9C, struct.pack("<I", 30))
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 2))
    for _ in range(34):
        render_timed_frame(2000, 6000, 2000, ui_extra_us=0, cpu_dt_us=16666)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x564, 4))[0] == 60, "Mode 2 hybrid failed to promote 30->60!"
    for _ in range(18):
        render_timed_frame(5000, 11000, 3000, ui_extra_us=0, cpu_dt_us=22000)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x564, 4))[0] == 30, "Mode 2 hybrid failed to drop 60->30!"

    # 12C: Fresh Unicorn boot with Dynamic-60FPS-SyncSafe patched prologue at v1.0.0 0x008F6BEC AND
    # v1.4.3 0x002DB174 with REAL SDK 21.4.1 DT_GNU_HASH-ONLY sdk (NO DT_HASH!)!
    sdk_gnu_only_img = build_gnu_hash_only_mod0_image(sdk_syms_list)
    for ver_tag, sig_writes, vfr_va, use_sdk_img in [
        (100, [(0x00E9D530, struct.pack("<I", 0x94701F2C))], 0x008F6BEC, sdk_img),
        (143, [(0x002DAA48, struct.pack("<III", 0x91080260, 0xAA1303E1, 0x940001C9))], 0x002DB174, sdk_gnu_only_img),
    ]:
        mu2 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu2.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        mu2.mem_map(SUB1_BASE, len(image))
        mu2.mem_write(SUB1_BASE, bytes(image))
        mu2.mem_map(RTLD_BASE, 0x4000)
        mu2.mem_write(RTLD_BASE, bytes(rtld_img))
        mu2.mem_map(MAIN_BASE, 0x4000)
        mu2.mem_write(MAIN_BASE, bytes(main_hdr))
        mapped_pages = {MAIN_BASE}
        mu2.mem_map(MAIN_BASE + 0x00E9D000, 0x1000)
        mapped_pages.add(MAIN_BASE + 0x00E9D000)
        for off_w, payload in sig_writes + [(vfr_va, struct.pack("<4I", 0xA9BE7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4))]:
            pg = (MAIN_BASE + off_w) & ~0xFFF
            if pg not in mapped_pages:
                mu2.mem_map(pg, 0x1000)
                mapped_pages.add(pg)
            mu2.mem_write(MAIN_BASE + off_w, payload)
        mu2.mem_map(SDK_BASE, 0x4000)
        mu2.mem_write(SDK_BASE, bytes(use_sdk_img))
        mu2.mem_map(STUB_BASE, 0x10000)
        mu2.mem_map(STACK_BASE, STACK_SIZE)
        mu2.hook_add(UC_HOOK_INTR, hook_intr)
        mu2.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        mu2.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
        mu2.emu_start(init_va, RET_SENTINEL, count=200000)
        fl2 = struct.unpack("<I", mu2.mem_read(shared_va + 0x0C, 4))[0]
        sdk_b2 = struct.unpack("<Q", mu2.mem_read(shared_va + 0x20, 8))[0]
        vtag2 = struct.unpack("<I", mu2.mem_read(shared_va + 0x3C, 4))[0]
        rmode2 = struct.unpack("<I", mu2.mem_read(shared_va + 0x40, 4))[0]
        piv2 = struct.unpack("<i", mu2.mem_read(shared_va + 0x74, 4))[0]
        hcap2 = struct.unpack("<I", mu2.mem_read(shared_va + 0x9C, 4))[0]
        # Verify INIT|SDK|MAIN|BOOST|ALIGNED_ALLOC|PERF_MODE|DYNFPS|PERF_CFG|FS_READY == 0x1BA07 + reflex=1!
        assert vtag2 == ver_tag and sdk_b2 == SDK_BASE and (fl2 & 0x1BA07) == 0x1BA07 and hcap2 == 30 and piv2 == 1 and rmode2 == 1, (
            f"Auto-detect/DT_GNU_HASH/Reflex/FS failed for v{ver_tag}: vtag={vtag2} sdk=0x{sdk_b2:x} fl=0x{fl2:x} cap={hcap2} piv={piv2} rmode={rmode2}"
        )

    print("[PASS] Unicorn Test 12: v2.4.1 Post-Present Pacer + auto-Reflex verified (14.833ms sleep, 0ns heavy/FastLoad/fade, 33ms clamp, Mode2 30<->60, v1.0.0+v1.4.3 auto-detect)!")

    # === TEST 15: v2.4.1 Live CNTPCT_EL0 CPU MHz Micro-Benchmark + OC Detector + FastLoad & Light-Screen Exclusion ===
    # Reset auto_adaptive_mode & check stock 1020 MHz measured on Frame 2!
    mu.mem_write(shared_va + 0x90, struct.pack("<I", 0))
    cpu_mhz0, oc0, tier0 = struct.unpack("<III", mu.mem_read(shared_va + 0x678, 12))
    probes0 = struct.unpack("<I", mu.mem_read(shared_va + 0x694, 4))[0]
    assert cpu_mhz0 == 1020 and oc0 == 0 and tier0 == 0 and probes0 >= 1, (
        f"Expected Stock 1020 MHz from Frame 2 probe: mhz={cpu_mhz0} oc={oc0} tier={tier0} probes={probes0}"
    )

    # CRITICAL GUARD (v2.4.1 live hardware regression): 40 light Title/Options/Map frames
    # (draws=140 < 500, gpu_frame_us=7000 us < 13.5 ms, CPU=1028 MHz) MUST keep oc_detected == 0 & oc_tier == 0!
    mock_cpu_bench_ticks[0] = 612  # 1028 MHz stock
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 0))  # hold synthetic gpu_frame_us=7000
    mu.mem_write(shared_va + 0x154, struct.pack("<I", 7000))  # gpu_frame_us = 7.0 ms
    mu.mem_write(shared_va + 0x528, struct.pack("<I", 7000))  # gpu_frame_avg_us = 7.0 ms
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 0))     # oe_performance_mode = 0 (Handheld)
    for _ in range(40):
        for _ in range(140):
            call_fn(resolved_hooks["nvnCommandBufferDrawElements"], (CMDBUF, 4, 2, 100, 0x1000))
        fake_tick[0] += 640000
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    call_fn(ui_open_va)
    lmhz, loc, ltier = struct.unpack("<III", mu.mem_read(shared_va + 0x678, 12))
    assert lmhz == 1028 and loc == 0 and ltier == 0, (
        f"Light-screen false-positive OC bug! draws=140, gpu=7ms, cpu=1028MHz -> oc={loc} tier={ltier}"
    )
    mu.mem_write(shared_va + 0x88, struct.pack("<I", 1))
    mock_cpu_bench_ticks[0] = 617

    # CRITICAL GUARD: During FastLoad (1785 MHz CPU / 76.8 MHz GPU), OC detector MUST NOT fire!
    mock_cpu_bench_ticks[0] = 352  # 1787 MHz
    call_fn(boost_hook_va, (1,))
    call_fn(ui_open_va)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x67C, 4))[0] == 0, "FastLoad 1785 MHz must NEVER be flagged as OC!"
    call_fn(boost_hook_va, (0,))
    # Drain post-FastLoad 15-frame cooldown cleanly
    for _ in range(16):
        fake_tick[0] += 640000
        call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))

    # Now genuine Erista Battery MidOC at 1581 MHz (398 ticks) while in_fast_load == 0 -> Tier 1!
    mock_cpu_bench_ticks[0] = 398  # 1581 MHz (Erista Battery safe OC)
    call_fn(ui_open_va)
    mhz_oc = call_fn(ui_mhz_va) & 0xFFFFFFFF
    is_oc = call_fn(ui_is_oc_va) & 0xFFFFFFFF
    tier_oc = struct.unpack("<I", mu.mem_read(shared_va + 0x680, 4))[0]
    ui_act = struct.unpack("<I", mu.mem_read(shared_va + 0x68C, 4))[0]
    assert mhz_oc == 1581 and is_oc == 1 and tier_oc == 1 and ui_act == 1, (
        f"Erista MidOC 1581 MHz detection failed: mhz={mhz_oc} oc={is_oc} tier={tier_oc} ui={ui_act}"
    )

    # Erista Cable/Dock & Mariko/OLED FullOC at 1787 MHz (352 ticks, >=1680 MHz) -> Tier 2!
    mock_cpu_bench_ticks[0] = 352
    call_fn(ui_open_va)
    mhz_u = call_fn(ui_mhz_va) & 0xFFFFFFFF
    tier_u = struct.unpack("<I", mu.mem_read(shared_va + 0x680, 4))[0]
    assert mhz_u == 1787 and tier_u == 2, f"FullOC 1787 MHz failed: mhz={mhz_u} tier={tier_u}"

    # Drop back to stock 1020 MHz (617 ticks) -> 2 probes clear OC cleanly via hysteresis!
    mock_cpu_bench_ticks[0] = 617
    call_fn(ui_open_va)
    call_fn(ui_open_va)
    assert struct.unpack("<II", mu.mem_read(shared_va + 0x678, 8)) == (1020, 0), "OC hysteresis clear failed!"
    print(f"[PASS] Unicorn Test 15: v2.5.5 Live CNTPCT_EL0 CPU MHz probe exact (Stock=1020 MHz, FastLoad=ignored, MidOC={mhz_oc} MHz tier=1, FullOC={mhz_u} MHz tier=2, hysteresis clear=OK)!")

    # === TEST 16: v2.3 Standalone 4-Profile PS5 Engine + Official SetPerformanceConfiguration + Save-Safe Persistence ===
    # Simulate DYNFPS_DETECTED bit so profile hcap=30/60 transitions are verified!
    fl_cur = struct.unpack("<I", mu.mem_read(shared_va + 0x0C, 4))[0]
    mu.mem_write(shared_va + 0x0C, struct.pack("<I", fl_cur | (1 << 13)))

    # Mount "save" cleanly via exported MountSaveData hook
    rc_mnt = call_fn(mount_hook_va, (put_str(0x600, "save"), DATA_SCRATCH + 0x640)) & 0xFFFFFFFF
    assert rc_mnt == 0 and vfs_mounted[0] and struct.unpack("<I", mu.mem_read(shared_va + 0x690, 4))[0] == 1

    # Profile 1: Eco (Stable 30, HH) -> official 0x00020004 (384 MHz HH!), hcap=30, reflex=1, shadow_amort=0 (ZERO flicker!), AF=8x, drs_force_100=0!
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 1       # default Profile 0 drs_force_100=1
    perf_cfg_calls.clear()
    call_fn(ui_set_prof_va, (1,))
    assert perf_cfg_calls == [(0, 0x00020004)], f"Eco profile did not set 0x00020004: {perf_cfg_calls}"
    assert (call_fn(ui_get_prof_va) & 0xFFFFFFFF) == 1
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0        # shadow_amort=0 (ZERO flicker!)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 2        # AF=8x
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 30       # hcap=30
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x40, 4))[0] == 1        # reflex=1
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 0       # drs_force_100=0 (Smart-DRS 85-100%)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x688, 4))[0] == 4       # TOTK_CFG_SAVED_OK
    assert "save:/totk_remaster.cfg" in vfs_files and len(vfs_files["save:/totk_remaster.cfg"]) == 16
    assert vfs_commits[0] == 1
    saved_eco_bytes = bytes(vfs_files["save:/totk_remaster.cfg"])

    # Dock while Eco (1) is saved -> transparently runs Docked Quality (1080p, drs=1, AF=16x, hcap=30, 0x92220008, amort=0)
    # WITHOUT wiping desired_gfx_profile == 1; Undocking seamlessly restores Handheld Eco (384 MHz, drs=0, AF=8x)!
    perf_cfg_calls.clear()
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 1))
    mock_perf_mode[0] = 1
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x674, 4))[0] == 1       # desired_gfx_profile preserved!
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 1       # Docked Quality: drs_force_100=1
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 1        # Docked Quality: AF=16x (1)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0        # shadow_amort=0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 30       # hcap=30
    assert perf_cfg_calls[-1] == (0, 0x92220008)
    # Undock -> restores Handheld Eco seamlessly!
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 0))
    mock_perf_mode[0] = 0
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 2
    assert perf_cfg_calls[-1] == (0, 0x00020004)

    # Profile 2: Performance Stock -> restores 0x92220008, hcap=60, shadow_amort=0, AF=8x, drs_force_100=0!
    perf_cfg_calls.clear()
    call_fn(ui_set_prof_va, (2,))
    assert perf_cfg_calls == [(0, 0x92220008)], f"Perf profile did not restore 0x92220008: {perf_cfg_calls}"
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 60
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0        # shadow_amort=0 (ZERO flicker!)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 0       # drs_force_100=0

    # Profile 3: Auto-OC 60 when oc_detected == 0 & plugin absent -> zero-error fallback to Quality 30 (active=0, desired=3, hcap=30, amort=0, drs=1)!
    call_fn(ui_set_prof_va, (3,))
    assert struct.unpack("<II", mu.mem_read(shared_va + 0x670, 8)) == (0, 3)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 30
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 1       # drs_force_100=1 (native 720p/1080p!)
    # Now enable real OC (1785 MHz) -> Profile 3 dynamically activates (active=3, hcap=60, amort=0, AF=16x)!
    mock_cpu_bench_ticks[0] = 352
    call_fn(ui_open_va)
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu.mem_read(shared_va + 0x670, 8)) == (3, 3)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x9C, 4))[0] == 60, "Profile 3 did not unlock 60 FPS on OC!"
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 1        # AF=16x

    # Verify Unmount("save") disables FS writes cleanly (ZERO abort!)
    # AND test v2.5.2 Profile 0 Handheld (shadow_amort=0, AF=8x, drs=1) <-> Docked (shadow_amort=0, AF=16x, drs=1) auto-switch!
    call_fn(unmount_hook_va, (put_str(0x600, "save"),))
    assert not vfs_mounted[0] and struct.unpack("<I", mu.mem_read(shared_va + 0x690, 4))[0] == 0
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 0))  # Handheld
    mock_perf_mode[0] = 0
    call_fn(ui_set_prof_va, (0,))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x688, 4))[0] == 5  # TOTK_CFG_ERR_NO_FS (no abort!)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0   # Handheld P0: shadow_amort=0 (ZERO flicker!)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 2   # Handheld P0: AF=8x (2)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 1  # Handheld P0: drs_force_100=1 (native 720p!)

    # Dock the Switch live -> next Present automatically flips Profile 0 to Docked (shadow_amort=0, AF=16x, drs=1)!
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 1))
    mock_perf_mode[0] = 1
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0   # Docked P0: shadow_amort=0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 1   # Docked P0: AF=16x (1)
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x698, 4))[0] == 1  # Docked P0: drs_force_100=1 (native 1080p!)

    # Undock back to Handheld -> next Present flips Profile 0 cleanly back to shadow_amort=0, AF=8x!
    mu.mem_write(shared_va + 0x544, struct.pack("<I", 0))
    mock_perf_mode[0] = 0
    fake_tick[0] += 640000
    call_fn(resolved_hooks["nvnQueuePresentTexture"], (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x70, 4))[0] == 0
    assert struct.unpack("<I", mu.mem_read(shared_va + 0x64, 4))[0] == 2

    # Verify save:/totk_remaster.cfg reload on fresh boot at Frame 10 + bad-CRC safety!
    for expect_status, expect_prof, cfg_payload in [
        (1, 1, saved_eco_bytes),                           # Valid CRC -> reloads Eco (Profile 1)!
        (3, 0, saved_eco_bytes[:12] + b"\xDE\xAD\xBE\xEF"),# Corrupt CRC -> safe Quality (Profile 0)!
    ]:
        vfs_files.clear()
        vfs_files["save:/totk_remaster.cfg"] = bytearray(cfg_payload)
        vfs_mounted[0] = False
        perf_cfg_calls.clear()
        mu3 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu3.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        mu3.mem_map(SUB1_BASE, len(image))
        mu3.mem_write(SUB1_BASE, bytes(image))
        mu3.mem_map(RTLD_BASE, 0x4000)
        mu3.mem_write(RTLD_BASE, bytes(rtld_img))
        mu3.mem_map(MAIN_BASE, 0x4000)
        mu3.mem_write(MAIN_BASE, bytes(main_hdr))
        mu3.mem_write(MAIN_BASE + main_alloc_off, struct.pack("<I", 0xD65F03C0))
        mu3.mem_map(MAIN_BASE + 0x008F6000, 0x2000)
        mu3.mem_write(MAIN_BASE + 0x008F6BEC, struct.pack("<4I", 0xA9BE7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4))
        mu3.mem_map(MAIN_BASE + 0x00E9D000, 0x2000)
        mu3.mem_write(MAIN_BASE + 0x00E9D530, struct.pack("<I", 0x94701F2C))
        mu3.mem_map(SDK_BASE, 0x4000)
        mu3.mem_write(SDK_BASE, bytes(sdk_img))
        for _, off in sdk_syms_list:
            mu3.mem_write(SDK_BASE + off, struct.pack("<I", 0xD65F03C0))
        mu3.mem_map(STUB_BASE, 0x10000)
        for off in range(0, 0x10000, 4):
            mu3.mem_write(STUB_BASE + off, struct.pack("<I", 0xD65F03C0))
        mu3.mem_map(STACK_BASE, STACK_SIZE)
        mu3.mem_map(DATA_SCRATCH, 0x10000)
        mu3.hook_add(UC_HOOK_CODE, hook_code)
        mu3.hook_add(UC_HOOK_INTR, hook_intr)

        def call3(va: int, args=()):
            mu3.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
            mu3.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
            for r, val in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2), args):
                mu3.reg_write(r, val)
            mu3.emu_start(va, RET_SENTINEL, count=500000)
            return mu3.reg_read(UC_ARM64_REG_X0)

        call3(init_va)
        mu3.mem_write(DATA_SCRATCH + 0x100, b"nvnDeviceGetProcAddress\x00")
        gp3 = call3(boot_va, (DATA_SCRATCH + 0x100,))
        mu3.mem_write(DATA_SCRATCH + 0x140, b"nvnQueuePresentTexture\x00")
        pr3 = call3(gp3, (0x1000, DATA_SCRATCH + 0x140))
        mu3.mem_write(DATA_SCRATCH + 0x180, b"save\x00")
        call3(mount_hook_va, (DATA_SCRATCH + 0x180, DATA_SCRATCH + 0x1C0))
        for _ in range(10):
            fake_tick[0] += 640000
            call3(pr3, (0x90001, 0x90002, 0))
        act_p, des_p = struct.unpack("<II", mu3.mem_read(shared_va + 0x670, 8))
        cfg_st3 = struct.unpack("<I", mu3.mem_read(shared_va + 0x688, 4))[0]
        assert cfg_st3 == expect_status and act_p == expect_prof and des_p == expect_prof, (
            f"Config reload mismatch: status={cfg_st3} (exp {expect_status}), prof={act_p}/{des_p} (exp {expect_prof})"
        )
        if expect_prof == 1:
            assert perf_cfg_calls == [(0, 0x00020004)], f"Expected Eco 384MHz apply on reload, got {perf_cfg_calls}"
            assert struct.unpack("<I", mu3.mem_read(shared_va + 0x698, 4))[0] == 0
        else:
            assert perf_cfg_calls == [], f"Corrupt CRC must not apply non-default clock, got {perf_cfg_calls}"
            assert struct.unpack("<I", mu3.mem_read(shared_va + 0x698, 4))[0] == 1

    print("[PASS] Unicorn Test 16: v2.5 4-Profile PS5 Engine + Official SetPerformanceConfiguration (0x00020004 384MHz / 0x92220008) + Live DRS Flag + save:/totk_remaster.cfg CRC32 verified!")

    # =========================================================================
    # TEST 17: v2.3 Native In-Game 4-Profile Options Menu (v1.4.3 UISystemOptionScreen ABI)
    # =========================================================================
    vfs_files.clear()
    vfs_handles.clear()
    vfs_mounted[0] = False
    perf_cfg_calls.clear()
    desired_lang_calls[0] = 0
    mock_desired_lang[0] = 0x7572  # Russian ("ru")
    mock_cpu_bench_ticks[0] = 617  # Stock 1020 MHz (OC=0)

    mu4 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu4.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu4.mem_map(SUB1_BASE, len(image))
    mu4.mem_write(SUB1_BASE, bytes(image))
    mu4.mem_map(RTLD_BASE, 0x4000)
    mu4.mem_write(RTLD_BASE, bytes(rtld_img))
    mu4.mem_map(MAIN_BASE, 0x4000)
    mu4.mem_write(MAIN_BASE, bytes(main_hdr))
    mu4.mem_write(MAIN_BASE + main_alloc_off, struct.pack("<I", 0xD65F03C0))

    # Map v1.4.3 signature (0x002DAA48/0x002DAA50) + Dynamic-60FPS-SyncSafe (0x002DB174)
    # Also map 0x00E9D000 zero-filled (so v1.0.0 signature check reads 0 != kSigCheckInsn and falls through to v1.4.3!)
    mu4.mem_map(MAIN_BASE + 0x00E9D000, 0x1000)
    mu4.mem_map(MAIN_BASE + 0x002DA000, 0x2000)
    mu4.mem_write(MAIN_BASE + 0x002DAA48, struct.pack("<III", 0x91080260, 0xD503201F, 0x940001C9))
    mu4.mem_write(MAIN_BASE + 0x002DB174, struct.pack("<4I", 0xA9BE7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4))

    # Map v1.4.3 .bss callback pointer slot (0x03ADEFD0, RW!) & UI helper stubs
    SET_TEXT_PANE_VA = MAIN_BASE + 0x00BA1730
    ARROW_PLAY_VA    = MAIN_BASE + 0x021071E8
    ARROW_DIS_VA     = MAIN_BASE + 0x021071FC
    BSS_OPT_PTR_VA   = MAIN_BASE + 0x03ADEFD0

    mu4.mem_map(MAIN_BASE + 0x00BA1000, 0x1000)
    mu4.mem_write(SET_TEXT_PANE_VA, struct.pack("<I", 0xD65F03C0))
    mu4.mem_map(MAIN_BASE + 0x02107000, 0x1000)
    mu4.mem_write(ARROW_PLAY_VA, struct.pack("<I", 0xD65F03C0))
    mu4.mem_write(ARROW_DIS_VA, struct.pack("<I", 0xD65F03C0))
    mu4.mem_map(MAIN_BASE + 0x03ADE000, 0x1000)
    mu4.mem_write(BSS_OPT_PTR_VA, struct.pack("<Q", 0))

    mu4.mem_map(SDK_BASE, 0x4000)
    mu4.mem_write(SDK_BASE, bytes(sdk_img))
    for _, off in sdk_syms_list:
        mu4.mem_write(SDK_BASE + off, struct.pack("<I", 0xD65F03C0))
    mu4.mem_map(STUB_BASE, 0x10000)
    for off in range(0, 0x10000, 4):
        mu4.mem_write(STUB_BASE + off, struct.pack("<I", 0xD65F03C0))
    mu4.mem_map(STACK_BASE, STACK_SIZE)
    mu4.mem_map(DATA_SCRATCH, 0x10000)

    # Mock v1.4.3 UI objects in DATA_SCRATCH
    BTN_VA         = DATA_SCRATCH + 0x2000
    BTN_LAYOUT_VA  = DATA_SCRATCH + 0x2100
    ARROW_R_VA     = DATA_SCRATCH + 0x2200
    ARROW_L_VA     = DATA_SCRATCH + 0x2300
    DECIDE_OBJ_VA  = DATA_SCRATCH + 0x2400
    DECIDE_VTAB_VA = DATA_SCRATCH + 0x2500
    DECIDE_FN_VA   = STUB_BASE + 0x2000
    SCR_VA         = DATA_SCRATCH + 0x2600
    SCR_LAYOUT_VA  = DATA_SCRATCH + 0x2700
    NULL_BTN_VA    = DATA_SCRATCH + 0x2800

    # Wire SelectOptionButton +0x20=layout, +0x30=arrow_r, +0x38=arrow_l, +0x40=decide_anim
    mu4.mem_write(BTN_VA + 0x20, struct.pack("<Q", BTN_LAYOUT_VA))
    mu4.mem_write(BTN_VA + 0x30, struct.pack("<Q", ARROW_R_VA))
    mu4.mem_write(BTN_VA + 0x38, struct.pack("<Q", ARROW_L_VA))
    mu4.mem_write(BTN_VA + 0x40, struct.pack("<Q", DECIDE_OBJ_VA))
    # Populate arrow internal guard fields ([arrow+0x30], [arrow+0x38]) so our null-checks pass
    mu4.mem_write(ARROW_R_VA + 0x30, struct.pack("<QQ", 0xCAFE0001, 0xCAFE0002))
    mu4.mem_write(ARROW_L_VA + 0x30, struct.pack("<QQ", 0xCAFE0003, 0xCAFE0004))
    # Wire decide_anim vtable +0xC0
    mu4.mem_write(DECIDE_OBJ_VA, struct.pack("<Q", DECIDE_VTAB_VA))
    mu4.mem_write(DECIDE_VTAB_VA + 0xC0, struct.pack("<Q", DECIDE_FN_VA))
    # Wire UISystemOptionScreen +0x28=layout
    mu4.mem_write(SCR_VA + 0x28, struct.pack("<Q", SCR_LAYOUT_VA))

    ui_panes = {}        # (layout, pane_name) -> (decoded_str, char_len, unk_minus1)
    arrow_dis_log = []   # (arrow_va, disabled_bool)
    arrow_play_log = []  # arrow_va
    decide_calls = []    # (decide_va, speed_f32)

    vmap4 = [
        (0x0, RTLD_BASE, 0, 0),
        (RTLD_BASE, 0x2000, 3, 5),
        (RTLD_BASE + 0x2000, 0x2000, 3, 1),
        (RTLD_BASE + 0x4000, MAIN_BASE - (RTLD_BASE + 0x4000), 0, 0),
        (MAIN_BASE, 0x03ADE000, 3, 5),
        (MAIN_BASE + 0x03ADE000, 0x1000, 3, 3),  # v1.4.3 .bss tail RW!
        (MAIN_BASE + 0x03ADF000, SUB1_BASE - (MAIN_BASE + 0x03ADF000), 0, 0),
        (SUB1_BASE, (t_size + 0xFFF) & ~0xFFF, 3, 5),
        (SUB1_BASE + ((t_size + 0xFFF) & ~0xFFF), len(image) - ((t_size + 0xFFF) & ~0xFFF), 3, 3),
        (SUB1_BASE + len(image), SDK_BASE - (SUB1_BASE + len(image)), 0, 0),
        (SDK_BASE, 0x2000, 3, 5),
        (SDK_BASE + 0x2000, 0x2000, 3, 1),
        (SDK_BASE + 0x4000, 0x1000000000, 0, 0),
    ]

    def hook_intr4(uc, intno, _):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        insn = struct.unpack("<I", uc.mem_read(pc - 4, 4))[0]
        if (insn & 0xFFE0001F) == 0xD4000001:
            svc_num = (insn >> 5) & 0xFFFF
            if svc_num == 0x06:
                meminfo_ptr = uc.reg_read(UC_ARM64_REG_X0)
                addr = uc.reg_read(UC_ARM64_REG_X2)
                base, sz, mtype, perm = 0xFFFFFFFF0000, 0x10000, 0, 0
                for b, s, t, p in vmap4:
                    if b <= addr < b + s:
                        base, sz, mtype, perm = b, s, t, p
                        break
                uc.mem_write(meminfo_ptr, struct.pack("<QQIIIIII", base, sz, mtype, 0, perm, 0, 0, 0))
                uc.reg_write(UC_ARM64_REG_X0, 0)
                uc.reg_write(UC_ARM64_REG_X1, 0)
                return
            if svc_num == 0x0B:
                uc.reg_write(UC_ARM64_REG_X0, 0)
                return
        raise RuntimeError(f"Unexpected intr {intno} in mu4 at {pc:#x}")

    def hook_code4(uc, address, size, _):
        if address == SET_TEXT_PANE_VA:
            lay = uc.reg_read(UC_ARM64_REG_X0)
            pname = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
            span_va = uc.reg_read(UC_ARM64_REG_X2)
            upd = uc.reg_read(UC_ARM64_REG_W3)
            ext = uc.reg_read(UC_ARM64_REG_X4)
            u16_ptr, char_len, pad, unk_m1 = struct.unpack("<QIIq", uc.mem_read(span_va, 24))
            assert upd == 1 and ext == 0 and pad == 0 and unk_m1 == -1, (
                f"Invalid TotkUiTextSpan ABI on {pname}: upd={upd} ext={ext} pad={pad} unk={unk_m1}"
            )
            assert char_len >= 1, f"Empty char_len on {pname}"
            raw_u16 = bytes(uc.mem_read(u16_ptr, char_len * 2))
            assert raw_u16[-2:] == b"\x00\x00", f"Missing NUL terminator on {pname}!"
            text = raw_u16[:-2].decode("utf-16-le")
            assert char_len == len(text) + 1, f"char_len {char_len} != wcslen+1 ({len(text)+1}) on {pname}"
            ui_panes[(lay, pname)] = (text, char_len, unk_m1)
            uc.reg_write(UC_ARM64_REG_W0, 1)
            return
        if address == ARROW_PLAY_VA:
            arrow_play_log.append(uc.reg_read(UC_ARM64_REG_X0))
            return
        if address == ARROW_DIS_VA:
            arrow_dis_log.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_W1)))
            return
        if address == DECIDE_FN_VA:
            d_obj = uc.reg_read(UC_ARM64_REG_X0)
            spd = struct.unpack("<f", struct.pack("<I", uc.reg_read(UC_ARM64_REG_S0) & 0xFFFFFFFF))[0]
            decide_calls.append((d_obj, spd))
            return
        hook_code(uc, address, size, _)

    mu4.hook_add(UC_HOOK_CODE, hook_code4)
    mu4.hook_add(UC_HOOK_INTR, hook_intr4)

    def call4(va: int, args=()):
        mu4.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        mu4.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
        for r, val in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2), args):
            mu4.reg_write(r, val)
        mu4.emu_start(va, RET_SENTINEL, count=500000)
        return mu4.reg_read(UC_ARM64_REG_X0)

    # 17a: DT_INIT publishes TotkOptionHookTable (+0x03ADEFD0) & drs_force_100=1 (+0x03ADEFD8) with ZERO early OE/FS IPC!
    BSS_DRS_FLAG_VA = MAIN_BASE + 0x03ADEFD8
    call4(init_va)
    assert desired_lang_calls[0] == 0 and len(perf_cfg_calls) == 0, "Early OE IPC during v1.4.3 DT_INIT!"
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x3C, 4))[0] == 143
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x68C, 4))[0] == 1  # ui_hook_active == 1!
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1    # default drs_force_100 == 1!

    opt_tbl_va = struct.unpack("<Q", mu4.mem_read(BSS_OPT_PTR_VA, 8))[0]
    assert SUB1_BASE <= opt_tbl_va < SUB1_BASE + len(image), f"Bad TotkOptionHookTable VA: {opt_tbl_va:#x}"
    (magic_ver, cb_cnt, cb_ent, cb_find, cb_setup, cb_step, cb_cap, rsvd) = struct.unpack(
        "<8Q", mu4.mem_read(opt_tbl_va, 64)
    )
    assert magic_ver == 0x544F4B3100000001 and rsvd == 0
    for fn_va in (cb_cnt, cb_ent, cb_find, cb_setup, cb_step, cb_cap):
        assert SUB1_BASE <= fn_va < SUB1_BASE + t_size, f"Bad callback VA {fn_va:#x}"

    # 17b: OptionSetTable callbacks on Stock Handheld (1020 MHz, no plugin -> 3 choices [0,1,2], OC HIDDEN!)
    mock_perf_mode[0] = 0
    assert call4(cb_cnt, (18,)) == 19
    for idx in range(18):
        assert call4(cb_ent, (0xABCD, idx)) == 0, f"vis_idx={idx} must fall through to vanilla!"
    ent_va = call4(cb_ent, (0xABCD, 18))
    assert ent_va != 0 and call4(cb_find, (0xABCD, 99)) == ent_va
    assert call4(cb_find, (0xABCD, 4)) == 0
    o_type, b_type, sub_id, _, c_cnt, _, c_arr_va, gd_hash, chk_hash = struct.unpack(
        "<IIIIIIQII", mu4.mem_read(ent_va, 40)
    )
    assert (o_type, b_type, sub_id, c_cnt, gd_hash, chk_hash) == (99, 1, 0, 3, 0, 0), (
        f"Stock HH must expose 3 choices (OC hidden!), got c_cnt={c_cnt}"
    )
    assert struct.unpack("<3I", mu4.mem_read(c_arr_va, 12)) == (0, 1, 2)

    # Mount save:/ so step persists save:/totk_remaster.cfg cleanly
    mu4.mem_write(DATA_SCRATCH + 0x180, b"save\x00")
    assert call4(mount_hook_va, (DATA_SCRATCH + 0x180, DATA_SCRATCH + 0x1C0)) == 0

    # 17c: Russian (ru) + Stock CPU (1020 MHz, OC=0, HH): 3 choices [0,1,2] (NO locked OC entry!)
    call4(cb_setup, (BTN_VA, ent_va))
    assert struct.unpack("<4I", mu4.mem_read(BTN_VA + 0x48, 16)) == (99, 0, 0, 0)
    assert ui_panes[(BTN_LAYOUT_VA, "T_Option_00")][0] == "Режим графики"
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Качество (30 FPS)"
    assert (ARROW_R_VA, 0) in arrow_dis_log and (ARROW_L_VA, 1) in arrow_dis_log

    def check_3line_caption(txt: str, label: str) -> None:
        lines = txt.split("\n")
        assert 2 <= len(lines) <= 3, f"{label}: expected 2..3 explicit \\n lines, got {len(lines)}: {txt!r}"
        for ln in lines:
            assert len(ln) <= 44, f"{label}: line too wide ({len(ln)} > 44): {ln!r}"

    call4(cb_cap, (SCR_VA, 99))
    cap0_ru = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert cap0_ru == "Максимум чёткости: нативные 720p/1080p,\n8–16x AF, все 4 каскада теней 768p,\nSwitch-Reflex и стабильные 30 FPS."
    check_3line_caption(cap0_ru, "RU_P0")

    # Left at Profile 0 -> no-op (no anim, no save)
    arrow_play_log.clear()
    decide_calls.clear()
    call4(cb_step, (BTN_VA, 1))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 0
    assert len(arrow_play_log) == 0 and len(decide_calls) == 0 and "save:/totk_remaster.cfg" not in vfs_files

    # Right -> Profile 1 (Eco Stable 30: 384 MHz 0x00020004, shadow_amort=0, drs_force_100=0!)
    arrow_dis_log.clear()
    call4(cb_step, (BTN_VA, 0))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 1
    assert arrow_play_log == [ARROW_R_VA] and decide_calls == [(DECIDE_OBJ_VA, 1.0)]
    assert (ARROW_R_VA, 0) in arrow_dis_log and (ARROW_L_VA, 0) in arrow_dis_log
    assert perf_cfg_calls[-1] == (0, 0x00020004)
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x698, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x70, 4))[0] == 0
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Эко (Стаб. 30)"
    cap1_ru = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert "384 МГц" in cap1_ru and "85–100%" in cap1_ru
    check_3line_caption(cap1_ru, "RU_P1")
    assert struct.unpack("<4I", bytes(vfs_files["save:/totk_remaster.cfg"]))[2] == 1

    # Right -> Profile 2 (Performance Stock 30-60: LAST visible choice on Stock HH -> ARROW_R DISABLED!)
    arrow_dis_log.clear()
    call4(cb_step, (BTN_VA, 0))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 2
    assert (ARROW_R_VA, 1) in arrow_dis_log and (ARROW_L_VA, 0) in arrow_dis_log
    assert perf_cfg_calls[-1] == (0, 0x92220008)
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Производ. (Сток)"
    cap2_ru = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert "30–60 FPS" in cap2_ru
    check_3line_caption(cap2_ru, "RU_P2")

    # Right at Profile 2 on Stock HH -> clean no-op (Profile 3 is hidden, NEVER reachable!)
    arrow_play_log.clear()
    call4(cb_step, (BTN_VA, 0))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 2
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0] == 2
    assert len(arrow_play_log) == 0

    # A-button (-1) on Stock HH -> wraps cleanly 2 -> 0 (cycles 0 -> 1 -> 2 -> 0, ZERO OC clutter!)
    call4(cb_step, (BTN_VA, 0xFFFFFFFF))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0] == 0
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Качество (30 FPS)"

    # 17d: English ("en-US") + Overclocked CPU (1787 MHz, OC=1) -> Profile 3 APPEARS (4 choices [0,1,2,3]) + EN captions!
    mock_desired_lang[0] = int.from_bytes(b"en-US\x00\x00\x00", "little")
    mock_cpu_bench_ticks[0] = 352  # 1787 MHz OC!
    call4(cb_setup, (BTN_VA, ent_va))
    ent_oc = call4(cb_ent, (0xABCD, 18))
    _, _, _, _, c_cnt_oc, _, c_arr_oc, _, _ = struct.unpack("<IIIIIIQII", mu4.mem_read(ent_oc, 40))
    assert c_cnt_oc == 4 and struct.unpack("<4I", mu4.mem_read(c_arr_oc, 16)) == (0, 1, 2, 3)
    call4(cb_cap, (SCR_VA, 99))
    assert ui_panes[(BTN_LAYOUT_VA, "T_Option_00")][0] == "Graphics Mode"
    check_3line_caption(ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0], "EN_P0")
    for idx_en in range(1, 4):
        call4(cb_step, (BTN_VA, 0))
        check_3line_caption(ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0], f"EN_P{idx_en}")
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60  # OC unlocked!
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Auto-OC (60 FPS)"
    assert "Full OC confirmed (1787 MHz)!\nUp to 60 FPS, native 720p / smart 1080p,\n16x AF & Switch-Reflex (standalone)." == ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]

    # 17e: Strict null-pointer stress safety (0 faults even when btn/scr/layout/arrows/decide are NULL!)
    call4(cb_setup, (0, 0))
    call4(cb_step, (0, 0xFFFFFFFF))
    call4(cb_cap, (0, 99))
    call4(cb_cap, (SCR_VA, 4))
    call4(cb_setup, (NULL_BTN_VA, ent_va))
    call4(cb_step, (NULL_BTN_VA, 0xFFFFFFFF))

    print("[PASS] Unicorn Test 17: v2.3 Native v1.4.3 UISystemOptionScreen 6-Callback Hook (RU+EN UTF-16LE, OC=0/1 live MHz, Arrows/Decide, Save Persistence, Null-Safety) verified!")

    # =========================================================================
    # TEST 18: v2.4 Full v1.0.0 UISystemOptionScreen Parity (btn+0x40..0x4C, NO decide_anim, .bss 0x04665FD0)
    #          + Smart Erista OC (tier=1: 8x AF, C2/C3 amort=3) vs Ultra OC (tier=2: 16x AF, full 4 cascades amort=0)!
    # =========================================================================
    vfs_files.clear()
    vfs_handles.clear()
    vfs_mounted[0] = False
    perf_cfg_calls.clear()
    desired_lang_calls[0] = 0
    mock_desired_lang[0] = 0x7572  # Russian ("ru")
    mock_cpu_bench_ticks[0] = 398  # Erista Battery MidOC = 1581 MHz (oc_tier = 1)

    mu5 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu5.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    mu5.mem_map(SUB1_BASE, len(image))
    mu5.mem_write(SUB1_BASE, bytes(image))
    mu5.mem_map(RTLD_BASE, 0x4000)
    mu5.mem_write(RTLD_BASE, bytes(rtld_img))
    mu5.mem_map(MAIN_BASE, 0x4000)
    mu5.mem_write(MAIN_BASE, bytes(main_hdr))
    mu5.mem_write(MAIN_BASE + main_alloc_off, struct.pack("<I", 0xD65F03C0))

    # Map v1.0.0 signature (0x00E9D530) + Dynamic-60FPS-SyncSafe (0x008F6BEC)
    mu5.mem_map(MAIN_BASE + 0x00E9D000, 0x2000)
    mu5.mem_write(MAIN_BASE + 0x00E9D530, struct.pack("<I", 0x94701F2C))
    mu5.mem_map(MAIN_BASE + 0x008F6000, 0x2000)
    mu5.mem_write(MAIN_BASE + 0x008F6BEC, struct.pack("<4I", 0xA9BE7BFD, 0x910003FD, 0xA90153F3, 0xAA0003F4))

    # Map v1.0.0 UI helpers (0x00B90810, 0x01A861F8, 0x01A85D64) & v1.0.0 .bss tail (0x04665FD0, RW!)
    V100_SET_TEXT_VA   = MAIN_BASE + 0x00B90810
    V100_ARROW_PLAY_VA = MAIN_BASE + 0x01A861F8
    V100_ARROW_DIS_VA  = MAIN_BASE + 0x01A85D64
    V100_BSS_OPT_VA    = MAIN_BASE + 0x04665FD0

    mu5.mem_map(MAIN_BASE + 0x00B90000, 0x1000)
    mu5.mem_write(V100_SET_TEXT_VA, struct.pack("<I", 0xD65F03C0))
    mu5.mem_map(MAIN_BASE + 0x01A85000, 0x2000)
    mu5.mem_write(V100_ARROW_PLAY_VA, struct.pack("<I", 0xD65F03C0))
    mu5.mem_write(V100_ARROW_DIS_VA, struct.pack("<I", 0xD65F03C0))
    mu5.mem_map(MAIN_BASE + 0x04665000, 0x1000)
    mu5.mem_write(V100_BSS_OPT_VA, struct.pack("<Q", 0))

    mu5.mem_map(SDK_BASE, 0x4000)
    mu5.mem_write(SDK_BASE, bytes(sdk_img))
    for _, off in sdk_syms_list:
        mu5.mem_write(SDK_BASE + off, struct.pack("<I", 0xD65F03C0))
    mu5.mem_map(STUB_BASE, 0x10000)
    for off in range(0, 0x10000, 4):
        mu5.mem_write(STUB_BASE + off, struct.pack("<I", 0xD65F03C0))
    mu5.mem_map(STACK_BASE, STACK_SIZE)
    mu5.mem_map(DATA_SCRATCH, 0x10000)

    # Wire v1.0.0 SelectOptionButton (size 0x50: layout=+0x20, arrow_r=+0x30, arrow_l=+0x38, NO decide_anim!)
    V100_BTN_VA  = DATA_SCRATCH + 0x3000
    V100_BLAY_VA = DATA_SCRATCH + 0x3100
    V100_AR_VA   = DATA_SCRATCH + 0x3200
    V100_AL_VA   = DATA_SCRATCH + 0x3300
    V100_SCR_VA  = DATA_SCRATCH + 0x3400
    V100_SLAY_VA = DATA_SCRATCH + 0x3500
    mu5.mem_write(V100_BTN_VA + 0x20, struct.pack("<Q", V100_BLAY_VA))
    mu5.mem_write(V100_BTN_VA + 0x30, struct.pack("<Q", V100_AR_VA))
    mu5.mem_write(V100_BTN_VA + 0x38, struct.pack("<Q", V100_AL_VA))
    # Sentinel at +0x50..+0x58 to prove v1.0.0 NEVER writes past 0x50 (unlike v1.4.3's +0x54)!
    mu5.mem_write(V100_BTN_VA + 0x50, struct.pack("<QQ", 0x5A5A5A5A5A5A5A5A, 0xA5A5A5A5A5A5A5A5))
    mu5.mem_write(V100_AR_VA + 0x30, struct.pack("<QQ", 0xCAFE1001, 0xCAFE1002))
    mu5.mem_write(V100_AL_VA + 0x30, struct.pack("<QQ", 0xCAFE1003, 0xCAFE1004))
    mu5.mem_write(V100_SCR_VA + 0x28, struct.pack("<Q", V100_SLAY_VA))

    v100_panes = {}
    v100_ar_dis = []
    v100_ar_play = []

    vmap5 = [
        (0x0, RTLD_BASE, 0, 0),
        (RTLD_BASE, 0x2000, 3, 5),
        (RTLD_BASE + 0x2000, 0x2000, 3, 1),
        (RTLD_BASE + 0x4000, MAIN_BASE - (RTLD_BASE + 0x4000), 0, 0),
        (MAIN_BASE, 0x02AA7000, 3, 5),
        (MAIN_BASE + 0x02AA7000, 0x04665000 - 0x02AA7000, 0, 0),
        (MAIN_BASE + 0x04665000, 0x1000, 3, 3),  # v1.0.0 .bss tail RW!
        (MAIN_BASE + 0x04666000, SUB1_BASE - (MAIN_BASE + 0x04666000), 0, 0),
        (SUB1_BASE, (t_size + 0xFFF) & ~0xFFF, 3, 5),
        (SUB1_BASE + ((t_size + 0xFFF) & ~0xFFF), len(image) - ((t_size + 0xFFF) & ~0xFFF), 3, 3),
        (SUB1_BASE + len(image), SDK_BASE - (SUB1_BASE + len(image)), 0, 0),
        (SDK_BASE, 0x2000, 3, 5),
        (SDK_BASE + 0x2000, 0x2000, 3, 1),
        (SDK_BASE + 0x4000, 0x1000000000, 0, 0),
    ]

    def hook_intr5(uc, intno, _):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        insn = struct.unpack("<I", uc.mem_read(pc - 4, 4))[0]
        if (insn & 0xFFE0001F) == 0xD4000001 and ((insn >> 5) & 0xFFFF) == 0x06:
            meminfo_ptr = uc.reg_read(UC_ARM64_REG_X0)
            addr = uc.reg_read(UC_ARM64_REG_X2)
            base, sz, mtype, perm = 0xFFFFFFFF0000, 0x10000, 0, 0
            for b, s, t, p in vmap5:
                if b <= addr < b + s:
                    base, sz, mtype, perm = b, s, t, p
                    break
            uc.mem_write(meminfo_ptr, struct.pack("<QQIIIIII", base, sz, mtype, 0, perm, 0, 0, 0))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_X1, 0)
            return
        raise RuntimeError(f"Unexpected intr {intno} in mu5 at {pc:#x}")

    def hook_code5(uc, address, size, _):
        if address == V100_SET_TEXT_VA:
            lay = uc.reg_read(UC_ARM64_REG_X0)
            pname = read_cstr(uc, uc.reg_read(UC_ARM64_REG_X1))
            span_va = uc.reg_read(UC_ARM64_REG_X2)
            u16_ptr, char_len, pad, unk_m1 = struct.unpack("<QIIq", uc.mem_read(span_va, 24))
            assert pad == 0 and unk_m1 == -1 and char_len >= 1
            raw_u16 = bytes(uc.mem_read(u16_ptr, char_len * 2))
            assert raw_u16[-2:] == b"\x00\x00"
            text = raw_u16[:-2].decode("utf-16-le")
            assert char_len == len(text) + 1
            v100_panes[(lay, pname)] = text
            uc.reg_write(UC_ARM64_REG_W0, 1)
            return
        if address == V100_ARROW_PLAY_VA:
            v100_ar_play.append(uc.reg_read(UC_ARM64_REG_X0))
            return
        if address == V100_ARROW_DIS_VA:
            v100_ar_dis.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_W1)))
            return
        hook_code(uc, address, size, _)

    mu5.hook_add(UC_HOOK_CODE, hook_code5)
    mu5.hook_add(UC_HOOK_INTR, hook_intr5)

    def call5(va: int, args=()):
        mu5.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        mu5.reg_write(UC_ARM64_REG_LR, RET_SENTINEL)
        for r, val in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2), args):
            mu5.reg_write(r, val)
        mu5.emu_start(va, RET_SENTINEL, count=500000)
        return mu5.reg_read(UC_ARM64_REG_X0)

    # 18a: DT_INIT publishes TotkOptionHookTable (+0x04665FD0) & drs_force_100=1 (+0x04665FD8) on v1.0.0!
    V100_BSS_DRS_VA = MAIN_BASE + 0x04665FD8
    call5(init_va)
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x3C, 4))[0] == 100
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x68C, 4))[0] == 1
    assert struct.unpack("<I", mu5.mem_read(V100_BSS_DRS_VA, 4))[0] == 1
    opt_tbl_100 = struct.unpack("<Q", mu5.mem_read(V100_BSS_OPT_VA, 8))[0]
    assert SUB1_BASE <= opt_tbl_100 < SUB1_BASE + len(image)
    (mv5, c_cnt5, c_ent5, c_find5, c_setup5, c_step5, c_cap5, rsv5) = struct.unpack(
        "<8Q", mu5.mem_read(opt_tbl_100, 64)
    )
    assert mv5 == 0x544F4B3100000001 and rsv5 == 0
    assert call5(c_cnt5, (16,)) == 17
    e5 = call5(c_ent5, (0xABCD, 16))
    assert e5 != 0 and call5(c_find5, (0xABCD, 99)) == e5

    # Mount save:/ cleanly
    mu5.mem_write(DATA_SCRATCH + 0x180, b"save\x00")
    assert call5(mount_hook_va, (DATA_SCRATCH + 0x180, DATA_SCRATCH + 0x1C0)) == 0

    # 18b: v1.0.0 SelectOptionButton setup writes EXACT +0x40..+0x4C (sentinel at +0x50 UNTOUCHED!)
    call5(c_setup5, (V100_BTN_VA, e5))
    assert struct.unpack("<4I", mu5.mem_read(V100_BTN_VA + 0x40, 16)) == (99, 0, 0, 0)
    assert struct.unpack("<QQ", mu5.mem_read(V100_BTN_VA + 0x50, 16)) == (0x5A5A5A5A5A5A5A5A, 0xA5A5A5A5A5A5A5A5)
    assert v100_panes[(V100_BLAY_VA, "T_Option_00")] == "Режим графики"
    assert (V100_AR_VA, 0) in v100_ar_dis and (V100_AL_VA, 1) in v100_ar_dis
    call5(c_cap5, (V100_SCR_VA, 99))

    # 18c: Step 0->1 (Eco: drs=0 @ 0x04665FD8, 0x00020004), 1->2 (Perf: drs=0), 2->3 (MidOC 1581 MHz: drs=0 Smart-DRS!)
    # NOTE: btn+0x40 == 99 (non-pointer!) -> proves NO decide_anim deref on v1.0.0!
    call5(c_step5, (V100_BTN_VA, 0))
    assert struct.unpack("<I", mu5.mem_read(V100_BSS_DRS_VA, 4))[0] == 0 and perf_cfg_calls[-1] == (0, 0x00020004)
    call5(c_step5, (V100_BTN_VA, 0))
    assert struct.unpack("<I", mu5.mem_read(V100_BSS_DRS_VA, 4))[0] == 0
    call5(c_step5, (V100_BTN_VA, 0))
    assert struct.unpack("<I", mu5.mem_read(V100_BSS_DRS_VA, 4))[0] == 0   # MidOC 1581 MHz -> Smart-DRS=0!
    assert struct.unpack("<4I", mu5.mem_read(V100_BTN_VA + 0x40, 16)) == (99, 3, 0, 0)
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x680, 4))[0] == 1  # oc_tier == 1 (MidOC 1581 MHz)
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x9C, 4))[0] == 60  # hcap = 60
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x70, 4))[0] == 0   # shadow_amort = 0 (ZERO flicker!)
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x64, 4))[0] == 1   # enable_af16x = 1 (16x AF!)
    assert v100_panes[(V100_SLAY_VA, "T_Caption_00")] == "Разгон подтверждён (1581 МГц)!\nДо 60 FPS, адаптивные 720p/1080p, 16x AF\nи Switch-Reflex (без плагинов)."
    check_3line_caption(v100_panes[(V100_SLAY_VA, "T_Caption_00")], "RU_P3_MIDOC")
    assert len(v100_ar_play) == 3

    # 18d: Upgrade to Erista Cable / Mariko FullOC (1787 MHz -> oc_tier=2: hcap=60, amort=0, AF=16x, HH drs_force_100=1!)
    mock_cpu_bench_ticks[0] = 352  # 1787 MHz FullOC!
    call5(c_setup5, (V100_BTN_VA, e5))
    # Trigger live apply via Present (or re-selecting Profile 3)
    mu5.mem_write(DATA_SCRATCH + 0x100, b"nvnDeviceGetProcAddress\x00")
    gp5 = call5(boot_va, (DATA_SCRATCH + 0x100,))
    mu5.mem_write(DATA_SCRATCH + 0x140, b"nvnQueuePresentTexture\x00")
    pr5 = call5(gp5, (0x1000, DATA_SCRATCH + 0x140))
    for _ in range(2):
        fake_tick[0] += 640000
        call5(pr5, (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x680, 4))[0] == 2  # oc_tier == 2 (FullOC!)
    assert struct.unpack("<I", mu5.mem_read(V100_BSS_DRS_VA, 4))[0] == 1    # HH FullOC -> locked 100% Native 720p!
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x9C, 4))[0] == 60  # hcap = 60
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x70, 4))[0] == 0   # shadow_amort = 0 (all 4 cascades!)
    assert struct.unpack("<I", mu5.mem_read(shared_va + 0x64, 4))[0] == 1   # enable_af16x = 1 (16x AF!)
    call5(c_cap5, (V100_SCR_VA, 99))
    assert v100_panes[(V100_SLAY_VA, "T_Caption_00")] == "Разгон Full OC (1787 МГц) подтверждён!\nДо 60 FPS, натив 720p / умный 1080p,\n16x AF и Switch-Reflex (без плагинов)."
    check_3line_caption(v100_panes[(V100_SLAY_VA, "T_Caption_00")], "RU_P3_FULLOC")

    # English FullOC check + A-button wrap 3 -> 0 (no decide_anim crash on v1.0.0!)
    mock_desired_lang[0] = int.from_bytes(b"en-US\x00\x00\x00", "little")
    call5(c_cap5, (V100_SCR_VA, 99))
    assert v100_panes[(V100_SLAY_VA, "T_Caption_00")] == "Full OC confirmed (1787 MHz)!\nUp to 60 FPS, native 720p / smart 1080p,\n16x AF & Switch-Reflex (standalone)."
    check_3line_caption(v100_panes[(V100_SLAY_VA, "T_Caption_00")], "EN_P3_FULLOC")
    call5(c_step5, (V100_BTN_VA, 0xFFFFFFFF))
    assert struct.unpack("<4I", mu5.mem_read(V100_BTN_VA + 0x40, 16)) == (99, 0, 0, 0)
    assert struct.unpack("<QQ", mu5.mem_read(V100_BTN_VA + 0x50, 16)) == (0x5A5A5A5A5A5A5A5A, 0xA5A5A5A5A5A5A5A5)

    print("[PASS] Unicorn Test 18: v2.5.2 Full v1.0.0 UISystemOptionScreen Parity (.bss 0x04665FD0, btn+0x40..0x4C, NO decide_anim, 0 shadow flicker) verified!")

    # =========================================================================
    # TEST 19: v2.5.2 Dynamic 4-Combo Visibility (Stock HH=3, Stock DK=2, Plugin/OC HH=4, Plugin/OC DK=3)
    #          + Auto-OC Plugin Handshake (0x69C..0x6B8) + Live Heartbeat-Loss Zero-Error Auto-Fallback (3 -> 0)!
    # =========================================================================
    mock_desired_lang[0] = 0x7572  # Russian
    mock_cpu_bench_ticks[0] = 617  # Stock 1020 MHz
    mu4.mem_write(shared_va + 0x67C, struct.pack("<II", 0, 0))  # oc_detected=0, oc_tier=0
    mu4.mem_write(shared_va + 0x69C, struct.pack("<8I", 0, 0, 0, 0, 0, 0, 0, 0))  # standalone (cap=0, hb=0)

    # 19a: COMBO 2 — Stock Docked (dock=1, oc=0, plugin=0): BOTH Eco & Auto-OC HIDDEN -> 2 choices [0, 2]!
    mock_perf_mode[0] = 1
    mu4.mem_write(shared_va + 0x544, struct.pack("<I", 1))
    mu4.mem_write(shared_va + 0x674, struct.pack("<I", 1))  # saved Eco (1) from Handheld
    ent_stock_dk = call4(cb_ent, (0xABCD, 18))
    assert ent_stock_dk == call4(cb_find, (0xABCD, 99))
    _, _, _, _, c_cnt_sd, _, c_arr_sd, _, _ = struct.unpack("<IIIIIIQII", mu4.mem_read(ent_stock_dk, 40))
    assert c_cnt_sd == 2 and struct.unpack("<2I", mu4.mem_read(c_arr_sd, 8)) == (0, 2), (
        f"Stock Docked must hide BOTH Eco & OC -> [0,2], got cnt={c_cnt_sd}"
    )

    # Setup in Stock Docked with saved Eco (1): shows ui_idx=0 (Качество 30 FPS), WITHOUT wiping desired=1!
    arrow_dis_log.clear()
    call4(cb_setup, (BTN_VA, ent_stock_dk))
    call4(cb_cap, (SCR_VA, 99))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0] == 1  # saved Eco preserved!
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Качество (30 FPS)"
    assert (ARROW_L_VA, 1) in arrow_dis_log and (ARROW_R_VA, 0) in arrow_dis_log

    # Right -> skips Eco completely! Lands on ui_idx=1 -> Profile 2 (Производ. Сток), ARROW_R DISABLED (OC hidden!)
    arrow_dis_log.clear()
    call4(cb_step, (BTN_VA, 0))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 1
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0] == 2
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x70, 4))[0] == 0
    assert (ARROW_R_VA, 1) in arrow_dis_log and (ARROW_L_VA, 0) in arrow_dis_log
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Производ. (Сток)"

    # A-button cycle in Stock Docked: 2 -> 0 -> 2 (ONLY 2 choices, NEVER visits Eco=1 or OC=3!)
    seen_stock_dk = []
    for _ in range(2):
        call4(cb_step, (BTN_VA, 0xFFFFFFFF))
        seen_stock_dk.append(struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0])
    assert seen_stock_dk == [0, 2], f"Stock Docked A-cycle must be [0,2], got {seen_stock_dk}"

    # 19b: COMBO 3 — Docked + Healthy Plugin (cap=1, backend=1, heartbeat=1): 3 choices [0, 2, 3]!
    # Wire Present hook in mu4 so live per-frame status & heartbeat transitions are verified too
    mu4.mem_write(DATA_SCRATCH + 0x100, b"nvnDeviceGetProcAddress\x00")
    gp4 = call4(boot_va, (DATA_SCRATCH + 0x100,))
    mu4.mem_write(DATA_SCRATCH + 0x140, b"nvnQueuePresentTexture\x00")
    pr4 = call4(gp4, (0x1000, DATA_SCRATCH + 0x140))

    # Plugin without heartbeat (hb=0) MUST NOT appear!
    mu4.mem_write(shared_va + 0x69C, struct.pack("<8I", 1, 0, 0, 0, 0, 42, 1, 0))
    ent_no_hb = call4(cb_ent, (0xABCD, 18))
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(ent_no_hb, 40))[4] == 2, "hb=0 plugin must NOT expose Profile 3!"

    # Healthy plugin (cap=1, backend=1, hb=1) on stock 1020 MHz -> Profile 3 APPEARS in Docked (3 choices [0,2,3])!
    mu4.mem_write(shared_va + 0x69C, struct.pack("<8I", 1, 0, 0, 0, 0, 42, 1, 1))
    ent_oc_dk = call4(cb_ent, (0xABCD, 18))
    _, _, _, _, c_cnt_od, _, c_arr_od, _, _ = struct.unpack("<IIIIIIQII", mu4.mem_read(ent_oc_dk, 40))
    assert c_cnt_od == 3 and struct.unpack("<3I", mu4.mem_read(c_arr_od, 12)) == (0, 2, 3)

    # Step Right from Profile 2 -> Profile 3 (Авто-Разгон (60 FPS) + ready caption!)
    call4(cb_step, (BTN_VA, 0))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 2
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (3, 3)
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Авто-Разгон (60 FPS)"
    cap_ready_ru = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert "Плагин авто-разгона готов! Безопасный макс:" in cap_ready_ru and "1581/460 (Бат.)" in cap_ready_ru
    check_3line_caption(cap_ready_ru, "RU_P3_PLUGIN_READY")
    mock_desired_lang[0] = int.from_bytes(b"en-US\x00\x00\x00", "little")
    call4(cb_cap, (SCR_VA, 99))
    cap_ready_en = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert "Auto-OC plugin ready! Safe max clocks:" in cap_ready_en and "1581/460 (Bat.)" in cap_ready_en
    check_3line_caption(cap_ready_en, "EN_P3_PLUGIN_READY")
    mock_desired_lang[0] = 0x7572

    # A-button cycle in Docked + Plugin: 3 -> 0 -> 2 -> 3 (Eco hidden, OC visible!)
    seen_oc_dk = []
    for _ in range(3):
        call4(cb_step, (BTN_VA, 0xFFFFFFFF))
        seen_oc_dk.append(struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0])
    assert seen_oc_dk == [0, 2, 3], f"Docked+Plugin A-cycle must be [0,2,3], got {seen_oc_dk}"

    # Present unlocks hcap=60, AF=16x, shadow_amort=0, Docked Smart-DRS (drs_force_100=0)!
    for hb_tick in (2, 3):
        mu4.mem_write(shared_va + 0x6B8, struct.pack("<I", hb_tick))
        fake_tick[0] += 640000
        call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (3, 3)
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x64, 4))[0] == 1   # AF=16x
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x70, 4))[0] == 0   # shadow_amort=0
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 0    # Docked 1080p -> Smart-DRS=0

    # 19c: COMBO 4 — Handheld + Healthy Plugin (dock=0): 4 choices [0, 1, 2, 3] + adaptive DRS + RU/EN active captions!
    mock_perf_mode[0] = 0
    mu4.mem_write(shared_va + 0x544, struct.pack("<I", 0))
    mu4.mem_write(shared_va + 0x69C, struct.pack("<8I", 1, 2, 1785, 921, 1600, 54, 1, 4))
    ent_oc_hh = call4(cb_ent, (0xABCD, 18))
    _, _, _, _, c_cnt_oh, _, c_arr_oh, _, _ = struct.unpack("<IIIIIIQII", mu4.mem_read(ent_oc_hh, 40))
    assert c_cnt_oh == 4 and struct.unpack("<4I", mu4.mem_read(c_arr_oh, 16)) == (0, 1, 2, 3)

    # Case A: Handheld Charger (dock=0, status=2) -> drs_force_100=1 (locked native 720p!)
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1
    call4(cb_cap, (SCR_VA, 99))
    cap_act_ru = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert cap_act_ru == "Авто-разгон плагином: 1785/921 МГц (54°C).\nДо 60 FPS, чёткое 720p/1080p, 16x AF,\nSwitch-Reflex и авто-термоконтроль."
    check_3line_caption(cap_act_ru, "RU_P3_PLUGIN_ACTIVE")

    mock_desired_lang[0] = int.from_bytes(b"en-US\x00\x00\x00", "little")
    call4(cb_cap, (SCR_VA, 99))
    cap_act_en = ui_panes[(SCR_LAYOUT_VA, "T_Caption_00")][0]
    assert "Auto-OC plugin: 1785/921 MHz (54°C)." in cap_act_en
    check_3line_caption(cap_act_en, "EN_P3_PLUGIN_ACTIVE")

    # Case B: v2.5.4 Brownout-Proof Handheld: Bat (1) -> drs=0 (Smart-DRS), Stepdown (4) -> drs=0, Cable (2) -> drs=1 (100% Native 720p)!
    for st_val, exp_drs, hb_tick in ((1, 0, 5), (4, 0, 6), (2, 1, 7)):
        mu4.mem_write(shared_va + 0x6A0, struct.pack("<I", st_val))
        mu4.mem_write(shared_va + 0x6B8, struct.pack("<I", hb_tick))
        fake_tick[0] += 640000
        call4(pr4, (0x90001, 0x90002, 0))
        assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == exp_drs

    # 19d: ZERO-ERROR RUNTIME AUTO-FALLBACK (Heartbeat Freeze for 240 frames -> silent 3 -> 0 + Profile 3 vanishes!)
    # Run 239 frames with frozen heartbeat (hb=7) -> MUST stay healthy (4s/8s grace across Home/Sleep!)
    for _ in range(239):
        fake_tick[0] += 640000
        call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (3, 3), "Grace window dropped early (<240f)!"
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60

    # Frame 240 with frozen heartbeat -> instant zero-error auto-fallback (active=0, desired=3 preserved, hcap=30, drs=1, amort=0)!
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (0, 3), "Heartbeat-loss fallback 3->0 failed!"
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 30
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x70, 4))[0] == 0
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1
    # Profile 3 IMMEDIATELY disappears from Options (back to Stock HH 3 choices [0,1,2]), opening Options shows Quality safely!
    ent_stale = call4(cb_ent, (0xABCD, 18))
    _, _, _, _, c_cnt_st, _, c_arr_st, _, _ = struct.unpack("<IIIIIIQII", mu4.mem_read(ent_stale, 40))
    assert c_cnt_st == 3 and struct.unpack("<3I", mu4.mem_read(c_arr_st, 12)) == (0, 1, 2)
    mock_desired_lang[0] = 0x7572
    call4(cb_setup, (BTN_VA, ent_stale))
    assert struct.unpack("<I", mu4.mem_read(BTN_VA + 0x4C, 4))[0] == 0
    assert ui_panes[(BTN_LAYOUT_VA, "T_Text_00")][0] == "Качество (30 FPS)"
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x674, 4))[0] == 3  # desired=3 preserved until user changes!

    # Heartbeat resumes (hb=8) -> auto-restores Profile 3 (active=3, hcap=60) + 4 choices [0,1,2,3]!
    mu4.mem_write(shared_va + 0x6B8, struct.pack("<I", 8))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (3, 3)
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(call4(cb_ent, (0xABCD, 18)), 40))[4] == 4

    # Immediate plugin backend error (sysmod_oc_backend=0) -> instant 0-frame auto-fallback 3 -> 0 + Profile 3 disappears!
    mu4.mem_write(shared_va + 0x6B4, struct.pack("<I", 0))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (0, 3)
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 30
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(call4(cb_ent, (0xABCD, 18)), 40))[4] == 3

    # 19e: v2.5.5 PURE STANDALONE sys-clk LIVE ADAPTATION (sysmod_oc_cap=0, zero dev-sysmodule!)
    #      1581 MHz (Bat MidOC -> Tier 1 -> drs=0) <-> 1787 MHz (Cable FullOC -> Tier 2 -> HH drs=1 / DK drs=0) -> 1020 MHz (Stock -> Profile 4 hidden & falls back 3->0)!
    mu4.mem_write(shared_va + 0x69C, struct.pack("<8I", 0, 0, 0, 0, 0, 0, 0, 0))  # pure standalone!
    mock_perf_mode[0] = 0
    mu4.mem_write(shared_va + 0x544, struct.pack("<I", 0))

    # Step 1: Erista Battery sys-clk (1581 MHz) -> oc_tier=1, active=3, hcap=60, drs_force_100=0 (Smart-DRS), 4 choices!
    mock_cpu_bench_ticks[0] = 398  # 1581 MHz
    call4(cb_setup, (BTN_VA, ent_stale))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (3, 3)
    assert struct.unpack("<III", mu4.mem_read(shared_va + 0x678, 12)) == (1581, 1, 1)
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 60
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 0
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(call4(cb_ent, (0xABCD, 18)), 40))[4] == 4

    # Step 2: Plug in Cable (sys-clk switches to 1785/768..921 MHz -> 1787 MHz) -> live Tier 1->2 flip -> HH drs_force_100=1 (100% Native 720p)!
    mock_cpu_bench_ticks[0] = 352  # 1787 MHz
    call4(cb_setup, (BTN_VA, ent_stale))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<III", mu4.mem_read(shared_va + 0x678, 12)) == (1787, 1, 2)
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1

    # Step 3: Dock at 1787 MHz (FullOC Docked 1080p) -> drs_force_100=0 (Smart-DRS 1080p) & 3 choices [0,2,3]!
    mock_perf_mode[0] = 1
    mu4.mem_write(shared_va + 0x544, struct.pack("<I", 1))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 0
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(call4(cb_ent, (0xABCD, 18)), 40))[4] == 3

    # Step 4: Turn sys-clk OFF (Stock 1020 MHz, 2 consecutive probes) -> oc_detected=0, Profile 4 vanishes (Stock DK=2 choices [0,2]) & auto-falls-back 3->0 (Quality 30, drs=1)!
    mock_cpu_bench_ticks[0] = 617  # 1020 MHz stock
    call4(cb_setup, (BTN_VA, ent_stale))
    call4(cb_setup, (BTN_VA, ent_stale))
    fake_tick[0] += 640000
    call4(pr4, (0x90001, 0x90002, 0))
    assert struct.unpack("<III", mu4.mem_read(shared_va + 0x678, 12)) == (1020, 0, 0)
    assert struct.unpack("<II", mu4.mem_read(shared_va + 0x670, 8)) == (0, 3)
    assert struct.unpack("<I", mu4.mem_read(shared_va + 0x9C, 4))[0] == 30
    assert struct.unpack("<I", mu4.mem_read(BSS_DRS_FLAG_VA, 4))[0] == 1
    assert struct.unpack("<IIIIIIQII", mu4.mem_read(call4(cb_ent, (0xABCD, 18)), 40))[4] == 2

    print("[PASS] Unicorn Test 19: v2.5.5 Dynamic 4-Combo Visibility + Standalone sys-clk Tier1(1581->drs0)/Tier2(1787->HH drs1,DK drs0)/Stock(1020->hide+fallback) + Plugin Handshake/Fallback verified!")

    print("\nALL 19 REAL-ARM64 UNICORN END-TO-END EXECUTION TESTS PASSED 100%!")


if __name__ == "__main__":
    p = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "out/atmosphere/contents/0100F2C0115B6000/exefs/subsdk1"
    run_test(p)
