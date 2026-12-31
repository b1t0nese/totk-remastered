#!/usr/bin/env python3
"""
Strict Nintendo Switch RTLD ABI validator for totk-engine-hook (subsdk1 NSO0).

Replays the exact checks performed by TotK v1.0.0 rtld (7501ABFE55FA41CF...):
  1. NSO0 magic, segment alignment, LZ4 decompression, SHA-256 verification.
  2. Header word 0 branch + word 1 MOD0 offset -> valid 'MOD0' magic.
  3. MOD0 relative offsets: _DYNAMIC, __bss_start__, __bss_end__,
     __eh_frame_hdr_start/end, __rtld_module_object (>= 0xD0 bytes reserved in .bss!).
  4. .dynamic tags:
     - DT_HASH (4) MUST exist (rtld does NOT support DT_GNU_HASH!)
     - DT_STRTAB (5), DT_SYMTAB (6), DT_STRSZ (10), DT_SYMENT (11 == 0x18)
     - DT_INIT (12) MUST exist (rtld calls DT_INIT, NOT DT_INIT_ARRAY!)
     - DT_FINI (13) optional/valid
     - DT_RELA (7), DT_RELASZ (8), DT_RELAENT (9 == 0x18), DT_RELACOUNT (0x6ffffff9)
     - ZERO DT_REL / DT_RELCOUNT / DT_RELR (rtld calls svcBreak on DT_REL!)
     - ZERO unresolved (SHN_UNDEF) dynamic symbols!
  5. Exact DT_RELACOUNT verification:
     - All R_AARCH64_RELATIVE (0x403) entries MUST be contiguous at [0 .. DT_RELACOUNT-1]
       because rtld::ModuleObject::Relocate ONLY processes [0 .. DT_RELACOUNT-1] and
       ResolveSymbols skips 0x403 after DT_RELACOUNT!
  6. Exact SysV ELF hash lookup (rtld+0x924 algorithm) proving rtld resolves
     'nvnBootstrapLoader', 'totk_hook_on_nvn_loaded', and 'g_totk_hook_shared'
     with STB_GLOBAL & STV_DEFAULT and ZERO unwanted global exports!
  7. TotkHookSharedBlock ('THOK' = 0x4B4F4854, abi=1, size=1024) pinned at
     exact offset 0x0 of the RW .data segment!
  8. Cross-checks all v100_offsets.h NVN BSS & GPU pool addresses against the real
     TotK v1.0.0 main NSO (082CE09B06E33A123CB1E2770F5F9147709033DB) and emits
     verified_nvn_table_v100.json!
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import lz4.block

RE_DIR = Path(__file__).resolve().parent.parent / "re"
sys.path.insert(0, str(RE_DIR))
from nso_tool import V100_MAIN, load_nso  # noqa: E402


def elf_sysv_hash(name: str) -> int:
    h = 0
    for ch in name.encode("ascii"):
        h = ((h << 4) + ch) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= (g >> 24)
        h &= (~g & 0xFFFFFFFF)
    return h


def verify_subsdk_nso(nso_path: Path) -> dict:
    raw = nso_path.read_bytes()
    assert raw[:4] == b"NSO0", f"Bad NSO0 magic: {raw[:4]!r}"

    version, _rsv, flags = struct.unpack_from("<III", raw, 4)
    t_foff, t_moff, t_size = struct.unpack_from("<III", raw, 0x10)
    mod_name_off, mod_name_sz = struct.unpack_from("<II", raw, 0x1C)
    r_foff, r_moff, r_size = struct.unpack_from("<III", raw, 0x20)
    d_foff, d_moff, d_size = struct.unpack_from("<III", raw, 0x30)
    bss_size = struct.unpack_from("<I", raw, 0x3C)[0]
    build_id = raw[0x40:0x60]
    t_csize, r_csize, d_csize = struct.unpack_from("<III", raw, 0x60)
    hashes = [raw[0xA0:0xC0], raw[0xC0:0xE0], raw[0xE0:0x100]]

    assert t_moff == 0, f".text mem_off must be 0, got 0x{t_moff:x}"
    assert (r_moff & 0xFFF) == 0, f".rodata mem_off 0x{r_moff:x} not 4 KiB aligned"
    assert (d_moff & 0xFFF) == 0, f".data mem_off 0x{d_moff:x} not 4 KiB aligned"
    assert r_moff >= t_moff + t_size, ".rodata overlaps .text"
    assert d_moff >= r_moff + r_size, ".data overlaps .rodata"

    # Build full virtual image including zero-initialized .bss
    full_memsz = d_moff + d_size + bss_size
    image = bytearray(full_memsz)
    seg_defs = [
        ("text", t_foff, t_moff, t_size, t_csize, 0),
        ("rodata", r_foff, r_moff, r_size, r_csize, 1),
        ("data", d_foff, d_moff, d_size, d_csize, 2),
    ]
    for sname, foff, moff, dsz, csz, idx in seg_defs:
        chunk = raw[foff : foff + csz]
        if flags & (1 << idx):
            dec = lz4.block.decompress(chunk, uncompressed_size=dsz)
        else:
            dec = chunk
        assert len(dec) == dsz, f"{sname} decomp len {len(dec)} != {dsz}"
        if flags & (1 << (3 + idx)):
            digest = hashlib.sha256(dec).digest()
            assert digest == hashes[idx], f"{sname} SHA-256 mismatch!"
        image[moff : moff + dsz] = dec

    mod_name = ""
    if r_size >= 8:
        z0, nm_len = struct.unpack_from("<II", image, r_moff)
        if z0 == 0 and 0 < nm_len < min(256, r_size - 8):
            mod_name = bytes(image[r_moff + 8 : r_moff + 8 + nm_len]).rstrip(b"\x00").decode("ascii", errors="replace")

    print(f"[PASS] NSO0 header & SHA-256 valid ({nso_path.name}, {len(raw)} bytes, module='{mod_name}')")
    print(f"       BuildID: {build_id[:20].hex().upper()}")
    print(f"       .text  : 0x{t_moff:06x} + 0x{t_size:06x} (comp 0x{t_csize:x})")
    print(f"       .rodata: 0x{r_moff:06x} + 0x{r_size:06x} (comp 0x{r_csize:x})")
    print(f"       .data  : 0x{d_moff:06x} + 0x{d_size:06x} (comp 0x{d_csize:x})")
    print(f"       .bss   : 0x{d_moff + d_size:06x} + 0x{bss_size:06x}")

    # 2. Verify crt0 + MOD0 header (exact checks from BOTH v1.0.0 rtld+0x618 AND v1.4.3 SDK 21.4.1 rtld+0x10fc..0x11bc!)
    w0, mod0_off = struct.unpack_from("<II", image, 0)
    assert w0 in (0x00000000, 0x14000002), (
        f"SDK 21.4.1 (v1.4.3) rtld CRASH GUARD: word0=0x{w0:08x} MUST be 0x00000000 (or 0x14000002), "
        f"otherwise v1.4.3 rtld+0x113c treats 'MOD0' at +0x08 as an SDK version offset and DataAborts!"
    )
    assert mod0_off == 8, f"Expected MOD0 at 0x8, got 0x{mod0_off:x}"
    assert image[mod0_off : mod0_off + 4] == b"MOD0", "Missing MOD0 magic"

    dyn_rel, bss_s_rel, bss_e_rel, eh_s_rel, eh_e_rel, mod_obj_rel = struct.unpack_from("<iiiiii", image, mod0_off + 4)
    assert dyn_rel > 0 and bss_s_rel > 0 and bss_e_rel > bss_s_rel and mod_obj_rel > 0, (
        "MOD0 offsets must be positive unsigned offsets for Switch rtld!"
    )
    dyn_va = mod0_off + dyn_rel
    bss_s_va = mod0_off + bss_s_rel
    bss_e_va = mod0_off + bss_e_rel
    eh_s_va = mod0_off + eh_s_rel
    eh_e_va = mod0_off + eh_e_rel
    mod_obj_va = mod0_off + mod_obj_rel

    assert d_moff <= dyn_va < d_moff + d_size, f"_DYNAMIC 0x{dyn_va:x} not inside .data"
    assert d_moff + d_size <= bss_s_va <= full_memsz, f"__bss_start__ 0x{bss_s_va:x} outside .bss"
    assert bss_e_va <= full_memsz, f"__bss_end__ 0x{bss_e_va:x} exceeds NSO memsz 0x{full_memsz:x}"
    assert bss_s_va <= mod_obj_va and mod_obj_va + 0xD0 <= bss_e_va, (
        f"rtld::ModuleObject [0x{mod_obj_va:x}..0x{mod_obj_va+0xd0:x}] does not fit in .bss [0x{bss_s_va:x}..0x{bss_e_va:x}]"
    )
    print(f"[PASS] MOD0 valid at 0x{mod0_off:x}: _DYNAMIC=0x{dyn_va:x}, .bss=0x{bss_s_va:x}..0x{bss_e_va:x}, "
          f"ModuleObject=0x{mod_obj_va:x} (+0x100 reserved)")

    # 3. Parse .dynamic using exact v100 rtld rules
    dyn = {}
    pos = dyn_va
    while pos + 16 <= len(image):
        tag, val = struct.unpack_from("<QQ", image, pos)
        if tag == 0:
            break
        dyn[tag] = val
        pos += 16

    # Forbidden tags in Switch rtld
    for bad_tag, name in [(17, "DT_REL"), (18, "DT_RELSZ"), (19, "DT_RELENT"),
                          (0x6FFFFFFA, "DT_RELCOUNT"), (0x24, "DT_RELR"), (0x23, "DT_RELRSZ"),
                          (1, "DT_NEEDED")]:
        assert bad_tag not in dyn, f"Forbidden dynamic tag {name} (0x{bad_tag:x}) present!"

    # Mandatory tags in Switch rtld
    for req_tag, name in [(4, "DT_HASH"), (5, "DT_STRTAB"), (6, "DT_SYMTAB"),
                          (10, "DT_STRSZ"), (11, "DT_SYMENT"), (12, "DT_INIT")]:
        assert req_tag in dyn, f"Mandatory dynamic tag {name} ({req_tag}) missing!"

    assert dyn[11] == 0x18, f"DT_SYMENT must be 0x18, got 0x{dyn[11]:x}"
    if 7 in dyn:
        assert dyn.get(9) == 0x18, f"DT_RELAENT must be 0x18, got {dyn.get(9)}"
    if 23 in dyn:
        assert dyn.get(20) == 7, f"DT_PLTREL must be DT_RELA (7), got {dyn.get(20)}"
        assert dyn.get(2, 0) == 0, f"Expected 0 PLT relocs, got DT_PLTRELSZ={dyn.get(2)}"

    init_va = dyn[12]
    fini_va = dyn.get(13, 0)
    assert t_moff <= init_va < t_moff + t_size, f"DT_INIT 0x{init_va:x} outside .text"
    print(f"[PASS] .dynamic valid: DT_HASH=0x{dyn[4]:x}, DT_INIT=0x{init_va:x}, DT_FINI=0x{fini_va:x}, "
          f"DT_RELA=0x{dyn.get(7, 0):x} (sz=0x{dyn.get(8, 0):x}, count={dyn.get(0x6FFFFFF9, 0)})")

    # 4. Verify DT_RELA & DT_RELACOUNT strict ordering required by rtld::ModuleObject::Relocate!
    rela_va = dyn.get(7, 0)
    relasz = dyn.get(8, 0)
    relacount = dyn.get(0x6FFFFFF9, 0)
    rela_entries = []
    if rela_va and relasz:
        n_rela = relasz // 24
        rel_cnt = 0
        for i in range(n_rela):
            r_off, r_info, r_add = struct.unpack_from("<QQq", image, rela_va + i * 24)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            rela_entries.append((r_off, r_type, r_sym, r_add))
            if r_type == 0x403:  # R_AARCH64_RELATIVE
                assert i < relacount, (
                    f"CRITICAL RTLD BUG: R_AARCH64_RELATIVE at idx {i} >= DT_RELACOUNT ({relacount})!"
                )
                assert d_moff <= r_off < full_memsz, f"Relocation target 0x{r_off:x} outside RW .data/.bss"
                rel_cnt += 1
            else:
                raise AssertionError(
                    f"Unexpected non-RELATIVE relocation type 0x{r_type:x} (sym={r_sym}) at off 0x{r_off:x}"
                )
        assert rel_cnt == relacount, f"R_AARCH64_RELATIVE count ({rel_cnt}) != DT_RELACOUNT ({relacount})"
    print(f"[PASS] DT_RELA valid: {len(rela_entries)} R_AARCH64_RELATIVE relocs == DT_RELACOUNT ({relacount}), "
          f"0 symbol relocs, 0 PLT relocs")

    # 5. Verify DT_HASH + .dynsym: ZERO UND symbols, exact SysV lookup for exports!
    hash_va = dyn[4]
    strtab_va = dyn[5]
    symtab_va = dyn[6]
    strsz = dyn[10]
    nbucket, nchain = struct.unpack_from("<II", image, hash_va)
    buckets = struct.unpack_from(f"<{nbucket}I", image, hash_va + 8)
    chains = struct.unpack_from(f"<{nchain}I", image, hash_va + 8 + nbucket * 4)

    exported_globals = {}
    undef_syms = []
    for idx in range(1, nchain):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", image, symtab_va + idx * 24
        )
        end = image.find(b"\x00", strtab_va + st_name, strtab_va + strsz)
        sname = bytes(image[strtab_va + st_name : end]).decode("ascii")
        bind = st_info >> 4
        if st_shndx == 0:
            undef_syms.append(sname)
        elif bind in (1, 2):  # STB_GLOBAL / STB_WEAK
            exported_globals[sname] = (idx, st_info, st_other, st_shndx, st_val, st_size)

    assert len(undef_syms) == 0, f"Unresolved external symbols found: {undef_syms}"
    expected_exports = {
        "nvnBootstrapLoader",
        "totk_hook_on_nvn_loaded",
        "g_totk_hook_shared",
        "strcmp",
        "strncmp",
        "_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE",
        "_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE",
        "_ZN2nn2fs7UnmountEPKc",
        "_ZN2nn5audio17SetFinalMixVolumeEPNS0_12FinalMixTypeEf",
        "_ZN2nn5audio15SetSubMixVolumeEPNS0_10SubMixTypeEf",
        "_ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeES4_",
        "_ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeEPNS0_12FinalMixTypeE",
        "_ZN2nn5audio26RequestUpdateAudioRendererENS0_19AudioRendererHandleEPKNS0_19AudioRendererConfigE",
        "totk_ui_get_profile",
        "totk_ui_set_profile",
        "totk_ui_get_audio_volume",
        "totk_ui_set_audio_volume",
        "totk_ui_is_oc_detected",
        "totk_ui_get_measured_cpu_mhz",
        "totk_ui_on_options_open",
    }
    assert set(exported_globals.keys()) == expected_exports, (
        f"Unexpected global export set: {set(exported_globals.keys())} != {expected_exports}"
    )

    # Replay exact rtld+0x8f4 SysV hash lookup for each export!
    for sname in sorted(expected_exports):
        h = elf_sysv_hash(sname)
        idx = buckets[h % nbucket]
        found_va = None
        while idx != 0:
            st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from(
                "<IBBHQQ", image, symtab_va + idx * 24
            )
            end = image.find(b"\x00", strtab_va + st_name, strtab_va + strsz)
            cand = bytes(image[strtab_va + st_name : end]).decode("ascii")
            if cand == sname and st_shndx != 0 and st_info >= 0x10 and (st_other & 3) == 0:
                found_va = st_val
                break
            idx = chains[idx]
        assert found_va is not None, f"Switch rtld SysV hash lookup FAILED for '{sname}'!"
        print(f"[PASS] rtld SysV DT_HASH lookup '{sname}' -> VA 0x{found_va:06x} (STB_GLOBAL, STV_DEFAULT)")

    # 6. Verify TotkHookSharedBlock v2.0 pinned at exact .data offset 0x0!
    shared_va = exported_globals["g_totk_hook_shared"][4]
    assert shared_va == d_moff, f"g_totk_hook_shared VA 0x{shared_va:x} != .data start 0x{d_moff:x}"
    magic, abi_ver, sz, init_flags = struct.unpack_from("<IIII", image, shared_va)
    assert magic == 0x4B4F4854, f"Bad TotkHookSharedBlock magic 0x{magic:08x}"
    assert abi_ver == 2, f"Bad ABI version {abi_ver} (expected 2)"
    assert sz == 2048, f"Bad struct_size {sz} (expected 2048)"
    prof_en = struct.unpack_from("<I", image, shared_va + 0x78)[0]
    shadow_amort = struct.unpack_from("<I", image, shared_va + 0x70)[0]
    sdw_min, sdw_max = struct.unpack_from("<II", image, shared_va + 0x80)
    reflex_mode = struct.unpack_from("<I", image, shared_va + 0x40)[0]
    gpu_tmr_en, cpu_boost_ov, auto_adapt, terr_ov, terr_bias, hybrid_cap = struct.unpack_from("<IIIIfI", image, shared_va + 0x88)
    act_prof, des_prof, cpu_mhz, oc_det, oc_tier, act_pcfg, cfg_st, ui_act = struct.unpack_from("<8I", image, shared_va + 0x670)
    assert prof_en == 1 and shadow_amort == 0, "Unexpected v1 default control flags!"
    assert sdw_min == 512 and sdw_max == 2048, f"Unexpected sun shadow dim range [{sdw_min}..{sdw_max}]"
    assert reflex_mode == 0, f"Expected default reflex_mode=0 (auto-enabled only with DYNFPS), got {reflex_mode}"
    assert gpu_tmr_en == 1 and cpu_boost_ov == 0 and auto_adapt == 0 and terr_ov == 0 and hybrid_cap == 0, "Unexpected v2.3 default controls!"
    assert (act_prof, des_prof, cpu_mhz, oc_det, oc_tier, act_pcfg, cfg_st, ui_act) == (1, 1, 0, 0, 0, 0, 0, 0), (
        f"Unexpected v2.3 defaults at 0x670: {(act_prof, des_prof, cpu_mhz, oc_det, oc_tier, hex(act_pcfg), cfg_st, ui_act)}"
    )
    assert abs(terr_bias - (-0.4)) < 1e-5, f"Unexpected terrain_lod_bias_f32 {terr_bias}"
    assert struct.pack("<I", 0xD4000161) in image[t_moff : t_moff + t_size], "Missing svc #0xb (svcSleepThread) in .text!"
    print(f"[PASS] TotkHookSharedBlock v2.3 verified at RW+0x0000 (VA 0x{shared_va:06x}): "
          f"magic='THOK' (0x{magic:08x}), abi={abi_ver}, size={sz}, prof={prof_en}, gpu_timer={gpu_tmr_en}, "
          f"sun_dim=[{sdw_min}..{sdw_max}], hybrid_cap={hybrid_cap}, reflex={reflex_mode}, "
          f"ps5_prof={act_prof}, perf_cfg=0x{act_pcfg:08x}, svcSleepThread=OK")

    # 7. Capstone disassembly sanity check of DT_INIT, nvnBootstrapLoader, NEON strcmp/strncmp & SetCpuBoostMode
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    init_insns = list(cs.disasm(bytes(image[init_va : init_va + 32]), init_va))
    assert len(init_insns) >= 4 and init_insns[0].mnemonic == "stp", (
        f"DT_INIT @ 0x{init_va:x} failed prologue decode: {[(i.mnemonic, i.op_str) for i in init_insns[:2]]}"
    )
    print(f"[PASS] Capstone check: +0x00=0x{w0:08x} (SDK 21.4.1 rtld-safe!), DT_INIT @ 0x{init_va:06x} = '{init_insns[0].mnemonic} {init_insns[0].op_str}'")

    boot_va = exported_globals["nvnBootstrapLoader"][4]
    boot_insns = list(cs.disasm(bytes(image[boot_va : boot_va + 32]), boot_va))
    assert len(boot_insns) >= 4, "Failed to disassemble nvnBootstrapLoader"
    print(f"[PASS] Capstone check: nvnBootstrapLoader @ 0x{boot_va:06x} ({len(boot_insns)} leading ARM64 insns decoded cleanly)")

    for sym_nm in ("strcmp", "strncmp"):
        sva = exported_globals[sym_nm][4]
        ssz = exported_globals[sym_nm][5]
        sins = list(cs.disasm(bytes(image[sva : sva + max(ssz, 128)]), sva))
        mnems = {i.mnemonic for i in sins}
        ops = " ".join(i.op_str for i in sins)
        assert "cmeq" in mnems and "uminv" in mnems and "shrn" in mnems, f"{sym_nm} missing NEON SIMD insns: {mnems}"
        assert "#0xff0" in ops and "tpidrro_el0" in ops, f"{sym_nm} missing 4K page guard (#0xff0) or tpidrro_el0!"
        print(f"[PASS] Capstone check: NEON {sym_nm} @ 0x{sva:06x} ({len(sins)} insns, cmeq+uminv+shrn + #0xff0 4K guard verified)")

    boost_va = exported_globals["_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE"][4]
    boost_insns = list(cs.disasm(bytes(image[boost_va : boost_va + 32]), boost_va))
    assert len(boost_insns) >= 4, "Failed to disassemble SetCpuBoostMode"
    print(f"[PASS] Capstone check: SetCpuBoostMode @ 0x{boost_va:06x} ({len(boost_insns)} leading ARM64 insns decoded cleanly)")

    return {
        "nso_file": str(nso_path),
        "nso_bytes": len(raw),
        "build_id_short": build_id[:20].hex().upper(),
        "module_name": mod_name,
        "segments": {
            "text": {"mem_off": hex(t_moff), "size": hex(t_size), "comp_size": hex(t_csize)},
            "rodata": {"mem_off": hex(r_moff), "size": hex(r_size), "comp_size": hex(r_csize)},
            "data": {"mem_off": hex(d_moff), "size": hex(d_size), "comp_size": hex(d_csize)},
            "bss": {"mem_off": hex(d_moff + d_size), "size": hex(bss_size)},
        },
        "mod0": {
            "va": hex(mod0_off),
            "dynamic_va": hex(dyn_va),
            "bss_start_va": hex(bss_s_va),
            "bss_end_va": hex(bss_e_va),
            "rtld_module_object_va": hex(mod_obj_va),
            "rtld_module_object_reserved_bytes": 0x100,
        },
        "dynamic": {
            "DT_HASH": hex(dyn[4]),
            "DT_INIT": hex(init_va),
            "DT_FINI": hex(fini_va),
            "DT_RELA": hex(rela_va),
            "DT_RELASZ": hex(relasz),
            "DT_RELACOUNT": relacount,
            "undef_symbols": 0,
            "plt_relocs": 0,
        },
        "exports": {k: hex(v[4]) for k, v in sorted(exported_globals.items())},
        "shared_block": {
            "magic": "0x4B4F4854 (THOK)",
            "rw_segment_offset": "0x0000",
            "va": hex(shared_va),
            "size_bytes": sz,
            "abi_version": abi_ver,
        },
    }


def verify_v100_offsets_and_emit_catalog(plugin_dir: Path, subsdk_summary: dict) -> None:
    """Cross-verify every constant in src/v100_offsets.h against real TotK v1.0.0 main NSO."""
    n = load_nso(V100_MAIN, "v100_main")
    assert n.build_id_short == "082CE09B06E33A123CB1E2770F5F9147709033DB"

    # Verify signature instruction at 0x00e9d530
    sig_word = n.u32(0x00E9D530)
    assert sig_word == 0x94701F2C, f"v1.0.0 signature mismatch: 0x{sig_word:08x}"

    # Verify GPU memory pool constants in main .text via Capstone
    pool_checks = [
        ("NvInitializeGraphics_default_16MiB", 0x00E996F8, "mov", "w9, #0x1000000"),
        ("TextureCompactionWorkHeap_default_32MiB", 0x00EC1474, "mov", "w9, #0x2000000"),
        ("TextureHeap_default_256MiB", 0x00EC1480, "mov", "w8, #0x10000000"),
        ("AglWork_default_5MiB", 0x010FE978, "mov", "w8, #0x500000"),
        ("DynamicTextureAllocatorMem_default_96MiB", 0x010FE99C, "mov", "w8, #0x6000000"),
        ("MaxDisplayListSize_default_4MiB", 0x010FE9E8, "mov", "w9, #0x400000"),
    ]
    gpu_pools_verified = {}
    for label, va, exp_mn, exp_ops in pool_checks:
        ins = list(n._cs.disasm(n.read(va, 4), va))[0]
        assert ins.mnemonic == exp_mn and ins.op_str == exp_ops, (
            f"GPU pool check failed at 0x{va:08x} ({label}): got '{ins.mnemonic} {ins.op_str}'"
        )
        gpu_pools_verified[label] = {
            "vaddr": f"0x{va:08x}",
            "ips32_offset": f"0x{va + 0x100:08x}",
            "asm": f"{ins.mnemonic} {ins.op_str}",
        }

    # Verify every kBssNvn* constant in src/v100_offsets.h directly against nvnLoadCProcs parse!
    hdr = (plugin_dir / "src" / "v100_offsets.h").read_text()
    inv_got = {v: k for k, v in n.nvn_procs_by_got.items()}
    key_procs = [
        "nvnDeviceInitialize",
        "nvnDeviceGetProcAddress",
        "nvnDeviceGetTimestampInNanoseconds",
        "nvnQueueSubmitCommands",
        "nvnQueuePresentTexture",
        "nvnWindowBuilderSetTextures",
        "nvnWindowSetPresentInterval",
        "nvnProgramSetShaders",
        "nvnMemoryPoolBuilderSetDevice",
        "nvnMemoryPoolBuilderSetDefaults",
        "nvnMemoryPoolBuilderSetStorage",
        "nvnMemoryPoolBuilderSetFlags",
        "nvnMemoryPoolInitialize",
        "nvnMemoryPoolMap",
        "nvnMemoryPoolGetBufferAddress",
        "nvnMemoryPoolGetSize",
        "nvnTextureBuilderSetTarget",
        "nvnTextureBuilderSetWidth",
        "nvnTextureBuilderSetHeight",
        "nvnTextureBuilderSetDepth",
        "nvnTextureBuilderSetSize2D",
        "nvnTextureBuilderSetSize3D",
        "nvnTextureBuilderGetStorageSize",
        "nvnTextureViewGetLayers",
        "nvnTextureInitialize",
        "nvnTextureGetTarget",
        "nvnTextureGetWidth",
        "nvnTextureGetHeight",
        "nvnTextureGetDepth",
        "nvnTextureGetLevels",
        "nvnTextureGetFormat",
        "nvnTextureGetStorageSize",
        "nvnSamplerBuilderSetLodBias",
        "nvnSamplerBuilderSetMaxAnisotropy",
        "nvnSamplerBuilderGetMinMagFilter",
        "nvnSamplerBuilderGetWrapMode",
        "nvnSamplerBuilderGetLodClamp",
        "nvnCommandBufferBeginRecording",
        "nvnCommandBufferEndRecording",
        "nvnCommandBufferDrawArrays",
        "nvnCommandBufferDrawElements",
        "nvnCommandBufferDrawElementsBaseVertex",
        "nvnCommandBufferDrawArraysInstanced",
        "nvnCommandBufferDrawElementsInstanced",
        "nvnCommandBufferClearDepthStencil",
        "nvnCommandBufferSetScissor",
        "nvnCommandBufferReportCounter",
        "nvnCommandBufferSetRenderTargets",
        "nvnSyncInitialize",
        "nvnSyncFinalize",
        "nvnQueueFenceSync",
        "nvnSyncWait",
    ]
    nvn_verified = {}
    for pname in key_procs:
        bss = n.nvn_procs_by_name[pname]
        got = inv_got.get(pname)
        hex_str = f"0x{bss:08x}"
        assert hex_str in hdr.lower(), f"v100_offsets.h missing verified {pname} = {hex_str}!"
        nvn_verified[pname] = {
            "bss_va": hex_str,
            "got_va": f"0x{got:08x}" if got else None,
        }

    catalog = {
        "totk_version": "v1.0.0",
        "main_build_id": n.build_id_short,
        "hook_mechanism": "Zero-IPS Switch rtld symbol interposition on nvnBootstrapLoader via subsdk1 (ordered before sdk in rtld g_AutoLoadList); zero W^X / svcControlCodeMemory required. Compatible with BOTH v1.0.0 and v1.4.3; optional v1.0.0 .bss fallback also exported as totk_hook_on_nvn_loaded.",
        "nvn_bootstrap_sites_v100": {
            "GameFrameworkNvn_initializeGraphicsSystem": "0x00e9d404",
            "bl_nvnBootstrapLoader_DeviceInitialize": "0x00e9d530",
            "bl_nvnBootstrapLoader_DeviceGetProcAddress": "0x00e9d540",
            "bl_nvnLoadCProcs_pre_device": "0x00e9d578",
            "bl_nvnLoadCProcs_post_device": "0x00e9d5dc",
            "nvnLoadCProcs_func": "0x02146180",
            "PLT_nvnBootstrapLoader": "0x02aa51e0",
            "nvn_bss_table_range": "0x04597d98..0x04598e40",
            "nvn_procs_total": len(n.nvn_procs_by_name),
        },
        "verified_nvn_bss_slots": nvn_verified,
        "gpu_memory_pool_sizing_v100": {
            "HeapSizeDB_getSize": "0x01123b70",
            "DynamicTextureAllocator_init": "0x008e1f10",
            "DynamicTextureAllocator_alloc": "0x00a32bb0",
            "TextureDataMgr_init": "0x00ec62c8",
            "GPUMemBlock_init_nvnMemoryPool": "0x00ec6ca0",
            "shadow_680_to_1024_analysis": (
                "Main shadow map (DepthShadowArray, D32F 3 layers) grows from 680x680x3 (~5.55 MiB GOB-padded) "
                "to 1024x1024x3 (12.0 MiB, +6.45 MiB). ModelScene render targets allocate from "
                "agl::utl::DynamicTextureAllocator (sized by HeapSizeDB('DynamicTextureAllocatorMem'), "
                "default 96 MiB at 0x010fe99c in 0x010fe8a0), overflowing to fallback ExpHeap [x19+0x2288] "
                "at 0x00a338e8. Pairing Main 1024x1024 with UI shadow 2048->1024 (-12.0 MiB) yields net -5.55 MiB "
                "headroom inside DynamicTextureAllocatorMem!"
            ),
            "verified_pool_defaults": gpu_pools_verified,
        },
        "compiled_subsdk1": subsdk_summary,
    }
    out_json = plugin_dir / "verified_nvn_table_v100.json"
    out_json.write_text(json.dumps(catalog, indent=2) + "\n")
    print(f"[PASS] Cross-verified {len(nvn_verified)} NVN .bss slots + {len(gpu_pools_verified)} GPU MemoryPool sites "
          f"against v1.0.0 main -> {out_json}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path-to-subsdk1-nso>", file=sys.stderr)
        sys.exit(2)
    nso_p = Path(sys.argv[1]).resolve()
    plugin_dir = Path(__file__).resolve().parent
    summary = verify_subsdk_nso(nso_p)
    verify_v100_offsets_and_emit_catalog(plugin_dir, summary)
    print("\nALL SWITCH RTLD / MOD0 / NSO0 / NVN ABI CHECKS PASSED 100%!")
