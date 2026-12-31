#!/usr/bin/env python3
"""Exhaustive Independent Round-Trip & Bit-Exactness Verifier for TotK 0-Byte In-Place Switch RomFS Packs.

Verifies EVERY generated profile (Stock-UltraCrisp, Stock-Remastered, Stock-Native1080p, Stock-Smooth-Latency)
across BOTH v1.0.0 (`out/`) and v1.4.3 (`out_v143/`) — 8 full LayeredFS builds:
  1. Exact file footprint (4 archives for lean profiles; 6 files for Stock-Remastered; zero stale RESTBL files).
  2. Zstd frame verification: exact vanilla `dict_id`, exact `content_size == len(vanilla_uncomp)`,
     and `window_size <= vanilla_window_size`.
  3. 0-byte uncompressed delta (`len(new_dec) == len(orig_dec)`) on EVERY SARC and standalone BYML;
     100% bit-identical SARC header + SFAT + SFNT (`new_dec[:data_off] == orig_dec[:data_off]`);
     exact vanilla member offsets; bit-exact preservation of ALL unmodified SARC members.
  4. Zero-edit bit-exactness proof (`patch_byml_inplace(orig, []) == orig` and
     `patch_aamp_v2_inplace(orig, []) == orig`) on EVERY modified BYML & AAMP member!
  5. Full deep BYML v7 & AAMP v2 verification:
     - Every target parameter equals profile spec with exact scalar type,
     - EVERY untouched key/param across the ENTIRE file is 100% bit-identical to vanilla
       (proving zero shared-container BYML aliasing and zero shared-pool AAMP collateral damage!).
  6. Safety invariants (`env_sturct_size==4096`, `create_dof==True`, `cascade_num==3`,
     `DisplayRadius <= LoadRadius - 25m`, `LoadRadius` & `CalcRadius` untouched, Switch 2 `Ounce` preserved).
  7. Vanilla RESTBL check proving `vanilla_restbl >= actual_uncomp` (0-byte delta!).
"""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from build_romfs_profiles import (
    ACTOR_INFO_REL_BY_VER,
    APP_GMS_CONF_MEMBER,
    APP_PKG_REL,
    BOOTUP_DOF_MGR_MEMBER,
    BOOTUP_MODINIT_MEMBER,
    BOOTUP_MSEP_MEMBER,
    BOOTUP_REL,
    ENV_CCR_MEMBERS,
    ENV_DOF_MEMBERS,
    ENV_MAIN_FOG_MEMBER,
    ENV_MASTER_FIELD_MEMBER,
    ENV_PALETTE_REL,
    ENV_SCENE_REL,
    ENV_SHPP_COMMON_MEMBER,
    ENV_SHPP_FREQ_MEMBER,
    ENV_SSAO_MEMBERS,
    GRASS_PACK_REL,
    OUTDOOR_DEHAZE_PALETTES,
    PROFILES,
    ProfileSpec,
    RESTBL_REL_BY_VER,
    ZSDIC_REL,
    _compute_env_palette_edits,
    compute_actor_info_lod_edits,
    compute_grass_member_edits,
    expected_files_for_profile,
    load_vanilla_inputs,
)
from lib_totk_formats import (
    AAMP_TYPE_COLOR4,
    AAMP_TYPE_F32,
    AAMP_TYPE_QUAT,
    AAMP_TYPE_VEC2,
    AAMP_TYPE_VEC3,
    AAMP_TYPE_VEC4,
    BymlFloat32,
    BymlInt32,
    DEFAULT_ROMFS_META,
    RestblTable,
    ZsDicManager,
    _byml_get_path,
    _byml_trees_equal_except,
    crc32_u32,
    f32_bits,
    f32_equal,
    parse_aamp_v2,
    parse_byml_any,
    parse_sarc_detailed,
    patch_aamp_v2_inplace,
    patch_byml_inplace,
)

ROMFS_DIR = Path(__file__).resolve().parent


def _diff_bytes(a: bytes, b: bytes) -> int:
    assert len(a) == len(b)
    return sum(x != y for x, y in zip(a, b))


def _assert_sarc_0byte_inplace(
    label: str,
    orig_dec: bytes,
    new_dec: bytes,
    expected_modified: set[str],
) -> tuple[dict[str, bytes], dict[str, bytes], int, int]:
    assert len(new_dec) == len(orig_dec), f"{label}: uncompressed SARC size changed ({len(new_dec)} != {len(orig_dec)})"
    ps_orig = parse_sarc_detailed(orig_dec)
    ps_new = parse_sarc_detailed(new_dec)
    assert len(ps_new.members) == len(ps_orig.members), f"{label}: member count mismatch"
    assert ps_new.data_off == ps_orig.data_off, f"{label}: data_off drifted"
    assert new_dec[: ps_orig.data_off] == orig_dec[: ps_orig.data_off], (
        f"{label}: SARC header/SFAT/SFNT is NOT bit-identical to vanilla!"
    )

    untouched_exact = 0
    sum_mod_diffs = 0
    for mo, mn in zip(ps_orig.members, ps_new.members):
        assert (mn.name, mn.nhash, mn.attr, mn.start_off, mn.end_off) == (
            mo.name,
            mo.nhash,
            mo.attr,
            mo.start_off,
            mo.end_off,
        ), f"{label}: SARC SFAT entry drifted on {mo.name}"
        assert len(mn.data) == len(mo.data), f"{label}: member {mo.name!r} length changed ({len(mn.data)} != {len(mo.data)})"
        if mn.name not in expected_modified:
            assert mn.data == mo.data, f"{label}: untouched member {mn.name!r} mutated!"
            untouched_exact += 1
        else:
            sum_mod_diffs += _diff_bytes(mo.data, mn.data)

    total_arc_diffs = _diff_bytes(orig_dec, new_dec)
    assert total_arc_diffs == sum_mod_diffs, (
        f"{label}: SARC padding/outside bytes changed ({total_arc_diffs} != {sum_mod_diffs})"
    )
    return (
        {m.name: m.data for m in ps_orig.members},
        {m.name: m.data for m in ps_new.members},
        untouched_exact,
        total_arc_diffs,
    )


def _assert_aamp_untouched_except(
    label: str,
    orig_bytes: bytes,
    new_bytes: bytes,
    allowed_edits: set[tuple[tuple[int, ...], int, int]],
) -> None:
    """Verify ZERO untouched AAMP parameters anywhere in the file changed (refcount safety proof!)."""
    noop_out, _ = patch_aamp_v2_inplace(orig_bytes, [])
    assert noop_out == orig_bytes, f"{label}: zero-edit AAMP patch produced non-zero diff!"

    oa = parse_aamp_v2(orig_bytes)
    na = parse_aamp_v2(new_bytes)
    assert (oa.version, oa.flags, oa.pio_version, oa.fmt_bytes, oa.unk) == (
        na.version,
        na.flags,
        na.pio_version,
        na.fmt_bytes,
        na.unk,
    )

    def _walk(l1, l2, lpath: tuple[int, ...]):
        assert l1.name_hash == l2.name_hash and len(l1.lists) == len(l2.lists) and len(l1.objects) == len(l2.objects)
        for c1, c2 in zip(l1.lists, l2.lists):
            _walk(c1, c2, lpath + (c1.name_hash,))
        for o1, o2 in zip(l1.objects, l2.objects):
            assert o1.name_hash == o2.name_hash and len(o1.params) == len(o2.params)
            for p1, p2 in zip(o1.params, o2.params):
                assert p1.name_hash == p2.name_hash and p1.ptype == p2.ptype
                key = (lpath, o1.name_hash, p1.name_hash)
                if key in allowed_edits:
                    continue
                if p1.ptype == AAMP_TYPE_F32:
                    assert f32_bits(p1.value) == f32_bits(p2.value), (
                        f"{label}: COLLATERAL AAMP MUTATION on obj=0x{o1.name_hash:08x} param=0x{p1.name_hash:08x}: "
                        f"{p1.value} -> {p2.value}"
                    )
                elif p1.ptype in (AAMP_TYPE_VEC2, AAMP_TYPE_VEC3, AAMP_TYPE_VEC4, AAMP_TYPE_COLOR4, AAMP_TYPE_QUAT):
                    assert [f32_bits(x) for x in p1.value] == [f32_bits(x) for x in p2.value], (
                        f"{label}: COLLATERAL AAMP VEC MUTATION on obj=0x{o1.name_hash:08x} param=0x{p1.name_hash:08x}"
                    )
                else:
                    assert p1.value == p2.value, (
                        f"{label}: COLLATERAL AAMP MUTATION on obj=0x{o1.name_hash:08x} param=0x{p1.name_hash:08x}: "
                        f"{p1.value!r} -> {p2.value!r}"
                    )

    _walk(oa.root, na.root, ())


def _verify_drs_palette_inplace(
    label: str,
    orig_pal: dict[str, Any],
    actual_pal: dict[str, Any],
    spec,
    base_path: tuple[str | int, ...],
    edited_paths: set[tuple[str | int, ...]],
) -> None:
    assert actual_pal.keys() == orig_pal.keys(), f"{label}: top-level keys mutated!"
    if "EnableFXAADefault" in orig_pal:
        assert actual_pal["EnableFXAADefault"] is spec.enable_fxaa_default, f"{label}.EnableFXAADefault"
        edited_paths.add(base_path + ("EnableFXAADefault",))
    if "EnableSuperResolutionDefault" in orig_pal:
        assert actual_pal["EnableSuperResolutionDefault"] is spec.enable_sr_default, f"{label}.EnableSuperResolutionDefault"
        edited_paths.add(base_path + ("EnableSuperResolutionDefault",))
    assert type(actual_pal["IncreaseCounterMax"]) is BymlInt32 and int(actual_pal["IncreaseCounterMax"]) == spec.increase_counter_max
    assert type(actual_pal["ReduceCounterMax"]) is BymlInt32 and int(actual_pal["ReduceCounterMax"]) == spec.reduce_counter_max
    edited_paths.add(base_path + ("IncreaseCounterMax",))
    edited_paths.add(base_path + ("ReduceCounterMax",))

    orig_lvls = orig_pal["DynamicResolutionLevelParamList"]
    act_lvls = actual_pal["DynamicResolutionLevelParamList"]
    by_prio = spec.level_by_priority()
    assert len(act_lvls) == len(orig_lvls) == len(by_prio), f"{label}: level count drifted"

    for i, (lv_o, lv_a) in enumerate(zip(orig_lvls, act_lvls)):
        assert lv_a.keys() == lv_o.keys(), f"{label}[{i}]: keys mutated"
        prio = int(lv_o.get("Priority", 0))
        if "Priority" in lv_o:
            assert type(lv_a["Priority"]) is type(lv_o["Priority"]) and int(lv_a["Priority"]) == prio
        lv_e = by_prio[prio]
        lv_p = base_path + ("DynamicResolutionLevelParamList", i)
        if "EnableFXAA" in lv_o:
            assert lv_a["EnableFXAA"] is lv_e.enable_fxaa, f"{label}[{i}].EnableFXAA"
            edited_paths.add(lv_p + ("EnableFXAA",))
        if "EnableSuperResolution" in lv_o:
            assert lv_a["EnableSuperResolution"] is lv_e.enable_sr, f"{label}[{i}].EnableSuperResolution"
            edited_paths.add(lv_p + ("EnableSuperResolution",))
        assert type(lv_a["ResolutionReduceScale"]) is BymlFloat32 and f32_equal(lv_a["ResolutionReduceScale"], lv_e.scale)
        assert type(lv_a["StressThresh"]) is BymlFloat32 and f32_equal(lv_a["StressThresh"], lv_e.stress_thresh)
        assert type(lv_a["RecoverStress"]) is BymlFloat32 and f32_equal(lv_a["RecoverStress"], lv_e.recover_stress)
        edited_paths.add(lv_p + ("ResolutionReduceScale",))
        edited_paths.add(lv_p + ("StressThresh",))
        edited_paths.add(lv_p + ("RecoverStress",))


def verify_single_build(
    version: str,
    prof: ProfileSpec,
    vanilla_blobs: dict[str, bytes],
    zsdic: ZsDicManager,
    romfs_root: Path,
) -> dict[str, Any]:
    restbl_rel = RESTBL_REL_BY_VER[version]
    vanilla_restbl = RestblTable.from_bytes(vanilla_blobs[restbl_rel])

    # 1. Verify exact LayeredFS file footprint
    expected_rels = {rel for rel, _, _ in expected_files_for_profile(version, prof)}
    actual_rels = {p.relative_to(romfs_root).as_posix() for p in romfs_root.rglob("*") if p.is_file()}
    assert actual_rels == expected_rels, f"{version}/{prof.name}: unexpected file set {sorted(actual_rels)} != {sorted(expected_rels)}"

    checks: dict[str, Any] = {}
    restbl_checks: list[dict[str, Any]] = []

    def _check_vanilla_restbl(key: str, actual_uncomp: int) -> None:
        r_sz = vanilla_restbl.get(key)
        if r_sz is not None:
            assert r_sz >= actual_uncomp, f"Vanilla RESTBL {key}: {r_sz} < {actual_uncomp}"
            restbl_checks.append(
                {"key": key, "uncomp_bytes": actual_uncomp, "vanilla_restbl_bytes": r_sz, "headroom": r_sz - actual_uncomp}
            )

    def _load_and_check_zs(rel: str) -> tuple[bytes, bytes, int]:
        orig_zs = vanilla_blobs[rel]
        orig_did, orig_csz, orig_win = zsdic.get_frame_info(orig_zs)
        orig_dec = zsdic.decompress(orig_zs)
        assert len(orig_dec) == orig_csz
        p = romfs_root / rel
        new_zs = p.read_bytes()
        new_did, new_csz, new_win = zsdic.get_frame_info(new_zs)
        assert new_did == orig_did, f"{rel}: Zstd dict_id {new_did} != vanilla {orig_did}"
        assert new_csz == orig_csz, f"{rel}: Zstd content_size {new_csz} != vanilla {orig_csz}"
        assert new_win <= orig_win, f"{rel}: Zstd window {new_win} > vanilla {orig_win}"
        new_dec = zsdic.decompress(new_zs)
        assert len(new_dec) == len(orig_dec), f"{rel}: decompressed size drifted"
        _check_vanilla_restbl(rel, len(new_dec))
        return orig_dec, new_dec, new_did

    # 2. Verify Bootup.Nin_NX_NVN.pack.zs
    b_orig, b_new, b_did = _load_and_check_zs(BOOTUP_REL)
    b_mod = {BOOTUP_MSEP_MEMBER, BOOTUP_DOF_MGR_MEMBER}
    b_om, b_nm, b_exact, b_diff = _assert_sarc_0byte_inplace(BOOTUP_REL, b_orig, b_new, b_mod)
    assert b_nm[BOOTUP_MODINIT_MEMBER] == b_om[BOOTUP_MODINIT_MEMBER], "ModuleInitializeParam must stay 100% untouched!"
    for m in sorted(b_mod):
        _check_vanilla_restbl(m, len(b_nm[m]))
        noop_b, _ = patch_byml_inplace(b_om[m], [])
        assert noop_b == b_om[m], f"{m}: zero-edit BYML patch produced non-zero diff!"

    orig_msep, ov, oe = parse_byml_any(b_om[BOOTUP_MSEP_MEMBER])
    msep, mv, me = parse_byml_any(b_nm[BOOTUP_MSEP_MEMBER])
    assert (mv, me) == (ov, oe) == (7, "<")
    rp = msep["ResolutionParam"]
    assert (int(rp["Console_Main"]["BaseResolution"]["X"]), int(rp["Console_Main"]["BaseResolution"]["Y"])) == prof.console_base_res
    assert (int(rp["Console_Main"]["FinalImageResolution"]["X"]), int(rp["Console_Main"]["FinalImageResolution"]["Y"])) == prof.console_final_res
    assert rp["Console_Main"]["ResolutionLevelPaletteType"] == prof.console_palette
    assert (int(rp["Handheld_Main"]["BaseResolution"]["X"]), int(rp["Handheld_Main"]["BaseResolution"]["Y"])) == prof.handheld_base_res
    assert (int(rp["Handheld_Main"]["FinalImageResolution"]["X"]), int(rp["Handheld_Main"]["FinalImageResolution"]["Y"])) == prof.handheld_final_res
    assert rp["Handheld_Main"]["ResolutionLevelPaletteType"] == prof.handheld_palette
    assert f32_equal(msep["HdrComposeParam"]["SaturationBottom"], prof.hdr_sat_bottom)
    assert f32_equal(msep["HdrComposeParam"]["SaturationTop"], prof.hdr_sat_top)

    msep_edited_paths: set[tuple[str | int, ...]] = {
        ("ResolutionParam", "Console_Main", "BaseResolution", "X"),
        ("ResolutionParam", "Console_Main", "BaseResolution", "Y"),
        ("ResolutionParam", "Console_Main", "FinalImageResolution", "X"),
        ("ResolutionParam", "Console_Main", "FinalImageResolution", "Y"),
        ("ResolutionParam", "Console_Main", "ResolutionLevelPaletteType"),
        ("ResolutionParam", "Handheld_Main", "BaseResolution", "X"),
        ("ResolutionParam", "Handheld_Main", "BaseResolution", "Y"),
        ("ResolutionParam", "Handheld_Main", "FinalImageResolution", "X"),
        ("ResolutionParam", "Handheld_Main", "FinalImageResolution", "Y"),
        ("ResolutionParam", "Handheld_Main", "ResolutionLevelPaletteType"),
        ("HdrComposeParam", "SaturationBottom"),
        ("HdrComposeParam", "SaturationTop"),
    }
    orig_pal_dict = orig_msep["DynamicResolutionParam"]["LevelPaletteDict"]
    act_pal_dict = msep["DynamicResolutionParam"]["LevelPaletteDict"]
    for pname_k, pspec in (
        ("Console_900", prof.drs_console_900),
        ("Console_1080", prof.drs_console_1080),
        ("Handheld_720", prof.drs_handheld_720),
    ):
        _verify_drs_palette_inplace(
            pname_k,
            orig_pal_dict[pname_k],
            act_pal_dict[pname_k],
            pspec,
            ("DynamicResolutionParam", "LevelPaletteDict", pname_k),
            msep_edited_paths,
        )
    if version == "1.4.3":
        assert "Console_Main_Ounce" in rp and "Handheld_Main_Ounce" in rp
        assert "Console_1440" in act_pal_dict and "Handheld_1080" in act_pal_dict
    assert _byml_trees_equal_except(orig_msep, msep, msep_edited_paths), "MSEP untouched keys mutated!"

    orig_dofm, _, _ = parse_byml_any(b_om[BOOTUP_DOF_MGR_MEMBER])
    dofm, _, _ = parse_byml_any(b_nm[BOOTUP_DOF_MGR_MEMBER])
    assert f32_equal(dofm["DefaultBlur"], prof.dof_default_blur)
    assert f32_equal(dofm["LockOnBlur"], prof.dof_lockon_blur)
    assert f32_equal(dofm["RemainsBlur"], prof.dof_remains_blur)
    assert _byml_trees_equal_except(orig_dofm, dofm, {("DefaultBlur",), ("LockOnBlur",), ("RemainsBlur",)})

    checks[BOOTUP_REL] = {
        "dict_id": b_did,
        "uncomp_delta_bytes": 0,
        "sarc_header_bit_identical": True,
        "bytes_changed": b_diff,
        "members_total": len(b_nm),
        "members_modified": len(b_mod),
        "members_bit_exact_untouched": b_exact,
        "zero_edit_bit_exact": True,
        "params_verified": True,
    }

    # 3. Verify ApplicationPackage.Nin_NX_NVN.release.sarc.zs
    a_orig, a_new, a_did = _load_and_check_zs(APP_PKG_REL)
    a_om, a_nm, a_exact, a_diff = _assert_sarc_0byte_inplace(APP_PKG_REL, a_orig, a_new, {APP_GMS_CONF_MEMBER})
    gms = parse_aamp_v2(a_nm[APP_GMS_CONF_MEMBER])
    gm = gms.root.get_object("Main")
    gu = gms.root.get_object("UI")
    assert int(gm.get_param("env_sturct_size").value) == 4096
    assert int(gu.get_param("env_sturct_size").value) == 4096
    assert gm.get_param("create_dof").value is True
    assert int(gm.get_param("depth_shadow_cascade_num_0").value) == 3
    assert int(gm.get_param("depth_shadow_tex_width").value) == prof.main_shadow_res
    assert int(gm.get_param("depth_shadow_tex_height").value) == prof.main_shadow_res
    assert f32_equal(gm.get_param("depth_shadow_near_0_1").value, prof.main_shadow_near_1)
    assert f32_equal(gm.get_param("depth_shadow_near_0_2").value, prof.main_shadow_near_2)
    assert f32_equal(gm.get_param("depth_shadow_near_0_3").value, prof.main_shadow_near_3)
    assert f32_equal(gm.get_param("depth_shadow_far_0").value, prof.main_shadow_far)
    assert f32_equal(gm.get_param("depth_shadow_pcf_offset").value, prof.main_shadow_pcf_offset)
    assert int(gm.get_param("cubemap_max_model_unit_num").value) == prof.main_cubemap_max_unit
    assert int(gm.get_param("cubemap_max_shape_num").value) == prof.main_cubemap_max_shape
    assert int(gu.get_param("depth_shadow_tex_width").value) == prof.ui_shadow_res
    assert int(gu.get_param("depth_shadow_tex_height").value) == prof.ui_shadow_res

    h_main, h_ui = crc32_u32("Main"), crc32_u32("UI")
    _assert_aamp_untouched_except(
        APP_GMS_CONF_MEMBER,
        a_om[APP_GMS_CONF_MEMBER],
        a_nm[APP_GMS_CONF_MEMBER],
        {
            ((), h_main, crc32_u32(p))
            for p in (
                "depth_shadow_tex_width",
                "depth_shadow_tex_height",
                "depth_shadow_near_0_1",
                "depth_shadow_near_0_2",
                "depth_shadow_near_0_3",
                "depth_shadow_far_0",
                "depth_shadow_pcf_offset",
                "cubemap_max_model_unit_num",
                "cubemap_max_shape_num",
            )
        }
        | {((), h_ui, crc32_u32("depth_shadow_tex_width")), ((), h_ui, crc32_u32("depth_shadow_tex_height"))},
    )

    checks[APP_PKG_REL] = {
        "dict_id": a_did,
        "uncomp_delta_bytes": 0,
        "sarc_header_bit_identical": True,
        "bytes_changed": a_diff,
        "members_total": len(a_nm),
        "members_modified": 1,
        "members_bit_exact_untouched": a_exact,
        "zero_edit_bit_exact": True,
        "params_verified": True,
    }

    # 4. Verify Env/GameScene.Nin_NX_NVN.genvb.zs
    e_orig, e_new, e_did = _load_and_check_zs(ENV_SCENE_REL)
    e_mod = (
        set(ENV_DOF_MEMBERS)
        | {ENV_SHPP_COMMON_MEMBER, ENV_SHPP_FREQ_MEMBER}
        | set(ENV_SSAO_MEMBERS)
        | set(ENV_CCR_MEMBERS)
        | {ENV_MAIN_FOG_MEMBER, ENV_MASTER_FIELD_MEMBER}
    )
    e_om, e_nm, e_exact, e_diff = _assert_sarc_0byte_inplace(ENV_SCENE_REL, e_orig, e_new, e_mod)

    for m in ENV_DOF_MEMBERS:
        o = parse_aamp_v2(e_nm[m]).root.get_object("dof")
        assert o.get_param("enable").value is prof.postfx_dof_enable
        assert o.get_param("depth_blur").value is prof.postfx_dof_depth_blur
        assert f32_equal(o.get_param("level").value, prof.postfx_dof_level)
        _assert_aamp_untouched_except(
            m, e_om[m], e_nm[m], {((), crc32_u32("dof"), crc32_u32(p)) for p in ("enable", "depth_blur", "level")}
        )

    shpp_c = parse_aamp_v2(e_nm[ENV_SHPP_COMMON_MEMBER]).root.get_object("ShadowPrePass")
    assert f32_equal(shpp_c.get_param("faceNormalBias").value, prof.shpp_common_face_normal_bias)
    assert f32_equal(shpp_c.get_param("farFadeStart").value, prof.shpp_common_far_fade_start)
    assert f32_equal(shpp_c.get_param("farFadeEnd").value, prof.shpp_common_far_fade_end)
    _assert_aamp_untouched_except(
        ENV_SHPP_COMMON_MEMBER,
        e_om[ENV_SHPP_COMMON_MEMBER],
        e_nm[ENV_SHPP_COMMON_MEMBER],
        {((), crc32_u32("ShadowPrePass"), crc32_u32(p)) for p in ("faceNormalBias", "farFadeStart", "farFadeEnd")},
    )

    shpp_f = parse_aamp_v2(e_nm[ENV_SHPP_FREQ_MEMBER]).root.get_object("ShadowPrePass")
    assert int(shpp_f.get_param("mScreenSpaceBlurRepNum").value) == prof.shpp_blur_rep_num
    assert f32_equal(shpp_f.get_param("pcfWidth").value, prof.shpp_pcf_width)
    assert f32_equal(shpp_f.get_param("faceNormalBias").value, prof.shpp_freq_face_normal_bias)
    _assert_aamp_untouched_except(
        ENV_SHPP_FREQ_MEMBER,
        e_om[ENV_SHPP_FREQ_MEMBER],
        e_nm[ENV_SHPP_FREQ_MEMBER],
        {((), crc32_u32("ShadowPrePass"), crc32_u32(p)) for p in ("mScreenSpaceBlurRepNum", "pcfWidth", "faceNormalBias")},
    )

    for m in ENV_SSAO_MEMBERS:
        o = parse_aamp_v2(e_nm[m]).root.get_object("ssao_parameter")
        assert f32_equal(o.get_param("radius").value, prof.ssao_radius)
        assert f32_equal(o.get_param("ao_far").value, prof.ssao_ao_far)
        assert f32_equal(o.get_param("dist_attn").value, prof.ssao_dist_attn)
        assert f32_equal(o.get_param("density").value, prof.ssao_density)
        assert f32_equal(o.get_param("depth_offset").value, prof.ssao_depth_offset)
        assert int(o.get_param("blur_num").value) == prof.ssao_blur_num
        assert int(o.get_param("mip_blur_num").value) == prof.ssao_mip_blur_num
        assert int(o.get_param("sample_pair_num").value) == prof.ssao_sample_pair_num
        _assert_aamp_untouched_except(
            m,
            e_om[m],
            e_nm[m],
            {
                ((), crc32_u32("ssao_parameter"), crc32_u32(p))
                for p in ("radius", "ao_far", "dist_attn", "density", "depth_offset", "blur_num", "mip_blur_num", "sample_pair_num")
            },
        )

    for m in ENV_CCR_MEMBERS:
        o = parse_aamp_v2(e_nm[m]).root.get_object("color_correction")
        assert f32_equal(o.get_param("saturation").value, prof.ccr_saturation)
        _assert_aamp_untouched_except(m, e_om[m], e_nm[m], {((), crc32_u32("color_correction"), crc32_u32("saturation"))})

    for env_m, blur_t, blur_hi_t in (
        (ENV_MAIN_FOG_MEMBER, prof.skyfog_blur_density, prof.skyfog_blur_density_hi),
        (ENV_MASTER_FIELD_MEMBER, prof.master_skyfog_blur_density, prof.master_skyfog_blur_density),
    ):
        eo_a = parse_aamp_v2(e_om[env_m])
        en_a = parse_aamp_v2(e_nm[env_m])
        sf = en_a.root.get_list("SkyFog").objects[0]
        assert f32_equal(sf.get_param("FieldDensity").value, prof.skyfog_field_density)
        assert f32_equal(sf.get_param("FieldDensityHi").value, prof.skyfog_field_density)
        assert f32_equal(sf.get_param("BlurDensity").value, blur_t)
        assert f32_equal(sf.get_param("BlurDensityHi").value, blur_hi_t)
        wf = en_a.root.get_list("WorldFog").objects[0]
        wf_o = eo_a.root.get_list("WorldFog").objects[0]
        assert f32_equal(wf.get_param("End").value, prof.worldfog_end)
        oc = wf_o.get_param("Color").value
        nc = wf.get_param("Color").value
        assert f32_equal(nc[0], oc[0]) and f32_equal(nc[1], oc[1] * prof.worldfog_green_mul)
        assert f32_equal(nc[2], oc[2]) and f32_equal(nc[3], prof.worldfog_alpha)
        _assert_aamp_untouched_except(
            env_m,
            e_om[env_m],
            e_nm[env_m],
            {
                ((crc32_u32("SkyFog"),), sf.name_hash, crc32_u32(p))
                for p in ("FieldDensity", "FieldDensityHi", "BlurDensity", "BlurDensityHi")
            }
            | {
                ((crc32_u32("WorldFog"),), wf.name_hash, crc32_u32("End")),
                ((crc32_u32("WorldFog"),), wf.name_hash, crc32_u32("Color")),
            },
        )

    checks[ENV_SCENE_REL] = {
        "dict_id": e_did,
        "uncomp_delta_bytes": 0,
        "sarc_header_bit_identical": True,
        "bytes_changed": e_diff,
        "members_total": len(e_nm),
        "members_modified": len(e_mod),
        "members_bit_exact_untouched": e_exact,
        "zero_edit_bit_exact": True,
        "params_verified": True,
    }

    # 5. Verify Pack/EnvPalette.pack.zs
    p_orig, p_new, p_did = _load_and_check_zs(ENV_PALETTE_REL)
    p_mod = set(OUTDOOR_DEHAZE_PALETTES)
    p_om, p_nm, p_exact, p_diff = _assert_sarc_0byte_inplace(ENV_PALETTE_REL, p_orig, p_new, p_mod)
    for m in sorted(p_mod):
        _check_vanilla_restbl(m, len(p_nm[m]))
        noop_p, _ = patch_byml_inplace(p_om[m], [])
        assert noop_p == p_om[m], f"{m}: zero-edit BYML patch produced non-zero diff!"
        od, _, _ = parse_byml_any(p_om[m])
        nd, _, _ = parse_byml_any(p_nm[m])
        exp_edits = _compute_env_palette_edits(m, od, prof)
        for ed in exp_edits:
            assert f32_equal(_byml_get_path(nd, ed.path), ed.new_value), f"{m} {ed.path} mismatch"
        assert _byml_trees_equal_except(od, nd, {ed.path for ed in exp_edits}), f"{m}: untouched EnvPalette keys mutated!"

    checks[ENV_PALETTE_REL] = {
        "dict_id": p_did,
        "uncomp_delta_bytes": 0,
        "sarc_header_bit_identical": True,
        "bytes_changed": p_diff,
        "members_total": len(p_nm),
        "members_modified": len(p_mod),
        "members_bit_exact_untouched": p_exact,
        "zero_edit_bit_exact": True,
        "params_verified": True,
    }

    # 6. Optional: Verify Pack/Grass.pack.zs (Stock-Remastered)
    if prof.enable_grass_upgrade:
        g_orig, g_new, g_did = _load_and_check_zs(GRASS_PACK_REL)
        g_ps = parse_sarc_detailed(g_orig)
        g_expected_edits: dict[str, list[Any]] = {}
        for m in g_ps.members:
            if m.data[:2] != b"YB":
                continue
            if not (
                "/ResVegeSet/Prequel_" in m.name
                or "/ResUnitNormal/Prequel_" in m.name
                or "/ResUnitLong/Prequel_" in m.name
            ):
                continue
            doc, _, _ = parse_byml_any(m.data)
            eds = compute_grass_member_edits(m.name, doc, prof)
            if eds:
                g_expected_edits[m.name] = eds
        g_om, g_nm, g_exact, g_diff = _assert_sarc_0byte_inplace(GRASS_PACK_REL, g_orig, g_new, set(g_expected_edits))
        for mname, eds in g_expected_edits.items():
            noop_g, _ = patch_byml_inplace(g_om[mname], [])
            assert noop_g == g_om[mname], f"{mname}: zero-edit Grass BYML patch failed!"
            od, _, _ = parse_byml_any(g_om[mname])
            nd, _, _ = parse_byml_any(g_nm[mname])
            for ed in eds:
                assert f32_equal(_byml_get_path(nd, ed.path), ed.new_value), f"{mname} {ed.path} mismatch"
            assert _byml_trees_equal_except(od, nd, {ed.path for ed in eds}), f"{mname}: untouched Grass keys mutated!"
        checks[GRASS_PACK_REL] = {
            "dict_id": g_did,
            "uncomp_delta_bytes": 0,
            "sarc_header_bit_identical": True,
            "bytes_changed": g_diff,
            "members_total": len(g_nm),
            "members_modified": len(g_expected_edits),
            "members_bit_exact_untouched": g_exact,
            "zero_edit_bit_exact": True,
            "params_verified": True,
        }

    # 7. Optional: Verify RSDB/ActorInfo.Product.{100,143}.rstbl.byml.zs (Stock-Remastered)
    if prof.enable_actor_lod_upgrade:
        ai_rel = ACTOR_INFO_REL_BY_VER[version]
        ai_orig, ai_new, ai_did = _load_and_check_zs(ai_rel)
        noop_ai, _ = patch_byml_inplace(ai_orig, [])
        assert noop_ai == ai_orig, f"{ai_rel}: zero-edit ActorInfo BYML patch failed!"
        orig_rows, ov, oe = parse_byml_any(ai_orig)
        new_rows, nv, ne = parse_byml_any(ai_new)
        assert (nv, ne) == (ov, oe) == (7, "<") and len(new_rows) == len(orig_rows)
        exp_ai_edits = compute_actor_info_lod_edits(orig_rows, prof)
        assert len(exp_ai_edits) >= 300, f"{ai_rel}: unexpectedly few PreActor edits ({len(exp_ai_edits)})"
        for ed in exp_ai_edits:
            ridx = int(ed.path[0])
            got = new_rows[ridx]["DisplayRadius"]
            assert f32_equal(got, ed.new_value), f"{ai_rel}[{ridx}].DisplayRadius mismatch"
            assert float(got) <= float(new_rows[ridx]["LoadRadius"]) - prof.actor_load_safety_margin + 1e-3, (
                f"{ai_rel}[{ridx}]: DisplayRadius safety margin violated!"
            )
        assert _byml_trees_equal_except(orig_rows, new_rows, {ed.path for ed in exp_ai_edits}), (
            f"{ai_rel}: untouched ActorInfo rows/fields (LoadRadius/CalcRadius/etc.) mutated!"
        )
        checks[ai_rel] = {
            "dict_id": ai_did,
            "uncomp_delta_bytes": 0,
            "sarc_header_bit_identical": False,
            "bytes_changed": _diff_bytes(ai_orig, ai_new),
            "actors_total": len(new_rows),
            "actors_lod_upgraded": len(exp_ai_edits),
            "zero_edit_bit_exact": True,
            "params_verified": True,
        }

    total_diff = sum(c["bytes_changed"] for c in checks.values())
    return {
        "version": version,
        "profile": prof.name,
        "status": "PASS",
        "patching_mode": "0-byte-surgical-inplace",
        "files_count": len(checks),
        "total_bytes_changed": total_diff,
        "restbl_override": False,
        "vanilla_restbl_entries_verified": len(restbl_checks),
        "archives": checks,
    }


def main() -> int:
    t0 = time.perf_counter()
    zsdic = ZsDicManager(DEFAULT_ROMFS_META / ZSDIC_REL)
    blobs_by_ver = {
        "1.0.0": load_vanilla_inputs("1.0.0"),
        "1.4.3": load_vanilla_inputs("1.4.3"),
    }
    out_dir_by_ver = {"1.0.0": ROMFS_DIR / "out", "1.4.3": ROMFS_DIR / "out_v143"}

    results: list[dict[str, Any]] = []
    for ver in ("1.0.0", "1.4.3"):
        for pname, prof in PROFILES.items():
            romfs_root = out_dir_by_ver[ver] / pname / "romfs"
            res = verify_single_build(ver, prof, blobs_by_ver[ver], zsdic, romfs_root)
            results.append(res)
            print(
                f"[verify] PASS | v{ver} | {pname:22s} | {res['files_count']}/{res['files_count']} files 0-byte delta, "
                f"SARC hdr/SFAT/SFNT bit-exact, zero-edit bit-exact, "
                f"{res['total_bytes_changed']:,} surgical scalar B changed"
            )

    summary = {
        "status": "ALL_PASS",
        "patching_mode": "0-byte-surgical-inplace",
        "total_builds_verified": len(results),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "results": results,
    }
    out_path = ROMFS_DIR / "verification_report.json"
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[verify] 100% PASS across all {len(results)} LayeredFS builds in {summary['elapsed_sec']}s -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
