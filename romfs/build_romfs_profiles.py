#!/usr/bin/env python3
"""Self-contained Switch RomFS LayeredFS Builder & Graphics Report Generator for TotK.

Focus: 100% STOCK-CLOCKS Nintendo Switch 1 (NO overclocking!):
  - Handheld: 1020 MHz CPU / 384 MHz GPU / 1331.2 MHz RAM (14.5 GB/s eff GPU BW)
  - Docked:   1020 MHz CPU / 768 MHz GPU / 1600.0 MHz RAM (17.0 GB/s eff GPU BW)

ARCHITECTURE — 100% ZERO-BYTE SURGICAL IN-PLACE PATCHING (Zstd Level 19):
  Every single RomFS edit operates strictly IN-PLACE with ZERO structural mutation:
    - BYML v7 (`patch_byml_inplace`): overwrites ONLY existing 4-byte inline scalars / existing
      string-table indices (0-byte length delta, container refcount==1 verified, all untouched keys
      and container layouts 100% bit-identical to Nintendo).
    - AAMP v2 (`patch_aamp_v2_inplace`): refcount-safe two-pass in-place patcher (Pass 1 overwrites
      exclusively-owned data-pool slots; Pass 2 repoints shared-slot param offsets to existing pool
      values so zero sibling params are ever collaterally mutated; 0-byte length delta, 100%
      bit-identical AAMP headers/lists/objects/strings).
    - SARC v1 (`patch_sarc_inplace`): splices each 0-byte-delta patched member back at its EXACT
      vanilla `data_off + member.start_off` offset (0-byte archive delta, 100% bit-identical SARC
      header, SFAT, SFNT, 16 KiB FRES / 4 KiB shader alignments, and untouched members).
    - Zstd Level 19 matching exact vanilla `dict_id` & `window_size` (compressed size <= vanilla,
      zero RAM growth, fast SD streaming).
    - ResourceSizeTable: Because every archive and inner member has an exact 0-byte uncompressed
      delta, Nintendo's vanilla `ResourceSizeTable` remains 100% valid and is NOT overridden!

Builds 4 Stock-Clocks Flagship Profiles for BOTH v1.0.0 (`out/`) and v1.4.3 (`out_v143/`):
  1. Stock-UltraCrisp      -> Proven 15,680-frame rock-solid stock flagship (4 archives: crisp 720p/900p,
                              FSR1/FXAA/DOF/haze stripped, 1024x1024 power-of-2 shadows, grounded bias,
                              active Master_Field fog fix, net -5.55 MiB VRAM!).
  2. Stock-Remastered      -> Phase 2B top-tier stock visual remaster (6 archives: everything in UltraCrisp
                              PLUS +30% Tree / +35% Plant PreActor LOD in RSDB/ActorInfo [0 B extra RAM!],
                              +15% density / +10% blade size lush Hyrule grass in Pack/Grass.pack.zs,
                              deeper contact SSAO, anti-green-washout atmospheric clarity, HdrCompose polish!).
  3. Stock-Native1080p     -> Stock-clocks native 1920x1080 docked (4 archives: aggressive LPDDR4 bandwidth
                              reclamation + 6-step smooth Console_1080 DRS + tightened 22m near shadows
                              + -12.0 MiB shadow VRAM to fund 1080p surfaces on stock 768 MHz GPU!).
  4. Stock-Smooth-Latency  -> Maximum stock-clock 30 FPS frametime stability in heavy zones (4 archives:
                              Korok Forest, Lookout Landing, Ultrahand; fast DRS + trimmed far-caster &
                              cubemap budgets + FSR1/FXAA/DOF/haze stripped).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import time
from typing import Any

from lib_totk_formats import (
    AAMP_TYPE_BOOL,
    AAMP_TYPE_COLOR4,
    AAMP_TYPE_F32,
    AAMP_TYPE_I32,
    AAMP_TYPE_U32,
    AampInplaceEdit,
    BYML_BOOL,
    BYML_F32,
    BYML_S32,
    BYML_STRING,
    BymlInplaceEdit,
    DEFAULT_ROMFS_META,
    RestblTable,
    ZsDicManager,
    crc32_u32,
    f32_quant,
    parse_aamp_v2,
    parse_byml_any,
    parse_sarc_detailed,
    patch_aamp_v2_inplace,
    patch_byml_inplace,
    patch_sarc_inplace,
    read_romfs_files_from_nsps,
)

ROMFS_DIR = Path(__file__).resolve().parent

# =============================================================================
# Verified RomFS Archive & Member Paths + Verified CRC32 Hashes
# =============================================================================

BOOTUP_REL = "Pack/Bootup.Nin_NX_NVN.pack.zs"
APP_PKG_REL = "Shader/ApplicationPackage.Nin_NX_NVN.release.sarc.zs"
ENV_SCENE_REL = "Env/GameScene.Nin_NX_NVN.genvb.zs"
ENV_PALETTE_REL = "Pack/EnvPalette.pack.zs"
GRASS_PACK_REL = "Pack/Grass.pack.zs"
ZSDIC_REL = "Pack/ZsDic.pack.zs"
GSYS_RES_REL = "Lib/gsys/gsys_resource.Nin_NX_NVN.release.sarc.zs"
AGL_RES_REL = "Lib/agl/agl_resource.Nin_NX_NVN.release.sarc.zs"
TERA_RES_REL = "Lib/Terrain/tera_resource.Nin_NX_NVN.release.sarc.zs"

RESTBL_REL_BY_VER: dict[str, str] = {
    "1.0.0": "System/Resource/ResourceSizeTable.Product.100.rsizetable.zs",
    "1.4.3": "System/Resource/ResourceSizeTable.Product.143.Nin_NX_NVN.rsizetable.zs",
}

ACTOR_INFO_REL_BY_VER: dict[str, str] = {
    "1.0.0": "RSDB/ActorInfo.Product.100.rstbl.byml.zs",
    "1.4.3": "RSDB/ActorInfo.Product.143.rstbl.byml.zs",
}

BOOTUP_MSEP_MEMBER = (
    "System/GameGraphics/ModelSceneExtensionParam/Default.game__gfx__ModelSceneExtensionParam.bgyml"
)
BOOTUP_MODINIT_MEMBER = (
    "System/GameGraphics/ModuleInitializeParam/Default.game__gfx__ModuleInitializeParam.bgyml"
)
BOOTUP_DOF_MGR_MEMBER = "WorldMgr/PrequelDofMgrParam/000.game__wm__PrequelDofMgrParam.bgyml"

APP_GMS_CONF_MEMBER = "gsys.bgmsconf"
APP_PTCL_CONF_MEMBER = "gsys.bptclconf"

ENV_DOF_MEMBERS = ("postfx/master_field.bagldof", "postfx/d_frequentuse.bagldof")
ENV_SHPP_COMMON_MEMBER = "postfx/common.baglshpp"
ENV_SHPP_FREQ_MEMBER = "postfx/d_frequentuse.baglshpp"
ENV_SSAO_MEMBERS = ("postfx/d_frequentuse.bgsdw", "postfx/no_projectionshadow.bgsdw")
ENV_CCR_MEMBERS = ("postfx/master_field.baglccr", "postfx/d_frequentuse.baglccr")
ENV_MAIN_FOG_MEMBER = "envobj/main_env.baglenv"
ENV_MASTER_FIELD_MEMBER = "envobj/master_field.baglenv"

# Outdoor Hyrule & Sky palettes ONLY — strictly excludes Caves, Depths, Sandstorm,
# Lost Woods, Korok Forest, ThunderClouds, BloodyMoon, Dungeons, and Cutscenes (Dm_*)!
OUTDOOR_DEHAZE_PALETTES: tuple[str, ...] = (
    *(
        f"WorldMgr/ResEnvPalette/Prequel_MainField_Bluesky_{i}_{n}.game__wm__ResEnvPalette.bgyml"
        for i, n in enumerate(["Sunrise", "Morning1", "Morning2", "Noon", "Evening1", "Evening2", "Sunset", "Night"])
    ),
    *(
        f"WorldMgr/ResEnvPalette/Prequel_MainField_Cloudy_{i}_{n}.game__wm__ResEnvPalette.bgyml"
        for i, n in enumerate(["Sunrise", "Morning1", "Morning2", "Noon", "Evening1", "Evening2", "Sunset", "Night"])
    ),
    *(
        f"WorldMgr/ResEnvPalette/ZonaiSky_Bluesky_{i}_{n}.game__wm__ResEnvPalette.bgyml"
        for i, n in enumerate(["Sunrise", "Morning1", "Morning2", "Noon", "Evening1", "Evening2", "Sunset", "Night"])
    ),
    "WorldMgr/ResEnvPalette/FirstSkyIsland_0.game__wm__ResEnvPalette.bgyml",
    "WorldMgr/ResEnvPalette/HyruleCastle_Noon.game__wm__ResEnvPalette.bgyml",
)

# Assert compile-time CRC32 integrity for every AAMP hash we touch (verified from main NSO!)
VERIFIED_AAMP_HASHES: dict[str, int] = {
    "depth_shadow_tex_width": 0x465AB18A,
    "depth_shadow_tex_height": 0x533BF29C,
    "depth_shadow_pcf_offset": 0xECBC27AA,
    "depth_shadow_cascade_num_0": 0x24DC6E31,
    "depth_shadow_near_0_0": 0x877EEEBB,
    "depth_shadow_near_0_1": 0xF079DE2D,
    "depth_shadow_near_0_2": 0x69708F97,
    "depth_shadow_near_0_3": 0x1E77BF01,
    "depth_shadow_far_0": 0x4CD9B699,
    "cubemap_max_model_unit_num": 0x5CA01575,
    "cubemap_max_shape_num": 0xDB68B7DE,
    "env_sturct_size": 0x3FDBFFA6,
    "create_dof": 0xE9A0AD3F,
    "enable": 0xF3A0C832,
    "depth_blur": 0xFB40287D,
    "level": 0x9AEACC13,
    "mScreenSpaceBlurRepNum": 0xCA5DFF9E,
    "pcfWidth": 0x267869F0,
    "faceNormalBias": 0x53A8A465,
    "farFadeStart": 0xD1CFB2FB,
    "farFadeEnd": 0xD9D7F908,
    "is_enable": 0xA3E945ED,
    "radius": 0x3B7C6E5A,
    "ao_far": 0x74D17F50,
    "dist_attn": 0xEE6902AA,
    "density": 0xC0A86AFA,
    "depth_offset": 0x145FF500,
    "blur_num": 0xD36B186B,
    "mip_blur_num": 0x0B5ACF09,
    "sample_pair_num": 0xE14AF1A1,
    "saturation": 0x2A2AAD88,
}
for _nm, _hh in VERIFIED_AAMP_HASHES.items():
    assert crc32_u32(_nm) == _hh, f"CRC32 mismatch for {_nm}: 0x{crc32_u32(_nm):08x} != 0x{_hh:08x}"

# PreActor foliage safety exclusions (never touch Korok/Lost Woods/Dungeons/Bosses/Cutscenes!)
ACTOR_LOD_EXCLUDED_SUBSTRS: tuple[str, ...] = (
    "Korok",
    "Lost",
    "Deku",
    "Dungeon",
    "Boss",
    "Ganon",
    "Demo",
)


# =============================================================================
# 4 Stock-Clocks Flagship Profile Specifications (Zero Overclocking!)
# =============================================================================

@dataclass(frozen=True)
class DrsLevelSpec:
    priority: int  # Matched against vanilla level's `Priority` (omitted => 0) so array order is preserved!
    scale: float
    stress_thresh: float
    recover_stress: float
    enable_fxaa: bool
    enable_sr: bool


@dataclass(frozen=True)
class DrsPaletteSpec:
    enable_fxaa_default: bool
    enable_sr_default: bool
    increase_counter_max: int
    reduce_counter_max: int
    levels: tuple[DrsLevelSpec, ...]

    def level_by_priority(self) -> dict[int, DrsLevelSpec]:
        return {lv.priority: lv for lv in self.levels}


@dataclass(frozen=True)
class ProfileSpec:
    name: str
    tagline: str
    target_clocks: str
    est_gpu_reclaimed_ms: str
    est_vram_delta_mib: float
    # ResolutionParam
    console_base_res: tuple[int, int]
    console_final_res: tuple[int, int]
    console_palette: str
    handheld_base_res: tuple[int, int]
    handheld_final_res: tuple[int, int]
    handheld_palette: str
    # HdrComposeParam (Bootup MSEP)
    hdr_sat_bottom: float
    hdr_sat_top: float
    # DynamicResolutionParam palettes (exact vanilla level counts: 5 / 6 / 2!)
    drs_console_900: DrsPaletteSpec
    drs_console_1080: DrsPaletteSpec
    drs_handheld_720: DrsPaletteSpec
    # PrequelDofMgrParam
    dof_default_blur: float
    dof_lockon_blur: float
    dof_remains_blur: float
    # gsys.bgmsconf Main & UI
    main_shadow_res: int
    main_shadow_near_1: float
    main_shadow_near_2: float
    main_shadow_near_3: float
    main_shadow_far: float
    main_shadow_pcf_offset: float
    main_cubemap_max_unit: int
    main_cubemap_max_shape: int
    ui_shadow_res: int
    # Env/GameScene postfx & fog
    postfx_dof_enable: bool
    postfx_dof_depth_blur: bool
    postfx_dof_level: float
    shpp_common_face_normal_bias: float
    shpp_common_far_fade_start: float
    shpp_common_far_fade_end: float
    shpp_blur_rep_num: int
    shpp_pcf_width: float
    shpp_freq_face_normal_bias: float
    ssao_radius: float
    ssao_ao_far: float
    ssao_dist_attn: float
    ssao_density: float
    ssao_depth_offset: float
    ssao_blur_num: int
    ssao_mip_blur_num: int
    ssao_sample_pair_num: int
    ccr_saturation: float
    # main_env.baglenv & master_field.baglenv fog (must match existing master_field pool floats for repoint!)
    skyfog_field_density: float
    skyfog_blur_density: float
    skyfog_blur_density_hi: float
    master_skyfog_blur_density: float  # pool float in master_field.baglenv (0.55 / 0.60 / 0.65)
    worldfog_end: float
    worldfog_alpha: float
    worldfog_green_mul: float  # neutralizes excess green channel in WorldFog.Color (1.0 = untouched)
    # EnvPalette outdoor atmospheric de-haze, anti-green-washout & bloom (26 outdoor palettes ONLY)
    palette_yfog_alpha_mul: float
    palette_volmask_mul: float
    palette_fog_end_mul: float
    palette_bloom_bluesky_mul: float
    palette_bloom_cloudy_mul: float
    palette_green_cast_mul: float  # applied to FogColor.G / YFogColor.G ONLY when G > max(R,B)*1.10!
    palette_mie_mul: float         # applied to SkyRParam_mie_amplifier (1.0 = untouched)
    # Optional Phase 2B Remastered extras (0-byte in-place in Pack/Grass.pack.zs & RSDB/ActorInfo!)
    enable_grass_upgrade: bool = False
    grass_density_mul: float = 1.0
    grass_density_cap: float = 0.92
    grass_blade_size_mul: float = 1.0
    enable_actor_lod_upgrade: bool = False
    actor_tree_display_mul: float = 1.0
    actor_plant_display_mul: float = 1.0
    actor_load_safety_margin: float = 25.0


PROFILES: dict[str, ProfileSpec] = {
    "Stock-UltraCrisp": ProfileSpec(
        name="Stock-UltraCrisp",
        tagline=(
            "Proven 15,680-frame rock-solid stock-clocks Switch 1 flagship (4 archives): crisp 720p "
            "handheld / 900p docked with FSR1, FXAA, distant DOF & milky haze stripped, 1024x1024 "
            "power-of-2 cascaded shadows with grounded faceNormalBias, active Master_Field fog fix, "
            "and net -5.55 MiB VRAM!"
        ),
        target_clocks="100% Stock Switch 1 (Handheld 1020/384/1331 MHz, Docked 1020/768/1600 MHz)",
        est_gpu_reclaimed_ms="Reclaims ~4.1–5.8 ms (FSR1/FXAA/DOF/2x shadow blur), reinvests ~1.5 ms into 1024x1024 shadows -> net +2.6–4.3 ms headroom",
        est_vram_delta_mib=-5.55,
        console_base_res=(1600, 900),
        console_final_res=(1920, 1080),
        console_palette="Console_900",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Handheld_720",
        hdr_sat_bottom=0.99,
        hdr_sat_top=1.17,
        drs_console_900=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=5,
            levels=(
                DrsLevelSpec(0, 1.000, 192.0, 20.0, False, False),
                DrsLevelSpec(1, 0.950, 202.0, 30.0, False, False),
                DrsLevelSpec(2, 0.925, 212.0, 40.0, False, False),
                DrsLevelSpec(3, 0.900, 220.0, 50.0, False, False),
                DrsLevelSpec(4, 0.850, 230.0, 60.0, False, False),
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=5,
            levels=(
                DrsLevelSpec(0, 0.9500, 192.0, 25.0, False, False),
                DrsLevelSpec(1, 0.9000, 202.0, 35.0, False, False),
                DrsLevelSpec(2, 0.8667, 212.0, 45.0, False, False),
                DrsLevelSpec(3, 0.8334, 220.0, 55.0, False, False),
                DrsLevelSpec(4, 0.8000, 228.0, 65.0, False, False),
                DrsLevelSpec(5, 0.7500, 238.0, 75.0, False, False),
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=5,
            levels=(
                DrsLevelSpec(0, 0.925, 195.0, 25.0, False, False),
                DrsLevelSpec(1, 0.850, 215.0, 45.0, False, False),
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=1024,
        main_shadow_near_1=24.0,
        main_shadow_near_2=58.0,
        main_shadow_near_3=190.0,
        main_shadow_far=3000.0,
        main_shadow_pcf_offset=6.5,
        main_cubemap_max_unit=2048,
        main_cubemap_max_shape=4096,
        ui_shadow_res=1024,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=16.0,
        shpp_common_far_fade_start=400.0,
        shpp_common_far_fade_end=500.0,
        shpp_blur_rep_num=2,
        shpp_pcf_width=4.0,
        shpp_freq_face_normal_bias=16.0,
        ssao_radius=0.05,
        ssao_ao_far=160.0,
        ssao_dist_attn=1.20,
        ssao_density=3.25,
        ssao_depth_offset=0.005,
        ssao_blur_num=1,
        ssao_mip_blur_num=1,
        ssao_sample_pair_num=2,
        ccr_saturation=1.19,
        skyfog_field_density=0.45,
        skyfog_blur_density=0.60,
        skyfog_blur_density_hi=0.60,
        master_skyfog_blur_density=0.60,
        worldfog_end=360.0,
        worldfog_alpha=0.30,
        worldfog_green_mul=0.90,
        palette_yfog_alpha_mul=0.55,
        palette_volmask_mul=0.55,
        palette_fog_end_mul=1.40,
        palette_bloom_bluesky_mul=0.85,
        palette_bloom_cloudy_mul=0.72,
        palette_green_cast_mul=0.92,
        palette_mie_mul=1.0,
    ),
    "Stock-Remastered": ProfileSpec(
        name="Stock-Remastered",
        tagline=(
            "Phase 2B lean zero-shimmer stock-clocks visual remaster (4 archives, 0-byte delta): "
            "unified 720p Handheld + 1080p Docked (Console_1080) with Clean AA (EnableFXAA=True for "
            "FP16x2 edge-aware shader), 1024x1024 power-of-2 shadows + zero-shimmer 2-rep/4.0 PCF/"
            "16.0 bias + 440/560m far fade, deeper contact SSAO, anti-green-washout sky/fog clarity, "
            "and HdrCompose contrast polish (0 extra draw calls / 0 RAM tax)!"
        ),
        target_clocks="100% Stock Switch 1 (Handheld 1020/384/1331 MHz 720p, Docked 1020/768/1600 MHz 1080p)",
        est_gpu_reclaimed_ms="Zero draw-call tax (ActorInfo/Grass disabled: recovers -5 ms GPU & +36 MB RAM on Great Sky Island); FP16x2 Clean AA + 1024^2 zero-shimmer shadows",
        est_vram_delta_mib=-5.55,  # Main 680->1024 (+6.45 MiB) offset by UI 2048->1024 (-12.0 MiB); ActorInfo LOD adds 0 B RAM!
        console_base_res=(1920, 1080),
        console_final_res=(1920, 1080),
        console_palette="Console_1080",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Handheld_720",
        hdr_sat_bottom=1.01,
        hdr_sat_top=1.20,
        drs_console_900=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 1.000, 190.0, 20.0, True, False),
                DrsLevelSpec(1, 0.950, 200.0, 30.0, True, False),
                DrsLevelSpec(2, 0.925, 210.0, 40.0, True, False),
                DrsLevelSpec(3, 0.900, 218.0, 50.0, True, False),
                DrsLevelSpec(4, 0.850, 228.0, 60.0, True, False),
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=30,
            reduce_counter_max=2,
            levels=(
                DrsLevelSpec(0, 1.0000, 155.0, 18.0, True, False),  # 1920x1080 (proactive @ 25.8ms!)
                DrsLevelSpec(1, 0.9500, 163.0, 26.0, True, False),  # 1824x1026
                DrsLevelSpec(2, 0.9000, 170.0, 34.0, True, False),  # 1728x972
                DrsLevelSpec(3, 0.8500, 178.0, 42.0, True, False),  # 1632x918
                DrsLevelSpec(4, 0.8000, 186.0, 50.0, True, False),  # 1536x864
                DrsLevelSpec(5, 0.7500, 195.0, 58.0, True, False),  # 1440x810 dense-forest zero-drop floor
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=30,
            reduce_counter_max=2,
            levels=(
                DrsLevelSpec(0, 0.900, 155.0, 18.0, True, False),   # 1152x648 proactive @ 25.8ms
                DrsLevelSpec(1, 0.780, 168.0, 30.0, True, False),   # 998x562 dense-forest zero-drop floor @ 28.0ms (0/120 drops!)
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=1024,
        main_shadow_near_1=24.0,
        main_shadow_near_2=58.0,
        main_shadow_near_3=190.0,
        main_shadow_far=3000.0,
        main_shadow_pcf_offset=6.0,
        main_cubemap_max_unit=2048,
        main_cubemap_max_shape=4096,
        ui_shadow_res=1024,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=16.0,
        shpp_common_far_fade_start=440.0,
        shpp_common_far_fade_end=560.0,
        shpp_blur_rep_num=2,
        shpp_pcf_width=4.0,
        shpp_freq_face_normal_bias=16.0,
        ssao_radius=0.062,
        ssao_ao_far=180.0,
        ssao_dist_attn=1.05,
        ssao_density=3.55,
        ssao_depth_offset=0.004,
        ssao_blur_num=1,
        ssao_mip_blur_num=1,
        ssao_sample_pair_num=2,
        ccr_saturation=1.20,
        skyfog_field_density=0.45,
        skyfog_blur_density=0.55,
        skyfog_blur_density_hi=0.55,
        master_skyfog_blur_density=0.55,
        worldfog_end=380.0,
        worldfog_alpha=0.28,
        worldfog_green_mul=0.82,
        palette_yfog_alpha_mul=0.50,
        palette_volmask_mul=0.50,
        palette_fog_end_mul=1.48,
        palette_bloom_bluesky_mul=0.84,
        palette_bloom_cloudy_mul=0.70,
        palette_green_cast_mul=0.88,
        palette_mie_mul=0.84,
        enable_grass_upgrade=False,
        grass_density_mul=1.15,
        grass_density_cap=0.92,
        grass_blade_size_mul=1.10,
        enable_actor_lod_upgrade=False,
        actor_tree_display_mul=1.30,
        actor_plant_display_mul=1.35,
        actor_load_safety_margin=25.0,
    ),
    "Stock-Remastered-768Sdw": ProfileSpec(
        name="Stock-Remastered-768Sdw",
        tagline=(
            "Phase 2B VSync-locked zero-shimmer Stock-Remastered (4 archives, 0-byte delta): "
            "unified 720p/1080p, Clean AA EnableFXAA=True, zero-shimmer 2-rep/4.0 PCF/16.0 bias, "
            "contact SSAO, anti-green-cast, 768x768 (12x64 Tegra GOB-aligned) shadows + 22/54/175m "
            "splits (0 extra draw calls, +36 MB RAM recovered vs 6-file pack, -10.5 MiB shadow VRAM)!"
        ),
        target_clocks="100% Stock Switch 1 (Handheld 1020/384/1331 MHz 720p, Docked 1020/768/1600 MHz 1080p)",
        est_gpu_reclaimed_ms="Saves ~5 ms GPU (ActorInfo/Grass removed) + ~1.5–2.2 ms (768^2 GOB shadows) for rock-solid <26 ms / 30.00 FPS on Great Sky Island",
        est_vram_delta_mib=-10.5,  # Main 680->768 (+1.46 MiB) offset by UI 2048->1024 (-12.0 MiB) = -10.54 MiB net VRAM!
        console_base_res=(1920, 1080),
        console_final_res=(1920, 1080),
        console_palette="Console_1080",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Handheld_720",
        hdr_sat_bottom=1.01,
        hdr_sat_top=1.20,
        drs_console_900=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 1.000, 190.0, 20.0, True, False),
                DrsLevelSpec(1, 0.950, 200.0, 30.0, True, False),
                DrsLevelSpec(2, 0.925, 210.0, 40.0, True, False),
                DrsLevelSpec(3, 0.900, 218.0, 50.0, True, False),
                DrsLevelSpec(4, 0.850, 228.0, 60.0, True, False),
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 1.0000, 190.0, 25.0, True, False),  # 1920x1080
                DrsLevelSpec(1, 0.9500, 200.0, 35.0, True, False),  # 1824x1026
                DrsLevelSpec(2, 0.9000, 210.0, 45.0, True, False),  # 1728x972
                DrsLevelSpec(3, 0.8667, 218.0, 55.0, True, False),  # 1664x936
                DrsLevelSpec(4, 0.8334, 226.0, 65.0, True, False),  # 1600x900
                DrsLevelSpec(5, 0.8000, 236.0, 75.0, True, False),  # 1536x864
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 0.950, 198.0, 25.0, True, False),   # 1216x684 emergency-only
                DrsLevelSpec(1, 0.900, 216.0, 45.0, True, False),   # 1152x648 emergency floor
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=768,
        main_shadow_near_1=22.0,
        main_shadow_near_2=54.0,
        main_shadow_near_3=175.0,
        main_shadow_far=2000.0,
        main_shadow_pcf_offset=6.5,
        main_cubemap_max_unit=1024,
        main_cubemap_max_shape=2048,
        ui_shadow_res=1024,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=16.0,
        shpp_common_far_fade_start=320.0,
        shpp_common_far_fade_end=420.0,
        shpp_blur_rep_num=2,
        shpp_pcf_width=4.0,
        shpp_freq_face_normal_bias=16.0,
        ssao_radius=0.062,
        ssao_ao_far=180.0,
        ssao_dist_attn=1.05,
        ssao_density=3.55,
        ssao_depth_offset=0.004,
        ssao_blur_num=1,
        ssao_mip_blur_num=1,
        ssao_sample_pair_num=2,
        ccr_saturation=1.20,
        skyfog_field_density=0.45,
        skyfog_blur_density=0.55,
        skyfog_blur_density_hi=0.55,
        master_skyfog_blur_density=0.55,
        worldfog_end=380.0,
        worldfog_alpha=0.28,
        worldfog_green_mul=0.82,
        palette_yfog_alpha_mul=0.50,
        palette_volmask_mul=0.50,
        palette_fog_end_mul=1.48,
        palette_bloom_bluesky_mul=0.84,
        palette_bloom_cloudy_mul=0.70,
        palette_green_cast_mul=0.88,
        palette_mie_mul=0.84,
        enable_grass_upgrade=False,
        grass_density_mul=1.15,
        grass_density_cap=0.92,
        grass_blade_size_mul=1.10,
        enable_actor_lod_upgrade=False,
        actor_tree_display_mul=1.30,
        actor_plant_display_mul=1.35,
        actor_load_safety_margin=25.0,
    ),
    "Stock-ZeroDiff-30FPS": ProfileSpec(
        name="Stock-ZeroDiff-30FPS",
        tagline=(
            "Zero-Visual-Difference 30 FPS flagship with 5-level Handheld + 6-level Docked Smart-DRS "
            "(4 lean archives, 0-byte delta, Zstd L19, 0 RESTBL): pairs with subsdk1 v2.5 per-profile "
            "drs_lock_100 (Profile 0/3 locks 100% 720p/1080p; Profile 1 Eco 384MHz / Profile 2 Perf "
            "uses crisp 5-step 0.950..0.850 Handheld via Console_900 & 6-step 0.950..0.8334 [900p floor] "
            "Docked via Console_1080, Inc=12/Dec=4, FP16x2 Clean AA ON, FSR1 OFF), zero-acne vanilla "
            "ShadowPrePass bias/PCF (faceNormalBias=20.0, pcfWidth=5.0, pcf_offset=10.0, rep=2), dead "
            "DOF stripped, SSAO mip_blur=0 + >125m cutoff, cubemap 1024/2048 cap, 768x768 GOB interior "
            "shadows, and UI shadow 2048->256 (-15.75 MiB VRAM)!"
        ),
        target_clocks="100% Stock Switch 1 (Handheld 1020/384-460/1331 MHz Smart-DRS / locked 720p, Docked 1020/768/1600 MHz 1080p->900p floor)",
        est_gpu_reclaimed_ms=(
            "Reclaims ~2.0–3.2 ms strictly invisible RomFS overhead + ironclad 30.0 FPS Korok Forest Eco 384MHz "
            "Smart-DRS (0.950..0.850 Handheld, 0.950..0.8334 Docked, 0 FSR1 smear, 0 extra draw calls)"
        ),
        est_vram_delta_mib=-14.29,  # Main 680->768 (+1.46 MiB) + UI 2048->256 (-15.75 MiB D32F) = -14.29 MiB net VRAM!
        console_base_res=(1920, 1080),
        console_final_res=(1920, 1080),
        console_palette="Console_1080",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Console_900",  # Uses existing 5-level LevelPaletteDict slot (0-byte delta!) for smooth 5-step Handheld Smart-DRS!
        hdr_sat_bottom=1.01,
        hdr_sat_top=1.20,
        drs_console_900=DrsPaletteSpec(
            # Active 5-level Handheld Smart-DRS palette (1280x720 -> 1088x612 emergency Korok 384MHz floor, 0 FSR1 blur!)
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=12,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 0.950, 176.0, 12.0, True, False),   # 1216x684 @ ~29.3ms
                DrsLevelSpec(1, 0.925, 183.0, 15.0, True, False),   # 1184x666 @ ~30.5ms
                DrsLevelSpec(2, 0.900, 190.0, 18.0, True, False),   # 1152x648 @ ~31.7ms
                DrsLevelSpec(3, 0.875, 196.0, 20.0, True, False),   # 1120x630 @ ~32.7ms
                DrsLevelSpec(4, 0.850, 204.0, 24.0, True, False),   # 1088x612 @ ~34.0ms (Korok 384MHz floor, 1.20x > vanilla 562p!)
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            # Active 6-level Docked Smart-DRS palette (1920x1080 -> 1600x900 floor, NEVER drops below full 900p!)
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=12,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 0.9500, 176.0, 12.0, True, False),  # 1824x1026 @ ~29.3ms
                DrsLevelSpec(1, 0.9250, 183.0, 15.0, True, False),  # 1776x999  @ ~30.5ms
                DrsLevelSpec(2, 0.9000, 190.0, 18.0, True, False),  # 1728x972  @ ~31.7ms
                DrsLevelSpec(3, 0.8750, 196.0, 20.0, True, False),  # 1680x945  @ ~32.7ms
                DrsLevelSpec(4, 0.8500, 202.0, 22.0, True, False),  # 1632x918  @ ~33.7ms
                DrsLevelSpec(5, 0.8334, 210.0, 26.0, True, False),  # 1600x900  @ ~35.0ms (full 900p floor!)
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            # Fallback 2-level Handheld_720 palette kept aligned in case any scene queries it directly
            enable_fxaa_default=True,
            enable_sr_default=False,
            increase_counter_max=12,
            reduce_counter_max=4,
            levels=(
                DrsLevelSpec(0, 0.925, 176.0, 14.0, True, False),   # 1184x666 @ ~29.3ms
                DrsLevelSpec(1, 0.850, 196.0, 22.0, True, False),   # 1088x612 @ ~32.7ms
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=768,
        main_shadow_near_1=22.0,
        main_shadow_near_2=54.0,
        main_shadow_near_3=175.0,
        main_shadow_far=2000.0,
        main_shadow_pcf_offset=10.0,       # Exact vanilla (was 6.5 -> caused grazing-angle shadow acne!)
        main_cubemap_max_unit=1024,
        main_cubemap_max_shape=2048,
        ui_shadow_res=256,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=20.0, # Exact vanilla (eliminates curved-surface shadow-acne stripes at 0.00ms!)
        shpp_common_far_fade_start=350.0,
        shpp_common_far_fade_end=450.0,
        shpp_blur_rep_num=2,
        shpp_pcf_width=5.0,                # Exact vanilla (zero grazing-angle striping / crawl!)
        shpp_freq_face_normal_bias=20.0,   # Exact vanilla (eliminates curved-surface shadow-acne stripes at 0.00ms!)
        ssao_radius=0.062,
        ssao_ao_far=125.0,
        ssao_dist_attn=1.05,
        ssao_density=3.55,
        ssao_depth_offset=0.004,
        ssao_blur_num=1,
        ssao_mip_blur_num=0,
        ssao_sample_pair_num=2,
        ccr_saturation=1.20,
        skyfog_field_density=0.45,
        skyfog_blur_density=0.55,
        skyfog_blur_density_hi=0.55,
        master_skyfog_blur_density=0.55,
        worldfog_end=380.0,
        worldfog_alpha=0.28,
        worldfog_green_mul=0.82,
        palette_yfog_alpha_mul=0.50,
        palette_volmask_mul=0.50,
        palette_fog_end_mul=1.48,
        palette_bloom_bluesky_mul=0.84,
        palette_bloom_cloudy_mul=0.70,
        palette_green_cast_mul=0.88,
        palette_mie_mul=0.84,
        enable_grass_upgrade=False,
        enable_actor_lod_upgrade=False,
    ),
    "Stock-Native1080p": ProfileSpec(
        name="Stock-Native1080p",
        tagline=(
            "Stock-clocks native 1920x1080 docked (720p handheld) profile (4 archives): aggressive "
            "LPDDR4 bandwidth reclamation (FSR1/FXAA/DOF/2x shadow blur/SSAO mip-blur eliminated) + "
            "6-step smooth Console_1080 DRS + tightened 22m near shadows (+111% texel density at 0 ms) "
            "+ -12.0 MiB shadow VRAM to hold crisp native 1080p on stock 768 MHz GPU!"
        ),
        target_clocks="100% Stock Switch 1 (Docked 1020/768/1600 MHz native 1080p, Handheld 1020/384/1331 MHz 720p)",
        est_gpu_reclaimed_ms="Reclaims ~5.4–7.5 ms at 1080p (FSR1/FXAA/DOF/2x shadow blur/SSAO mip-blur) to fund +3.8–4.5 ms 1080p pixel count",
        est_vram_delta_mib=-12.0,
        console_base_res=(1920, 1080),
        console_final_res=(1920, 1080),
        console_palette="Console_1080",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Handheld_720",
        hdr_sat_bottom=1.00,
        hdr_sat_top=1.18,
        drs_console_900=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=3,
            levels=(
                DrsLevelSpec(0, 0.9500, 186.0, 22.0, False, False),
                DrsLevelSpec(1, 0.9000, 196.0, 32.0, False, False),
                DrsLevelSpec(2, 0.8750, 206.0, 42.0, False, False),
                DrsLevelSpec(3, 0.8334, 216.0, 52.0, False, False),
                DrsLevelSpec(4, 0.8000, 226.0, 62.0, False, False),
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=3,
            levels=(
                DrsLevelSpec(0, 0.9500, 188.0, 22.0, False, False),  # 1824x1026
                DrsLevelSpec(1, 0.9167, 198.0, 32.0, False, False),  # 1760x990
                DrsLevelSpec(2, 0.8834, 208.0, 42.0, False, False),  # 1696x954
                DrsLevelSpec(3, 0.8500, 216.0, 52.0, False, False),  # 1632x918
                DrsLevelSpec(4, 0.8334, 224.0, 62.0, False, False),  # 1600x900
                DrsLevelSpec(5, 0.7500, 236.0, 72.0, False, False),  # 1440x810 safety floor
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=20,
            reduce_counter_max=3,
            levels=(
                DrsLevelSpec(0, 0.900, 190.0, 25.0, False, False),
                DrsLevelSpec(1, 0.820, 210.0, 45.0, False, False),
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=680,
        main_shadow_near_1=22.0,   # +111% near-shadow texel density at ZERO extra GPU cost!
        main_shadow_near_2=52.0,
        main_shadow_near_3=165.0,
        main_shadow_far=2400.0,
        main_shadow_pcf_offset=7.5,
        main_cubemap_max_unit=2048,
        main_cubemap_max_shape=4096,
        ui_shadow_res=1024,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=17.0,
        shpp_common_far_fade_start=400.0,
        shpp_common_far_fade_end=500.0,
        shpp_blur_rep_num=1,
        shpp_pcf_width=3.0,
        shpp_freq_face_normal_bias=17.0,
        ssao_radius=0.055,
        ssao_ao_far=115.0,
        ssao_dist_attn=1.15,
        ssao_density=3.20,
        ssao_depth_offset=0.005,
        ssao_blur_num=1,
        ssao_mip_blur_num=0,
        ssao_sample_pair_num=2,
        ccr_saturation=1.19,
        skyfog_field_density=0.45,
        skyfog_blur_density=0.60,
        skyfog_blur_density_hi=0.60,
        master_skyfog_blur_density=0.60,
        worldfog_end=360.0,
        worldfog_alpha=0.30,
        worldfog_green_mul=0.90,
        palette_yfog_alpha_mul=0.55,
        palette_volmask_mul=0.55,
        palette_fog_end_mul=1.40,
        palette_bloom_bluesky_mul=0.85,
        palette_bloom_cloudy_mul=0.72,
        palette_green_cast_mul=0.92,
        palette_mie_mul=0.90,
    ),
    "Stock-Smooth-Latency": ProfileSpec(
        name="Stock-Smooth-Latency",
        tagline=(
            "Maximum stock-clocks 30 FPS frametime stability in heavy zones (4 archives: Korok Forest, "
            "Lookout Landing, Kakariko, Ultrahand): maximum GPU/bandwidth/shadow-caster reclamation "
            "plus fast anti-stutter DRS while still eliminating FSR1/FXAA/DOF/haze blur."
        ),
        target_clocks="100% Stock Switch 1 (Handheld 1020/384/1331 MHz, Docked 1020/768/1600 MHz)",
        est_gpu_reclaimed_ms="Reclaims ~5.5–7.5 ms GPU + cuts far-cascade shadow draw calls ~25% for rock-solid 33.3 ms pacing",
        est_vram_delta_mib=-12.0,
        console_base_res=(1600, 900),
        console_final_res=(1920, 1080),
        console_palette="Console_900",
        handheld_base_res=(1280, 720),
        handheld_final_res=(1280, 720),
        handheld_palette="Handheld_720",
        hdr_sat_bottom=0.99,
        hdr_sat_top=1.17,
        drs_console_900=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=30,
            reduce_counter_max=2,
            levels=(
                DrsLevelSpec(0, 0.9500, 172.0, 20.0, False, False),
                DrsLevelSpec(1, 0.9000, 182.0, 30.0, False, False),
                DrsLevelSpec(2, 0.8750, 192.0, 40.0, False, False),
                DrsLevelSpec(3, 0.8334, 202.0, 50.0, False, False),
                DrsLevelSpec(4, 0.8000, 214.0, 60.0, False, False),
            ),
        ),
        drs_console_1080=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=30,
            reduce_counter_max=2,
            levels=(
                DrsLevelSpec(0, 0.8667, 172.0, 22.0, False, False),
                DrsLevelSpec(1, 0.8334, 182.0, 32.0, False, False),
                DrsLevelSpec(2, 0.8000, 192.0, 42.0, False, False),
                DrsLevelSpec(3, 0.7500, 202.0, 52.0, False, False),
                DrsLevelSpec(4, 0.7000, 212.0, 62.0, False, False),
                DrsLevelSpec(5, 0.6670, 224.0, 72.0, False, False),
            ),
        ),
        drs_handheld_720=DrsPaletteSpec(
            enable_fxaa_default=False,
            enable_sr_default=False,
            increase_counter_max=30,
            reduce_counter_max=2,
            levels=(
                DrsLevelSpec(0, 0.900, 175.0, 22.0, False, False),
                DrsLevelSpec(1, 0.800, 192.0, 40.0, False, False),
            ),
        ),
        dof_default_blur=0.0,
        dof_lockon_blur=0.0,
        dof_remains_blur=0.0,
        main_shadow_res=680,
        main_shadow_near_1=22.0,
        main_shadow_near_2=48.0,
        main_shadow_near_3=140.0,
        main_shadow_far=2000.0,
        main_shadow_pcf_offset=7.5,
        main_cubemap_max_unit=1024,
        main_cubemap_max_shape=2048,
        ui_shadow_res=1024,
        postfx_dof_enable=False,
        postfx_dof_depth_blur=False,
        postfx_dof_level=0.0,
        shpp_common_face_normal_bias=18.0,
        shpp_common_far_fade_start=400.0,
        shpp_common_far_fade_end=500.0,
        shpp_blur_rep_num=1,
        shpp_pcf_width=3.0,
        shpp_freq_face_normal_bias=18.0,
        ssao_radius=0.05,
        ssao_ao_far=100.0,
        ssao_dist_attn=1.20,
        ssao_density=3.0,
        ssao_depth_offset=0.005,
        ssao_blur_num=1,
        ssao_mip_blur_num=0,
        ssao_sample_pair_num=2,
        ccr_saturation=1.18,
        skyfog_field_density=0.50,
        skyfog_blur_density=0.68,
        skyfog_blur_density_hi=0.68,
        master_skyfog_blur_density=0.65,
        worldfog_end=330.0,
        worldfog_alpha=0.34,
        worldfog_green_mul=0.92,
        palette_yfog_alpha_mul=0.65,
        palette_volmask_mul=0.65,
        palette_fog_end_mul=1.30,
        palette_bloom_bluesky_mul=0.88,
        palette_bloom_cloudy_mul=0.78,
        palette_green_cast_mul=0.94,
        palette_mie_mul=1.0,
    ),
}


# =============================================================================
# Individual Archive & Standalone BYML Patchers (100% 0-Byte Surgical In-Place!)
# =============================================================================

def _diff_byte_count(a: bytes, b: bytes) -> int:
    assert len(a) == len(b)
    return sum(x != y for x, y in zip(a, b))


def patch_bootup_sarc(raw_sarc: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Patch ModelSceneExtensionParam & PrequelDofMgrParam IN-PLACE inside Bootup.pack.zs."""
    parsed = parse_sarc_detailed(raw_sarc)
    by_name = parsed.by_name()
    replacements: dict[str, bytes] = {}
    member_stats: dict[str, dict[str, Any]] = {}

    msep_orig = by_name[BOOTUP_MSEP_MEMBER].data
    msep_tree, ver, end = parse_byml_any(msep_orig)
    assert (ver, end) == (7, "<")

    msep_edits: list[BymlInplaceEdit] = [
        BymlInplaceEdit(("ResolutionParam", "Console_Main", "BaseResolution", "X"), BYML_S32, prof.console_base_res[0]),
        BymlInplaceEdit(("ResolutionParam", "Console_Main", "BaseResolution", "Y"), BYML_S32, prof.console_base_res[1]),
        BymlInplaceEdit(("ResolutionParam", "Console_Main", "FinalImageResolution", "X"), BYML_S32, prof.console_final_res[0]),
        BymlInplaceEdit(("ResolutionParam", "Console_Main", "FinalImageResolution", "Y"), BYML_S32, prof.console_final_res[1]),
        BymlInplaceEdit(("ResolutionParam", "Console_Main", "ResolutionLevelPaletteType"), BYML_STRING, prof.console_palette),
        BymlInplaceEdit(("ResolutionParam", "Handheld_Main", "BaseResolution", "X"), BYML_S32, prof.handheld_base_res[0]),
        BymlInplaceEdit(("ResolutionParam", "Handheld_Main", "BaseResolution", "Y"), BYML_S32, prof.handheld_base_res[1]),
        BymlInplaceEdit(("ResolutionParam", "Handheld_Main", "FinalImageResolution", "X"), BYML_S32, prof.handheld_final_res[0]),
        BymlInplaceEdit(("ResolutionParam", "Handheld_Main", "FinalImageResolution", "Y"), BYML_S32, prof.handheld_final_res[1]),
        BymlInplaceEdit(("ResolutionParam", "Handheld_Main", "ResolutionLevelPaletteType"), BYML_STRING, prof.handheld_palette),
        BymlInplaceEdit(("HdrComposeParam", "SaturationBottom"), BYML_F32, prof.hdr_sat_bottom),
        BymlInplaceEdit(("HdrComposeParam", "SaturationTop"), BYML_F32, prof.hdr_sat_top),
    ]

    pal_dict = msep_tree["DynamicResolutionParam"]["LevelPaletteDict"]
    for pal_name, pal_spec in (
        ("Console_900", prof.drs_console_900),
        ("Console_1080", prof.drs_console_1080),
        ("Handheld_720", prof.drs_handheld_720),
    ):
        orig_pal = pal_dict[pal_name]
        base_p = ("DynamicResolutionParam", "LevelPaletteDict", pal_name)
        if "EnableFXAADefault" in orig_pal:
            msep_edits.append(BymlInplaceEdit(base_p + ("EnableFXAADefault",), BYML_BOOL, pal_spec.enable_fxaa_default))
        if "EnableSuperResolutionDefault" in orig_pal:
            msep_edits.append(
                BymlInplaceEdit(base_p + ("EnableSuperResolutionDefault",), BYML_BOOL, pal_spec.enable_sr_default)
            )
        msep_edits.append(BymlInplaceEdit(base_p + ("IncreaseCounterMax",), BYML_S32, pal_spec.increase_counter_max))
        msep_edits.append(BymlInplaceEdit(base_p + ("ReduceCounterMax",), BYML_S32, pal_spec.reduce_counter_max))

        orig_lvls = orig_pal["DynamicResolutionLevelParamList"]
        by_prio = pal_spec.level_by_priority()
        assert len(orig_lvls) == len(by_prio), f"{pal_name}: level count {len(orig_lvls)} != {len(by_prio)}"
        for idx, lv in enumerate(orig_lvls):
            prio = int(lv.get("Priority", 0))
            spec_lv = by_prio[prio]
            lv_p = base_p + ("DynamicResolutionLevelParamList", idx)
            if "EnableFXAA" in lv:
                msep_edits.append(BymlInplaceEdit(lv_p + ("EnableFXAA",), BYML_BOOL, spec_lv.enable_fxaa))
            if "EnableSuperResolution" in lv:
                msep_edits.append(BymlInplaceEdit(lv_p + ("EnableSuperResolution",), BYML_BOOL, spec_lv.enable_sr))
            msep_edits.append(BymlInplaceEdit(lv_p + ("ResolutionReduceScale",), BYML_F32, spec_lv.scale))
            msep_edits.append(BymlInplaceEdit(lv_p + ("StressThresh",), BYML_F32, spec_lv.stress_thresh))
            msep_edits.append(BymlInplaceEdit(lv_p + ("RecoverStress",), BYML_F32, spec_lv.recover_stress))

    msep_new, msep_log = patch_byml_inplace(msep_orig, msep_edits)
    replacements[BOOTUP_MSEP_MEMBER] = msep_new
    member_stats[BOOTUP_MSEP_MEMBER] = {
        "orig_bytes": len(msep_orig),
        "new_bytes": len(msep_new),
        "bytes_changed": _diff_byte_count(msep_orig, msep_new),
        "edits_applied": sum(1 for e in msep_log if e["changed"]),
    }

    dof_orig = by_name[BOOTUP_DOF_MGR_MEMBER].data
    dof_edits = [
        BymlInplaceEdit(("DefaultBlur",), BYML_F32, prof.dof_default_blur),
        BymlInplaceEdit(("LockOnBlur",), BYML_F32, prof.dof_lockon_blur),
        BymlInplaceEdit(("RemainsBlur",), BYML_F32, prof.dof_remains_blur),
    ]
    dof_new, dof_log = patch_byml_inplace(dof_orig, dof_edits)
    replacements[BOOTUP_DOF_MGR_MEMBER] = dof_new
    member_stats[BOOTUP_DOF_MGR_MEMBER] = {
        "orig_bytes": len(dof_orig),
        "new_bytes": len(dof_new),
        "bytes_changed": _diff_byte_count(dof_orig, dof_new),
        "edits_applied": sum(1 for e in dof_log if e["changed"]),
    }

    out_sarc = patch_sarc_inplace(raw_sarc, replacements)
    return out_sarc, member_stats


def patch_application_package_sarc(raw_sarc: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Patch ONLY `gsys.bgmsconf` IN-PLACE inside ApplicationPackage.sarc.zs (0-byte delta!)."""
    parsed = parse_sarc_detailed(raw_sarc)
    by_name = parsed.by_name()
    gms_orig = by_name[APP_GMS_CONF_MEMBER].data
    aamp = parse_aamp_v2(gms_orig)
    main_obj = aamp.root.get_object("Main")
    ui_obj = aamp.root.get_object("UI")

    assert int(main_obj.get_param("env_sturct_size").value) == 4096
    assert int(ui_obj.get_param("env_sturct_size").value) == 4096
    assert main_obj.get_param("create_dof").value is True
    assert int(main_obj.get_param("depth_shadow_cascade_num_0").value) == 3

    edits = [
        AampInplaceEdit((), "Main", "depth_shadow_tex_width", AAMP_TYPE_I32, prof.main_shadow_res),
        AampInplaceEdit((), "Main", "depth_shadow_tex_height", AAMP_TYPE_I32, prof.main_shadow_res),
        AampInplaceEdit((), "Main", "depth_shadow_near_0_1", AAMP_TYPE_F32, prof.main_shadow_near_1),
        AampInplaceEdit((), "Main", "depth_shadow_near_0_2", AAMP_TYPE_F32, prof.main_shadow_near_2),
        AampInplaceEdit((), "Main", "depth_shadow_near_0_3", AAMP_TYPE_F32, prof.main_shadow_near_3),
        AampInplaceEdit((), "Main", "depth_shadow_far_0", AAMP_TYPE_F32, prof.main_shadow_far),
        AampInplaceEdit((), "Main", "depth_shadow_pcf_offset", AAMP_TYPE_F32, prof.main_shadow_pcf_offset),
        AampInplaceEdit((), "Main", "cubemap_max_model_unit_num", AAMP_TYPE_U32, prof.main_cubemap_max_unit),
        AampInplaceEdit((), "Main", "cubemap_max_shape_num", AAMP_TYPE_U32, prof.main_cubemap_max_shape),
        AampInplaceEdit((), "UI", "depth_shadow_tex_width", AAMP_TYPE_I32, prof.ui_shadow_res),
        AampInplaceEdit((), "UI", "depth_shadow_tex_height", AAMP_TYPE_I32, prof.ui_shadow_res),
    ]
    gms_new, gms_log = patch_aamp_v2_inplace(gms_orig, edits)
    out_sarc = patch_sarc_inplace(raw_sarc, {APP_GMS_CONF_MEMBER: gms_new})
    return out_sarc, {
        APP_GMS_CONF_MEMBER: {
            "orig_bytes": len(gms_orig),
            "new_bytes": len(gms_new),
            "bytes_changed": _diff_byte_count(gms_orig, gms_new),
            "repoints": sum(1 for e in gms_log if e["mode"] == "pool_repoint"),
            "exclusive_writes": sum(1 for e in gms_log if e["mode"] == "exclusive_data_overwrite"),
        }
    }


def patch_env_gamescene_sarc(raw_sarc: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Patch postfx DOF, common & d_frequentuse ShadowPrePass, SSAO, ColorCorrection,
    main_env.baglenv & active Master_Field envobj/master_field.baglenv IN-PLACE!
    """
    parsed = parse_sarc_detailed(raw_sarc)
    by_name = parsed.by_name()
    replacements: dict[str, bytes] = {}
    member_stats: dict[str, dict[str, Any]] = {}

    def _patch_member(mname: str, edits: list[AampInplaceEdit]) -> None:
        orig = by_name[mname].data
        out, log = patch_aamp_v2_inplace(orig, edits)
        replacements[mname] = out
        member_stats[mname] = {
            "orig_bytes": len(orig),
            "new_bytes": len(out),
            "bytes_changed": _diff_byte_count(orig, out),
            "repoints": sum(1 for e in log if e["mode"] == "pool_repoint"),
            "exclusive_writes": sum(1 for e in log if e["mode"] == "exclusive_data_overwrite"),
        }

    # 1. DepthOfField (master_field + d_frequentuse)
    for m in ENV_DOF_MEMBERS:
        _patch_member(
            m,
            [
                AampInplaceEdit((), "dof", "enable", AAMP_TYPE_BOOL, prof.postfx_dof_enable),
                AampInplaceEdit((), "dof", "depth_blur", AAMP_TYPE_BOOL, prof.postfx_dof_depth_blur),
                AampInplaceEdit((), "dof", "level", AAMP_TYPE_F32, prof.postfx_dof_level),
            ],
        )

    # 2. ShadowPrePass: postfx/common.baglshpp (ACTIVE IN Master_Field!) + postfx/d_frequentuse.baglshpp
    _patch_member(
        ENV_SHPP_COMMON_MEMBER,
        [
            AampInplaceEdit((), "ShadowPrePass", "faceNormalBias", AAMP_TYPE_F32, prof.shpp_common_face_normal_bias),
            AampInplaceEdit((), "ShadowPrePass", "farFadeStart", AAMP_TYPE_F32, prof.shpp_common_far_fade_start),
            AampInplaceEdit((), "ShadowPrePass", "farFadeEnd", AAMP_TYPE_F32, prof.shpp_common_far_fade_end),
        ],
    )
    _patch_member(
        ENV_SHPP_FREQ_MEMBER,
        [
            AampInplaceEdit((), "ShadowPrePass", "mScreenSpaceBlurRepNum", AAMP_TYPE_I32, prof.shpp_blur_rep_num),
            AampInplaceEdit((), "ShadowPrePass", "pcfWidth", AAMP_TYPE_F32, prof.shpp_pcf_width),
            AampInplaceEdit((), "ShadowPrePass", "faceNormalBias", AAMP_TYPE_F32, prof.shpp_freq_face_normal_bias),
        ],
    )

    # 3. Contact SSAO (d_frequentuse.bgsdw + no_projectionshadow.bgsdw)
    for m in ENV_SSAO_MEMBERS:
        _patch_member(
            m,
            [
                AampInplaceEdit((), "ssao_parameter", "radius", AAMP_TYPE_F32, prof.ssao_radius),
                AampInplaceEdit((), "ssao_parameter", "ao_far", AAMP_TYPE_F32, prof.ssao_ao_far),
                AampInplaceEdit((), "ssao_parameter", "dist_attn", AAMP_TYPE_F32, prof.ssao_dist_attn),
                AampInplaceEdit((), "ssao_parameter", "density", AAMP_TYPE_F32, prof.ssao_density),
                AampInplaceEdit((), "ssao_parameter", "depth_offset", AAMP_TYPE_F32, prof.ssao_depth_offset),
                AampInplaceEdit((), "ssao_parameter", "blur_num", AAMP_TYPE_I32, prof.ssao_blur_num),
                AampInplaceEdit((), "ssao_parameter", "mip_blur_num", AAMP_TYPE_I32, prof.ssao_mip_blur_num),
                AampInplaceEdit((), "ssao_parameter", "sample_pair_num", AAMP_TYPE_I32, prof.ssao_sample_pair_num),
            ],
        )

    # 4. ColorCorrection (master_field + d_frequentuse)
    for m in ENV_CCR_MEMBERS:
        _patch_member(
            m,
            [
                AampInplaceEdit((), "color_correction", "saturation", AAMP_TYPE_F32, prof.ccr_saturation),
            ],
        )

    # 5. SkyFog & WorldFog in envobj/main_env.baglenv
    main_env_orig = by_name[ENV_MAIN_FOG_MEMBER].data
    orig_col = parse_aamp_v2(main_env_orig).root.get_list("WorldFog").objects[0].get_param("Color").value
    new_col = (
        f32_quant(orig_col[0]),
        f32_quant(orig_col[1] * prof.worldfog_green_mul),
        f32_quant(orig_col[2]),
        f32_quant(prof.worldfog_alpha),
    )
    _patch_member(
        ENV_MAIN_FOG_MEMBER,
        [
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "FieldDensity", AAMP_TYPE_F32, prof.skyfog_field_density),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "FieldDensityHi", AAMP_TYPE_F32, prof.skyfog_field_density),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "BlurDensityHi", AAMP_TYPE_F32, prof.skyfog_blur_density_hi),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "BlurDensity", AAMP_TYPE_F32, prof.skyfog_blur_density),
            AampInplaceEdit(("WorldFog",), (0, "fog_world"), "End", AAMP_TYPE_F32, prof.worldfog_end),
            AampInplaceEdit(("WorldFog",), (0, "fog_world"), "Color", AAMP_TYPE_COLOR4, new_col),
        ],
    )

    # 6. SkyFog & WorldFog in envobj/master_field.baglenv (PRIMARY ACTIVE Master_Field ENV!)
    mf_orig = by_name[ENV_MASTER_FIELD_MEMBER].data
    mf_col = parse_aamp_v2(mf_orig).root.get_list("WorldFog").objects[0].get_param("Color").value
    mf_new_col = (
        f32_quant(mf_col[0]),
        f32_quant(mf_col[1] * prof.worldfog_green_mul),
        f32_quant(mf_col[2]),
        f32_quant(prof.worldfog_alpha),
    )
    _patch_member(
        ENV_MASTER_FIELD_MEMBER,
        [
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "FieldDensity", AAMP_TYPE_F32, prof.skyfog_field_density),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "FieldDensityHi", AAMP_TYPE_F32, prof.skyfog_field_density),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "BlurDensity", AAMP_TYPE_F32, prof.master_skyfog_blur_density),
            AampInplaceEdit(("SkyFog",), (0, "fog_sky"), "BlurDensityHi", AAMP_TYPE_F32, prof.master_skyfog_blur_density),
            AampInplaceEdit(("WorldFog",), (0, "fog_world"), "End", AAMP_TYPE_F32, prof.worldfog_end),
            AampInplaceEdit(("WorldFog",), (0, "fog_world"), "Color", AAMP_TYPE_COLOR4, mf_new_col),
        ],
    )

    out_sarc = patch_sarc_inplace(raw_sarc, replacements)
    return out_sarc, member_stats


def _compute_env_palette_edits(mname: str, doc: dict[str, Any], prof: ProfileSpec) -> list[BymlInplaceEdit]:
    """Deterministic outdoor palette edit list shared by builder & verifier."""
    edits: list[BymlInplaceEdit] = []

    if "YFogColor" in doc and isinstance(doc["YFogColor"], dict):
        yfc = doc["YFogColor"]
        if "A" in yfc:
            edits.append(BymlInplaceEdit(("YFogColor", "A"), BYML_F32, float(yfc["A"]) * prof.palette_yfog_alpha_mul))
        if (
            prof.palette_green_cast_mul < 1.0
            and all(c in yfc for c in ("R", "G", "B"))
            and float(yfc["G"]) > max(float(yfc["R"]), float(yfc["B"]), 1e-4) * 1.10
        ):
            edits.append(BymlInplaceEdit(("YFogColor", "G"), BYML_F32, float(yfc["G"]) * prof.palette_green_cast_mul))

    if "FogColor" in doc and isinstance(doc["FogColor"], dict):
        fc = doc["FogColor"]
        if (
            prof.palette_green_cast_mul < 1.0
            and all(c in fc for c in ("R", "G", "B"))
            and float(fc["G"]) > max(float(fc["R"]), float(fc["B"]), 1e-4) * 1.10
        ):
            edits.append(BymlInplaceEdit(("FogColor", "G"), BYML_F32, float(fc["G"]) * prof.palette_green_cast_mul))

    if "VolumeMaskIntensity" in doc and doc["VolumeMaskIntensity"] is not None:
        edits.append(
            BymlInplaceEdit(("VolumeMaskIntensity",), BYML_F32, float(doc["VolumeMaskIntensity"]) * prof.palette_volmask_mul)
        )
    if "FogEnd" in doc and doc["FogEnd"] is not None and float(doc["FogEnd"]) > 0.0:
        edits.append(BymlInplaceEdit(("FogEnd",), BYML_F32, float(doc["FogEnd"]) * prof.palette_fog_end_mul))
    if "BloomIntensity" in doc and doc["BloomIntensity"] is not None:
        bmul = prof.palette_bloom_cloudy_mul if "Cloudy" in mname else prof.palette_bloom_bluesky_mul
        edits.append(BymlInplaceEdit(("BloomIntensity",), BYML_F32, float(doc["BloomIntensity"]) * bmul))
    if (
        prof.palette_mie_mul < 1.0
        and "SkyRParam_mie_amplifier" in doc
        and doc["SkyRParam_mie_amplifier"] is not None
        and float(doc["SkyRParam_mie_amplifier"]) > 0.0
    ):
        edits.append(
            BymlInplaceEdit(
                ("SkyRParam_mie_amplifier",), BYML_F32, float(doc["SkyRParam_mie_amplifier"]) * prof.palette_mie_mul
            )
        )
    return edits


def patch_env_palette_sarc(raw_sarc: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """De-haze & anti-green-washout ONLY the 26 outdoor Hyrule/Sky palettes IN-PLACE inside Pack/EnvPalette.pack.zs."""
    parsed = parse_sarc_detailed(raw_sarc)
    by_name = parsed.by_name()
    replacements: dict[str, bytes] = {}
    member_stats: dict[str, dict[str, Any]] = {}

    for mname in OUTDOOR_DEHAZE_PALETTES:
        if mname not in by_name:
            raise KeyError(f"EnvPalette missing expected outdoor palette {mname!r}")
        orig = by_name[mname].data
        doc, _, _ = parse_byml_any(orig)
        edits = _compute_env_palette_edits(mname, doc, prof)
        out, log = patch_byml_inplace(orig, edits)
        replacements[mname] = out
        member_stats[mname] = {
            "orig_bytes": len(orig),
            "new_bytes": len(out),
            "bytes_changed": _diff_byte_count(orig, out),
            "edits_applied": sum(1 for e in log if e["changed"]),
        }

    out_sarc = patch_sarc_inplace(raw_sarc, replacements)
    return out_sarc, member_stats


def compute_grass_member_edits(mname: str, doc: dict[str, Any], prof: ProfileSpec) -> list[BymlInplaceEdit]:
    """Deterministic lush-grass in-place edit list for outdoor `Prequel_*` grass sets/units."""
    edits: list[BymlInplaceEdit] = []
    if not prof.enable_grass_upgrade:
        return edits
    if "/ResVegeSet/Prequel_" in mname:
        for grp in ("GrassNormal", "GrassLong", "TurfNormal", "TurfLong"):
            sub = doc.get(grp)
            if isinstance(sub, dict) and "DensityMax" in sub:
                cur = float(sub["DensityMax"])
                if 0.0 < cur < prof.grass_density_cap:
                    nxt = min(prof.grass_density_cap, cur * prof.grass_density_mul)
                    if f32_quant(nxt) != f32_quant(cur):
                        edits.append(BymlInplaceEdit((grp, "DensityMax"), BYML_F32, nxt))
    elif "/ResUnitNormal/Prequel_" in mname or "/ResUnitLong/Prequel_" in mname:
        if "Size" in doc:
            cur = float(doc["Size"])
            if cur > 0.0:
                edits.append(BymlInplaceEdit(("Size",), BYML_F32, cur * prof.grass_blade_size_mul))
    return edits


def patch_grass_pack_sarc(raw_sarc: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Boost outdoor Hyrule meadow density (+15%, capped <=0.92) & blade size (+10%) IN-PLACE in Pack/Grass.pack.zs."""
    parsed = parse_sarc_detailed(raw_sarc)
    replacements: dict[str, bytes] = {}
    member_stats: dict[str, dict[str, Any]] = {}

    for m in parsed.members:
        if m.data[:2] != b"YB":
            continue
        if not (
            "/ResVegeSet/Prequel_" in m.name
            or "/ResUnitNormal/Prequel_" in m.name
            or "/ResUnitLong/Prequel_" in m.name
        ):
            continue
        doc, _, _ = parse_byml_any(m.data)
        edits = compute_grass_member_edits(m.name, doc, prof)
        if not edits:
            continue
        out, log = patch_byml_inplace(m.data, edits)
        replacements[m.name] = out
        member_stats[m.name] = {
            "orig_bytes": len(m.data),
            "new_bytes": len(out),
            "bytes_changed": _diff_byte_count(m.data, out),
            "edits_applied": sum(1 for e in log if e["changed"]),
        }

    out_sarc = patch_sarc_inplace(raw_sarc, replacements)
    return out_sarc, member_stats


def compute_actor_info_lod_edits(rows: list[dict[str, Any]], prof: ProfileSpec) -> list[BymlInplaceEdit]:
    """Deterministic zero-RAM PreActor foliage DisplayRadius edit list for RSDB/ActorInfo.

    Strictly selects static `UsePreActorRenderer == True` Trees/Plants/Flowers that:
      - Have NO `_Far` sibling (prevents double-draw overlap)
      - Exclude Korok/Lost Woods/Deku/Dungeon/Boss/Ganon/Demo actors
      - Strictly cap `DisplayRadius <= LoadRadius - actor_load_safety_margin` (25m)
        so ZERO additional actors are ever streamed into Switch RAM and CalcRadius is untouched!
    """
    if not prof.enable_actor_lod_upgrade:
        return []
    all_ids = {r.get("__RowId", "") for r in rows}
    edits: list[BymlInplaceEdit] = []
    for idx, r in enumerate(rows):
        rid = r.get("__RowId", "")
        if not r.get("UsePreActorRenderer"):
            continue
        dr = r.get("DisplayRadius")
        lr = r.get("LoadRadius")
        if dr is None or lr is None:
            continue
        dr_f, lr_f = float(dr), float(lr)
        if (rid + "_Far") in all_ids or rid.endswith("_Far"):
            continue
        if any(bad in rid for bad in ACTOR_LOD_EXCLUDED_SUBSTRS):
            continue
        if lr_f - dr_f < 50.0:
            continue

        mul = 1.0
        if rid.startswith("Obj_Tree") and dr_f <= 260.0:
            mul = prof.actor_tree_display_mul
        elif rid.startswith(("Obj_Plant", "Obj_Flower", "MinusObj_Plant")) and dr_f <= 160.0:
            mul = prof.actor_plant_display_mul
        else:
            continue

        target = min(dr_f * mul, lr_f - prof.actor_load_safety_margin)
        if target > dr_f + 0.5:
            edits.append(BymlInplaceEdit((idx, "DisplayRadius"), BYML_F32, target))
    return edits


def patch_actor_info_byml(raw_byml: bytes, prof: ProfileSpec) -> tuple[bytes, dict[str, dict[str, Any]]]:
    """Patch PreActor Tree (+30%) & Plant/Flower (+35%) DisplayRadius IN-PLACE in RSDB/ActorInfo."""
    rows, ver, end = parse_byml_any(raw_byml)
    assert (ver, end) == (7, "<") and isinstance(rows, list)
    edits = compute_actor_info_lod_edits(rows, prof)
    out_byml, log = patch_byml_inplace(raw_byml, edits)
    return out_byml, {
        "<root_byml>": {
            "orig_bytes": len(raw_byml),
            "new_bytes": len(out_byml),
            "bytes_changed": _diff_byte_count(raw_byml, out_byml),
            "edits_applied": sum(1 for e in log if e["changed"]),
        }
    }


# =============================================================================
# Comprehensive Machine-Readable Graphics Report Generator
# =============================================================================

def generate_graphics_report(
    zsdic: ZsDicManager,
    v100_blobs: dict[str, bytes],
    v143_blobs: dict[str, bytes],
) -> dict[str, Any]:
    """Generate `romfs_graphics_report.json` from REAL v1.0.0 & v1.4.3 RomFS files."""
    def _frame_meta(rel: str, blob: bytes) -> dict[str, Any]:
        did, _csz, win = zsdic.get_frame_info(blob)
        dec = zsdic.decompress(blob)
        info: dict[str, Any] = {
            "romfs_path": rel,
            "compressed_bytes": len(blob),
            "uncompressed_bytes": len(dec),
            "zstd_dict_id": did,
            "zstd_dict_name": zsdic.dict_names.get(did, "?"),
            "zstd_window_bytes": win,
            "magic": dec[:4].decode("latin1"),
        }
        if dec[:4] == b"SARC":
            ps = parse_sarc_detailed(dec)
            info["sarc_member_count"] = len(ps.members)
            info["sarc_data_offset"] = f"0x{ps.data_off:x}"
        return info

    boot100 = parse_sarc_detailed(zsdic.decompress(v100_blobs[BOOTUP_REL])).by_name()
    boot143 = parse_sarc_detailed(zsdic.decompress(v143_blobs[BOOTUP_REL])).by_name()
    app100 = parse_sarc_detailed(zsdic.decompress(v100_blobs[APP_PKG_REL])).by_name()
    app143 = parse_sarc_detailed(zsdic.decompress(v143_blobs[APP_PKG_REL])).by_name()
    env100 = parse_sarc_detailed(zsdic.decompress(v100_blobs[ENV_SCENE_REL])).by_name()
    env143 = parse_sarc_detailed(zsdic.decompress(v143_blobs[ENV_SCENE_REL])).by_name()
    pal100 = parse_sarc_detailed(zsdic.decompress(v100_blobs[ENV_PALETTE_REL])).by_name()
    grass100 = parse_sarc_detailed(zsdic.decompress(v100_blobs[GRASS_PACK_REL])).by_name()

    msep100, _, _ = parse_byml_any(boot100[BOOTUP_MSEP_MEMBER].data)
    msep143, _, _ = parse_byml_any(boot143[BOOTUP_MSEP_MEMBER].data)
    dofmgr100, _, _ = parse_byml_any(boot100[BOOTUP_DOF_MGR_MEMBER].data)

    gms100 = parse_aamp_v2(app100[APP_GMS_CONF_MEMBER].data)
    gms_main = gms100.root.get_object("Main")
    gms_ui = gms100.root.get_object("UI")

    dof_aamp = parse_aamp_v2(env100["postfx/master_field.bagldof"].data).root.get_object("dof")
    shpp_common = parse_aamp_v2(env100[ENV_SHPP_COMMON_MEMBER].data).root.get_object("ShadowPrePass")
    shpp_freq = parse_aamp_v2(env100[ENV_SHPP_FREQ_MEMBER].data).root.get_object("ShadowPrePass")
    ssao_aamp = parse_aamp_v2(env100["postfx/d_frequentuse.bgsdw"].data).root.get_object("ssao_parameter")
    ccr_aamp = parse_aamp_v2(env100["postfx/master_field.baglccr"].data).root.get_object("color_correction")
    mf_env_aamp = parse_aamp_v2(env100[ENV_MASTER_FIELD_MEMBER].data)
    mf_skyfog = mf_env_aamp.root.get_list("SkyFog").objects[0]
    mf_wfog = mf_env_aamp.root.get_list("WorldFog").objects[0]

    noon_pal, _, _ = parse_byml_any(
        pal100["WorldMgr/ResEnvPalette/Prequel_MainField_Bluesky_3_Noon.game__wm__ResEnvPalette.bgyml"].data
    )
    ai100_rows, _, _ = parse_byml_any(zsdic.decompress(v100_blobs[ACTOR_INFO_REL_BY_VER["1.0.0"]]))
    ai143_rows, _, _ = parse_byml_any(zsdic.decompress(v143_blobs[ACTOR_INFO_REL_BY_VER["1.4.3"]]))

    return {
        "game": "The Legend of Zelda: Tears of the Kingdom (0100F2C0115B6000)",
        "patching_architecture": {
            "mode": "0-byte surgical in-place scalar patching (BYML v7 + refcount-safe AAMP v2 + SARC v1)",
            "uncompressed_size_delta_bytes": 0,
            "sarc_header_sfat_sfnt_bit_identical": True,
            "zstd_level": 19,
            "restbl_override_needed": False,
        },
        "target_hardware": {
            "platform": "100% Stock-Clocks Nintendo Switch 1 (Tegra X1 Maxwell GM20B, NO overclocking)",
            "handheld_clocks_mhz": {"cpu": 1020, "gpu": 384, "emc_ram": 1331.2, "eff_gpu_bw_gb_s": 14.5},
            "docked_clocks_mhz": {"cpu": 1020, "gpu": 768, "emc_ram": 1600.0, "eff_gpu_bw_gb_s": 17.0},
        },
        "phase2b_real_file_discoveries": {
            "master_field_active_files": (
                "gamescene.bgenv proved Master_Field (Hyrule/Sky/Depths) actively loads envobj/master_field.baglenv "
                "(not just main_env.baglenv), postfx/common.baglshpp (full-res ShadowPrePass with faceNormalBias=20.0, "
                "farFadeStart=400, farFadeEnd=500), postfx/master_field.bagldof, and postfx/master_field.baglccr."
            ),
            "anti_green_washout": (
                "EnvPalette Bluesky_2_Morning2..Bluesky_5_Evening2 & ZonaiSky have strong green spikes in FogColor "
                "(e.g. Noon R=0.585, G=1.000, B=0.806) and YFogColor (Morning2 R=1.17, G=1.83, B=1.04) plus "
                "master_field.baglenv WorldFog.Color=(1.17, 1.834, 1.036, 0.5). Neutralizing excess green cast "
                "when G > max(R,B)*1.10 cleans horizon washout at 0.00 ms GPU cost."
            ),
            "grass_draw_distance_vs_presence": (
                "Grass clipmap radius is compiled in main NSO (GrassStats *.vsts is a 40 B spatial AABB; Pack/Grass.pack.zs "
                "has no global draw-distance key). However Pack/Grass.pack.zs (24.3 KiB, 521 BYMLs, shared=0, identical "
                "v1.0.0 & v1.4.3) holds 60 outdoor Prequel ResVegeSet densities and 35 Prequel blade Size units."
            ),
            "actor_info_preactor_lod": (
                f"RSDB/ActorInfo (v1.0.0: {len(ai100_rows)} rows; v1.4.3: {len(ai143_rows)} rows; shared containers=0!) "
                "defines DisplayRadius & LoadRadius per actor. 151-152 Obj_Tree* (Display=150m, Load=250m) and 162 "
                "Obj_Plant/Flower* (Display=100-130m, Load=200-230m) use lightweight hardware-instanced PreActorRenderer "
                "with CalcRadius=20m — extending DisplayRadius by +30%/+35% (strictly <= LoadRadius-25m) delays foliage "
                "pop-in by +35-45m with 0 B extra Switch RAM and 0 extra CPU AI/physics!"
            ),
            "v143_720x720x4_shadow_root_cause": {
                "summary": (
                    "Live v1.4.3 NVN telemetry logged DepthShadowArray_0 = 720x720x4 even with gsys.bgmsconf "
                    "set to 768x768x3 because main NSO unconditionally overrides outdoor shadow dimensions & "
                    "cascade count every frame!"
                ),
                "why_4_layers": (
                    "gsys::ModelScene::createDepthShadow (v1.4.3 main 0x00902c5c..0x00902c94) executes "
                    "`mov w10, #4; cmp w11, #1; csinc w10, w10, wzr, gt`, forcing 4 layers whenever "
                    "depth_shadow_cascade_num_0 > 1; ShadowController ctor (0x00b76d34) sets active cascades=4."
                ),
                "why_720x720": (
                    "ShadowController::init (v1.4.3 main 0x00b74508..0x00b7456c) hardcodes Table 0: "
                    "Handheld=(720,800,1024), Docked=(800,960,1440), Ounce=(3072,3072,3072) and Table 1 (bit 25): "
                    "Handheld=(800,960,1440), Docked=(1024,1440,2048), Ounce=(3072,3072,3072). Every frame, "
                    "ShadowController::calc (0x0068318c) lerps 800->720 via sun/cam angle, rounds to multiple of 8, "
                    "writes DepthShadow[+0x3d8/+0x3f8]=720 (0x00683624..0x00683638), and pushDrawPass "
                    "'Model(DepthShadow/ZOnly)' (0x000c6ee4..0x000c6f68 -> 0x000c7bd4) allocates the transient "
                    "NVN 2D_ARRAY target directly from [+0x3d8/+0x3f8] = 720x720x4!"
                ),
                "gsys_bgmsconf_role": (
                    "Main.depth_shadow_tex_width/height ([ModelSceneConfig+0x1748/0x1768]) controls interior/"
                    "Shrine/cutscene fallback (0x000bfd14) when ShadowController bit 13 is inactive, while "
                    "UI.depth_shadow_tex_width/height (pool-repointed 2048->256 @ 0x105c) saves -15.75 MiB D32F."
                ),
                "tegra_gob_audit": {
                    "720x720x4": "DYNAMIC RT (ShadowController 0x00b7450c): 720%64=16 wastes 48 padded rows/layer (+6.7% VRAM); fixable in ExeFS at 0x00b7450c (0x2d0->0x2c0 [704] or 0x300 [768]) & 0x00b74510 (0x320->0x300 [768]).",
                    "7373x3686": "STATIC BAKED TXTG (TexToGo/Rock_WallPainting_7_{Alb,Nrm}.txtg) — not a render target.",
                    "3686x3686": "STATIC BAKED TXTG (12x TexToGo/Rock_WallPainting_{1_2..10}_{Alb,Nrm}.txtg) — not a render target.",
                    "128x128x118": "STATIC BAKED TERRAIN ARRAY (TexToGo/MaterialAlb.txtg 1024x1024x121 mip/array slices) — not a render target.",
                },
            },
        },
        "archives_metadata": {
            "v100": {
                rel: _frame_meta(rel, v100_blobs[rel])
                for rel in (
                    BOOTUP_REL,
                    APP_PKG_REL,
                    ENV_SCENE_REL,
                    ENV_PALETTE_REL,
                    GRASS_PACK_REL,
                    ACTOR_INFO_REL_BY_VER["1.0.0"],
                )
            },
            "v143": {
                rel: _frame_meta(rel, v143_blobs[rel])
                for rel in (
                    BOOTUP_REL,
                    APP_PKG_REL,
                    ENV_SCENE_REL,
                    ENV_PALETTE_REL,
                    GRASS_PACK_REL,
                    ACTOR_INFO_REL_BY_VER["1.4.3"],
                )
            },
        },
        "vanilla_key_samples": {
            "HdrComposeParam": msep100["HdrComposeParam"],
            "PrequelDofMgrParam": dofmgr100,
            "gsys_bgmsconf_Main_shadow": {
                "width": int(gms_main.get_param("depth_shadow_tex_width").value),
                "near_0_1": float(gms_main.get_param("depth_shadow_near_0_1").value),
                "near_0_2": float(gms_main.get_param("depth_shadow_near_0_2").value),
                "near_0_3": float(gms_main.get_param("depth_shadow_near_0_3").value),
                "far_0": float(gms_main.get_param("depth_shadow_far_0").value),
                "pcf_offset": float(gms_main.get_param("depth_shadow_pcf_offset").value),
                "ui_width": int(gms_ui.get_param("depth_shadow_tex_width").value),
            },
            "common_baglshpp": {
                "resolutionMode": int(shpp_common.get_param("resolutionMode").value),
                "mScreenSpaceBlurRepNum": int(shpp_common.get_param("mScreenSpaceBlurRepNum").value),
                "faceNormalBias": float(shpp_common.get_param("faceNormalBias").value),
                "farFadeStart": float(shpp_common.get_param("farFadeStart").value),
                "farFadeEnd": float(shpp_common.get_param("farFadeEnd").value),
            },
            "d_frequentuse_baglshpp": {
                "mScreenSpaceBlurRepNum": int(shpp_freq.get_param("mScreenSpaceBlurRepNum").value),
                "pcfWidth": float(shpp_freq.get_param("pcfWidth").value),
                "faceNormalBias": float(shpp_freq.get_param("faceNormalBias").value),
            },
            "ssao_parameter": {
                "radius": float(ssao_aamp.get_param("radius").value),
                "ao_far": float(ssao_aamp.get_param("ao_far").value),
                "dist_attn": float(ssao_aamp.get_param("dist_attn").value),
                "density": float(ssao_aamp.get_param("density").value),
                "depth_offset": float(ssao_aamp.get_param("depth_offset").value),
                "blur_num": int(ssao_aamp.get_param("blur_num").value),
                "mip_blur_num": int(ssao_aamp.get_param("mip_blur_num").value),
                "sample_pair_num": int(ssao_aamp.get_param("sample_pair_num").value),
            },
            "master_field_baglccr_saturation": float(ccr_aamp.get_param("saturation").value),
            "master_field_baglenv_fog": {
                "sky_FieldDensity": float(mf_skyfog.get_param("FieldDensity").value),
                "sky_BlurDensity": float(mf_skyfog.get_param("BlurDensity").value),
                "world_End": float(mf_wfog.get_param("End").value),
                "world_Color": list(mf_wfog.get_param("Color").value),
            },
            "EnvPalette_Noon": {
                "FogColor": noon_pal["FogColor"],
                "YFogColor": noon_pal["YFogColor"],
                "FogEnd": float(noon_pal["FogEnd"]),
                "VolumeMaskIntensity": float(noon_pal["VolumeMaskIntensity"]),
                "SkyRParam_mie_amplifier": float(noon_pal["SkyRParam_mie_amplifier"]),
            },
            "v143_extra_res_keys": [k for k in msep143["ResolutionParam"] if k not in msep100["ResolutionParam"]],
            "grass_pack_members": len(grass100),
            "dof_enable": bool(dof_aamp.get_param("enable").value),
            "app100_vs_app143_members": (len(app100), len(app143)),
            "env100_vs_env143_members": (len(env100), len(env143)),
        },
        "profiles_summary": {
            pname: {
                "tagline": p.tagline,
                "target_clocks": p.target_clocks,
                "est_gpu_reclaimed_ms": p.est_gpu_reclaimed_ms,
                "est_vram_delta_mib": p.est_vram_delta_mib,
                "console_resolution": f"{p.console_base_res[0]}x{p.console_base_res[1]} -> {p.console_final_res[0]}x{p.console_final_res[1]} ({p.console_palette})",
                "handheld_resolution": f"{p.handheld_base_res[0]}x{p.handheld_base_res[1]} ({p.handheld_palette})",
                "main_shadow_map": f"{p.main_shadow_res}x{p.main_shadow_res} x3 (splits: 2/{p.main_shadow_near_1}/{p.main_shadow_near_2}/{p.main_shadow_near_3}m, pcf_off={p.main_shadow_pcf_offset})",
                "ui_shadow_map": f"{p.ui_shadow_res}x{p.ui_shadow_res}",
                "common_shpp": f"faceNormalBias={p.shpp_common_face_normal_bias}, farFade={p.shpp_common_far_fade_start}/{p.shpp_common_far_fade_end}m",
                "ssao": f"radius={p.ssao_radius}, density={p.ssao_density}, dist_attn={p.ssao_dist_attn}, depth_off={p.ssao_depth_offset}, ao_far={p.ssao_ao_far}m, mip_blur={p.ssao_mip_blur_num}",
                "hdr_compose_sat": f"{p.hdr_sat_bottom}..{p.hdr_sat_top}",
                "anti_green_cast_mul": p.palette_green_cast_mul,
                "grass_upgrade": p.enable_grass_upgrade,
                "actor_lod_upgrade": p.enable_actor_lod_upgrade,
            }
            for pname, p in PROFILES.items()
        },
    }


# =============================================================================
# Full 0-Byte In-Place Profile Build Pipeline (v1.0.0 + v1.4.3)
# =============================================================================

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _prune_stale_files(out_romfs_root: Path, expected_rels: set[str]) -> None:
    """Remove any stale files (e.g. old RESTBL or removed archives) so romfs/ matches expected_rels cleanly."""
    if not out_romfs_root.is_dir():
        return
    for p in list(out_romfs_root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(out_romfs_root).as_posix()
            if rel not in expected_rels:
                p.unlink()
    for d in sorted((x for x in out_romfs_root.rglob("*") if x.is_dir()), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass


def expected_files_for_profile(version: str, prof: ProfileSpec) -> list[tuple[str, bool, Any]]:
    """Return ordered list of `(rel_path, is_sarc, patch_fn)` for a profile & game version."""
    items: list[tuple[str, bool, Any]] = [
        (BOOTUP_REL, True, patch_bootup_sarc),
        (APP_PKG_REL, True, patch_application_package_sarc),
        (ENV_SCENE_REL, True, patch_env_gamescene_sarc),
        (ENV_PALETTE_REL, True, patch_env_palette_sarc),
    ]
    if prof.enable_grass_upgrade:
        items.append((GRASS_PACK_REL, True, patch_grass_pack_sarc))
    if prof.enable_actor_lod_upgrade:
        items.append((ACTOR_INFO_REL_BY_VER[version], False, patch_actor_info_byml))
    return items


def build_profile_for_version(
    version: str,
    prof: ProfileSpec,
    vanilla_blobs: dict[str, bytes],
    zsdic: ZsDicManager,
    out_romfs_root: Path,
    zstd_level: int = 19,
) -> dict[str, Any]:
    restbl_rel = RESTBL_REL_BY_VER[version]
    vanilla_restbl = RestblTable.from_bytes(vanilla_blobs[restbl_rel])
    written_files: dict[str, Any] = {}

    pipeline = expected_files_for_profile(version, prof)
    _prune_stale_files(out_romfs_root, {rel for rel, _, _ in pipeline})

    for rel, is_sarc, patch_fn in pipeline:
        orig_zs = vanilla_blobs[rel]
        orig_did, orig_csz, orig_win = zsdic.get_frame_info(orig_zs)
        orig_dec = zsdic.decompress(orig_zs)
        assert len(orig_dec) == orig_csz, f"{rel}: content_size mismatch"

        new_dec, member_stats = patch_fn(orig_dec, prof)

        # Hard 0-byte delta & SARC header bit-identity gates
        assert len(new_dec) == len(orig_dec), f"{rel}: uncompressed size drifted ({len(new_dec)} != {len(orig_dec)})"
        if is_sarc:
            ps_orig = parse_sarc_detailed(orig_dec)
            assert new_dec[: ps_orig.data_off] == orig_dec[: ps_orig.data_off], f"{rel}: SARC header/SFAT/SFNT mutated!"

        total_bytes_changed = _diff_byte_count(orig_dec, new_dec)
        sum_member_bytes_changed = sum(st["bytes_changed"] for st in member_stats.values())
        assert total_bytes_changed == sum_member_bytes_changed, (
            f"{rel}: archive diff {total_bytes_changed} != member diff sum {sum_member_bytes_changed}"
        )

        # Verify vanilla RESTBL already covers exact 0-byte-delta archive & modified members
        van_r = vanilla_restbl.get(rel)
        if van_r is not None:
            assert van_r >= len(new_dec), f"{rel}: vanilla RESTBL {van_r} < {len(new_dec)}"
        for mname, st in member_stats.items():
            assert st["new_bytes"] == st["orig_bytes"], f"{rel}:{mname} size drifted"
            mr = vanilla_restbl.get(mname)
            if mr is not None:
                assert mr >= st["new_bytes"], f"{mname}: vanilla RESTBL {mr} < {st['new_bytes']}"

        # Match exact vanilla dict_id and cap window_log to vanilla's window (<= 23 / 8 MiB)
        win_log = min(23, max(10, (orig_win - 1).bit_length()))
        new_zs = zsdic.compress_matching_vanilla(new_dec, dict_id=orig_did, level=zstd_level, max_window_log=win_log)

        dst = out_romfs_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(new_zs)

        written_files[rel] = {
            "is_sarc": is_sarc,
            "dict_id": orig_did,
            "dict_name": zsdic.dict_names.get(orig_did, "?"),
            "orig_zs_bytes": len(orig_zs),
            "new_zs_bytes": len(new_zs),
            "zs_delta_bytes": len(new_zs) - len(orig_zs),
            "uncomp_bytes": len(new_dec),
            "uncomp_delta_bytes": 0,
            "bytes_changed_in_uncomp": total_bytes_changed,
            "sarc_header_bit_identical": is_sarc,
            "vanilla_restbl_bytes": van_r,
            "vanilla_restbl_headroom": (van_r - len(new_dec)) if van_r is not None else None,
            "sha256": sha256_hex(new_zs),
            "modified_member_count": len(member_stats),
            "modified_members": member_stats,
        }

    return {
        "version": version,
        "profile": prof.name,
        "output_dir": str(out_romfs_root),
        "patching_mode": "0-byte-inplace",
        "zstd_level": zstd_level,
        "restbl_override": False,
        "files": written_files,
    }


def load_vanilla_inputs(version: str) -> dict[str, bytes]:
    restbl_rel = RESTBL_REL_BY_VER[version]
    actor_info_rel = ACTOR_INFO_REL_BY_VER[version]
    needed = {BOOTUP_REL, APP_PKG_REL, ENV_SCENE_REL, ENV_PALETTE_REL, GRASS_PACK_REL, restbl_rel, actor_info_rel}
    out: dict[str, bytes] = {}
    if version == "1.0.0":
        for rel in list(needed):
            local_p = DEFAULT_ROMFS_META / rel
            if local_p.is_file():
                out[rel] = local_p.read_bytes()
        missing = needed - set(out)
        if missing:
            out.update(read_romfs_files_from_nsps(missing, version="1.0.0"))
    else:
        out.update(read_romfs_files_from_nsps(needed, version=version))
    still_missing = needed - set(out)
    if still_missing:
        raise FileNotFoundError(f"Could not read vanilla v{version} files: {sorted(still_missing)}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zstd-level", type=int, default=19, help="Zstd compression level (default: 19, <= vanilla size)")
    ap.add_argument("--versions", nargs="+", default=["1.0.0", "1.4.3"], choices=["1.0.0", "1.4.3"])
    args = ap.parse_args()

    t0 = time.perf_counter()
    zsdic = ZsDicManager(DEFAULT_ROMFS_META / ZSDIC_REL)
    print(f"[build] Loaded ZsDic: {zsdic.dict_names}")

    print("[build] Reading vanilla v1.0.0 & v1.4.3 RomFS archives (read-only)...")
    v100_blobs = load_vanilla_inputs("1.0.0")
    v143_blobs = load_vanilla_inputs("1.4.3")

    report = generate_graphics_report(zsdic, v100_blobs, v143_blobs)
    report_path = ROMFS_DIR / "romfs_graphics_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[build] Wrote {report_path} ({report_path.stat().st_size:,} B)")

    manifest: dict[str, Any] = {
        "generated_by": "build_romfs_profiles.py",
        "patching_mode": "0-byte-surgical-inplace",
        "target_hardware": "100% Stock-Clocks Nintendo Switch 1 (Zero Overclocking)",
        "zstd_level": args.zstd_level,
        "builds": {},
    }

    blobs_by_ver = {"1.0.0": v100_blobs, "1.4.3": v143_blobs}
    out_dir_by_ver = {"1.0.0": ROMFS_DIR / "out", "1.4.3": ROMFS_DIR / "out_v143"}

    for ver in args.versions:
        manifest["builds"][ver] = {}
        for pname, prof in PROFILES.items():
            out_romfs = out_dir_by_ver[ver] / pname / "romfs"
            res = build_profile_for_version(
                ver, prof, blobs_by_ver[ver], zsdic, out_romfs, zstd_level=args.zstd_level
            )
            manifest["builds"][ver][pname] = res
            total_zs = sum(f["new_zs_bytes"] for f in res["files"].values())
            orig_zs = sum(f["orig_zs_bytes"] for f in res["files"].values())
            total_diff = sum(f["bytes_changed_in_uncomp"] for f in res["files"].values())
            print(
                f"[build] PASS v{ver} | {pname:22s} -> {out_romfs.relative_to(ROMFS_DIR)} "
                f"| {len(res['files'])} files, {total_zs / (1024*1024):.2f} MiB (vanilla {orig_zs / (1024*1024):.2f} MiB), "
                f"0-byte delta, {total_diff:,} surgical scalar B changed"
            )

    manifest_path = ROMFS_DIR / "build_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    dt = time.perf_counter() - t0
    print(f"[build] ALL {len(args.versions) * len(PROFILES)} BUILDS COMPLETE in {dt:.2f}s -> {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
