#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Magic "THOK" in little-endian: 'T'=0x54, 'H'=0x48, 'O'=0x4F, 'K'=0x4B */
#define TOTK_HOOK_MAGIC             0x4B4F4854u
#define TOTK_HOOK_ABI_VERSION       2u
#define TOTK_HOOK_VERSION_CODE      0x030000u /* v3.0.0: Unified 3-Preset (No Auto-OC) + 6-Ch Audio Mixer */
#define TOTK_HOOK_VERSION_STR       "v3.0.0"
#define TOTK_HOOK_FRAMETIME_RING_N  120u
#define TOTK_HOOK_GPU_RING_N        60u
#define TOTK_HOOK_GOB_OFFENDERS_N   8u

/* init_flags bitmask (v1 bits 0..7 preserved; v2 adds bits 8..11) */
#define TOTK_INIT_FLAG_INIT_CALLED        (1u << 0)
#define TOTK_INIT_FLAG_SDK_FOUND          (1u << 1)
#define TOTK_INIT_FLAG_MAIN_FOUND         (1u << 2)
#define TOTK_INIT_FLAG_NVN_BOOTSTRAPPED   (1u << 3)
#define TOTK_INIT_FLAG_NVN_DEV_INITED     (1u << 4)
#define TOTK_INIT_FLAG_NVN_PROCS_LOADED   (1u << 5)
#define TOTK_INIT_FLAG_V100_VERIFIED      (1u << 6)
#define TOTK_INIT_FLAG_BSS_FALLBACK       (1u << 7)
#define TOTK_INIT_FLAG_GPU_TIMER_READY    (1u << 8)
#define TOTK_INIT_FLAG_BOOST_HOOKED       (1u << 9)
#define TOTK_INIT_FLAG_STRCMP_ACTIVE      (1u << 10)
#define TOTK_INIT_FLAG_ALIGNED_ALLOC_OK   (1u << 11)
#define TOTK_INIT_FLAG_PERF_MODE_OK       (1u << 12)
#define TOTK_INIT_FLAG_DYNFPS_DETECTED    (1u << 13)
#define TOTK_INIT_FLAG_REFLEX_READY       (1u << 14)
#define TOTK_INIT_FLAG_PERF_CFG_OK        (1u << 15)
#define TOTK_INIT_FLAG_FS_READY           (1u << 16)

/* Official Nintendo Switch PerformanceConfiguration constants (verified v1.0.0 & v1.4.3 sdk) */
#define TOTK_PERF_CFG_ECO_307             0x00020003u
#define TOTK_PERF_CFG_ECO_384             0x00020004u /* 384.0 MHz Handheld Standard Battery (cool, ironclad 30 FPS!) */
#define TOTK_PERF_CFG_BOOST_STANDARD      0x92220008u

/* Unified 3-Preset Graphics Modes (ZERO automatic CPU/GPU overclocking!) */
#define TOTK_PROFILE_PERFORMANCE          0u
#define TOTK_PROFILE_BALANCE              1u
#define TOTK_PROFILE_QUALITY              2u
#define TOTK_PROFILE_COUNT                3u

/* Legacy aliases for host toolkit compatibility */
#define TOTK_PROFILE_QUALITY_30           TOTK_PROFILE_QUALITY
#define TOTK_PROFILE_ECO_30               TOTK_PROFILE_BALANCE
#define TOTK_PROFILE_PERFORMANCE_STOCK    TOTK_PROFILE_PERFORMANCE
#define TOTK_PROFILE_AUTO_OC_60           TOTK_PROFILE_QUALITY

/* Multi-Channel Audio Mixer Categories (OptionType 100..105 in UISystemOptionScreen) */
#define TOTK_AUDIO_CH_MASTER              0u
#define TOTK_AUDIO_CH_MUSIC               1u
#define TOTK_AUDIO_CH_ENV                 2u
#define TOTK_AUDIO_CH_SFX                 3u
#define TOTK_AUDIO_CH_VOICE               4u
#define TOTK_AUDIO_CH_UI                  5u
#define TOTK_AUDIO_CH_COUNT               6u
#define TOTK_AUDIO_INIT_FLAG_READY        (1u << 17)

/* cfg_save_status codes */
#define TOTK_CFG_UNINIT                   0u
#define TOTK_CFG_LOADED_OK                1u
#define TOTK_CFG_DEFAULT_NOFILE           2u
#define TOTK_CFG_DEFAULT_BADCRC           3u
#define TOTK_CFG_SAVED_OK                 4u
#define TOTK_CFG_ERR_NO_FS                5u
#define TOTK_CFG_ERR_IO                   6u

/* reflex_fence_ready status codes */
#define TOTK_REFLEX_UNINIT                0u
#define TOTK_REFLEX_READY                 1u
#define TOTK_REFLEX_NO_PROCS              2u
#define TOTK_REFLEX_INIT_FAIL             3u

/* totk_version_tag values */
#define TOTK_VER_UNKNOWN  0u
#define TOTK_VER_100      100u
#define TOTK_VER_143      143u

/* gpu_timer_pool_status codes */
#define TOTK_GPU_TIMER_UNINIT         0u
#define TOTK_GPU_TIMER_READY          1u
#define TOTK_GPU_TIMER_NO_ALLOC       2u
#define TOTK_GPU_TIMER_ALLOC_FAIL     3u
#define TOTK_GPU_TIMER_POOL_INIT_FAIL 4u
#define TOTK_GPU_TIMER_NO_PROCS       5u

/* 48-byte Tegra GOB misalignment offender descriptor */
typedef struct TotkGobOffender {
    uint32_t width;                  /* +0x00 */
    uint32_t height;                 /* +0x04 */
    uint32_t depth;                  /* +0x08 */
    uint32_t format;                 /* +0x0C: NVNformat */
    uint32_t target;                 /* +0x10: NVNtextureTarget */
    uint32_t count;                  /* +0x14: Occurrences seen */
    uint64_t wasted_bytes_per_tex;   /* +0x18: Padding waste per allocation */
    uint64_t actual_bytes_per_tex;   /* +0x20: NVN storage size per allocation */
    uint64_t total_wasted_bytes;     /* +0x28: Cumulative waste across count */
} TotkGobOffender;

#ifdef __cplusplus
static_assert(sizeof(TotkGobOffender) == 48u, "TotkGobOffender must be 48 bytes");
#endif

/*
 * TotkHookSharedBlock v2.0 — Pinned at subsdk1 RW segment offset 0x0000 (.totk_shared).
 *
 * 100% backwards-compatible with v1 offsets 0x000..0x35F!
 * Total size: exactly 2048 bytes (<= TUSB_MEM_MAX_SIZE = 4096 bytes), readable in
 * ONE 0.1 ms CMD_MEM_PEEK USB transaction.
 */
typedef struct TotkHookSharedBlock {
    /* 0x000..0x05F: Header & Runtime Discovery (96 bytes — v1 compatible) */
    uint32_t magic;                  /* 0x000: TOTK_HOOK_MAGIC (0x4B4F4854 = "THOK") */
    uint32_t abi_version;            /* 0x004: 2 */
    uint32_t struct_size;            /* 0x008: 2048 */
    uint32_t init_flags;             /* 0x00C: TOTK_INIT_FLAG_* bitmask */

    uint64_t self_base_va;           /* 0x010: Runtime VA of subsdk1 .text */
    uint64_t main_base_va;           /* 0x018: Runtime VA of main .text */
    uint64_t sdk_base_va;            /* 0x020: Runtime VA of sdk .text */
    uint64_t shared_block_va;        /* 0x028: Runtime VA of this struct */

    uint32_t nvn_procs_resolved;     /* 0x030: nvnDeviceGetProcAddress calls handled */
    uint32_t nvn_hooks_installed;    /* 0x034: Number of active NVN hook wrappers */
    uint32_t nvn_device_init_count;  /* 0x038: nvnDeviceInitialize calls observed */
    uint32_t totk_version_tag;       /* 0x03C: 100 (v1.0.0), 143 (v1.4.3), 0 (other) */
    uint32_t reflex_mode;            /* 0x040: v2.2 0=OFF, 1=NVNsync Queue-Depth=1 + Post-Present Reflex (auto=1 w/ DYNFPS) */
    uint32_t reserved_hdr[7];        /* 0x044..0x05F */

    /* 0x060..0x09F: Live Hot-Toggle Controls (64 bytes, writable via CMD_MEM_POKE) */
    uint32_t control_seq;               /* 0x060: Host sequence counter */
    uint32_t enable_af16x;              /* 0x064: 0=passthrough, 1=16x, 2=8x, 3=4x AF */
    float    lod_bias_f32;              /* 0x068: Override LOD bias when lod_bias_override!=0 */
    uint32_t lod_bias_override;         /* 0x06C: 0=passthrough, 1=force lod_bias_f32 */
    uint32_t shadow_amort_mode;         /* 0x070: 0=OFF, 1=Staggered(C1@2x,C2/3@4x), 2=Alt, 3=ZeroDiffFar(C0/1@1x,C2@2x,C3@4x) */
    int32_t  present_interval_override; /* 0x074: 0=passthrough, 1=60, 2=30, 3=20, -1=cap<=2 */
    uint32_t prof_enabled;              /* 0x078: 1=collect telemetry/GOB audit, 0=minimal */
    uint32_t triple_buffer_override;    /* 0x07C: 0=passthrough, 3=force 3 swapchain textures */
    uint32_t shadow_min_dim;            /* 0x080: Min square sun DepthShadowArray dim (default 512) */
    uint32_t shadow_max_dim;            /* 0x084: Max square sun DepthShadowArray dim (default 2048) */
    uint32_t gpu_timer_enabled;         /* 0x088: 1=emit NVN GPU hardware timestamps (v2) */
    uint32_t cpu_boost_override;        /* 0x08C: 0=passthrough, 1=force FastLoad, 2=auto on 0-draw loads (v2) */
    uint32_t auto_adaptive_mode;        /* 0x090: 0=OFF/manual, 1=Auto-Stock-Smart, 2=Auto-OC-Dynamic60 (v2) */
    uint32_t terrain_lod_bias_override; /* 0x094: 0=OFF, 1=bias tiled mipmapped terrain/world samplers ONLY (v2) */
    float    terrain_lod_bias_f32;      /* 0x098: Selective terrain LOD bias (default -0.4f, v2) */
    uint32_t hybrid_fps_cap;            /* 0x09C: v2.1 0=OFF, 25..59=PI=1+svcSleepThread cap, >=60=PI=1 unlocked */

    /* 0x0A0..0x17F: Live Frame Telemetry, Tegra GOB Totals & GPU Pass Timers (224 bytes) */
    uint64_t frame_idx;                 /* 0x0A0: Monotonic present counter */
    uint64_t last_present_tick;         /* 0x0A8: CNTPCT_EL0 (19.2 MHz) at last present */

    uint32_t frametime_us;              /* 0x0B0: Last frame CPU-to-Present delta (us) */
    uint32_t frametime_min_us;          /* 0x0B4: Rolling 120-frame min (us) */
    uint32_t frametime_max_us;          /* 0x0B8: Rolling 120-frame max (us) */
    uint32_t frametime_avg_us;          /* 0x0BC: Rolling 120-frame average (us) */

    uint32_t draw_calls;                /* 0x0C0: Last frame hooked NVN draw calls */
    uint32_t rt_switches;               /* 0x0C4: Last frame nvnCommandBufferSetRenderTargets */
    uint32_t clear_depth_calls;         /* 0x0C8: Last frame nvnCommandBufferClearDepthStencil */
    uint32_t report_counter_calls;      /* 0x0CC: Last frame nvnCommandBufferReportCounter */

    uint32_t shadow_cascade_updates[4]; /* 0x0D0..0x0DF: Cumulative directional sun cascade updates */
    uint32_t shadow_cascade_skips[4];   /* 0x0E0..0x0EF: Cumulative directional sun cascade skips */

    uint32_t shadow_passes_last_frame;  /* 0x0F0: Total shadow RT binds last frame (sun + point) */
    uint32_t shadow_skips_last_frame;   /* 0x0F4: Directional sun cascade skips last frame */
    uint32_t shadow_tex_width;          /* 0x0F8: Last shadow array width */
    uint32_t shadow_tex_height;         /* 0x0FC: Last shadow array height */

    uint32_t shadow_tex_layers;         /* 0x100: Last shadow array layers */
    uint32_t active_present_interval;   /* 0x104: Last presentInterval applied to NVNwindow */
    uint32_t swapchain_tex_count;       /* 0x108: Captured nvnWindowBuilderSetTextures count */
    uint32_t shader_programs_bound;     /* 0x10C: Cumulative nvnProgramSetShaders calls */

    uint32_t samplers_created_aniso;    /* 0x110: Cumulative SetMaxAnisotropy calls */
    uint32_t samplers_created_lodbias;  /* 0x114: Cumulative SetLodBias calls */
    uint32_t gob_textures_seen;         /* 0x118: Total NVN textures audited */
    uint32_t gob_misaligned_textures;   /* 0x11C: Textures with non-GOB-aligned dimensions */

    uint64_t gob_wasted_bytes_est;      /* 0x120: Estimated Tegra GOB/block-linear padding waste */
    uint64_t total_tex_bytes;           /* 0x128: Total NVN texture storage bytes seen */

    uint64_t total_mem_pool_bytes;      /* 0x130: Cumulative NVN MemoryPool bytes initialized */
    uint64_t max_mem_pool_bytes;        /* 0x138: Largest single NVN MemoryPool observed */

    uint32_t mem_pools_created;         /* 0x140: Number of nvnMemoryPoolInitialize calls */
    uint32_t ring_write_idx;            /* 0x144: Next write index into frametime_ring_us [0..119] */
    uint32_t tex_size2d_calls;          /* 0x148: nvnTextureBuilderSetSize2D calls */
    uint32_t tex_size3d_calls;          /* 0x14C: nvnTextureBuilderSetSize3D calls */

    uint32_t tex_target_calls;          /* 0x150: nvnTextureBuilderSetTarget calls */
    uint32_t tex_storage_size_calls;    /* 0x154: nvnTextureGetStorageSize calls */

    /* v2.0 Hardware NVN GPU Timers & Separated Sun vs Point Shadow Stats (0x158..0x17F) */
    uint32_t gpu_frame_us;              /* 0x158: Total GPU hardware frame time (us) */
    uint32_t gpu_shadow_us;             /* 0x15C: Shadow pass GPU hardware time (us) */
    uint32_t gpu_world_us;              /* 0x160: Main G-Buffer/world GPU hardware time (us) */
    uint32_t gpu_post_us;               /* 0x164: Post-process GPU hardware time (us) */
    uint32_t gpu_timer_samples;         /* 0x168: Count of retired GPU timestamp frames */
    uint32_t sun_sdw_width;             /* 0x16C: Outdoor directional sun shadow width (layers==3) */
    uint32_t sun_sdw_height;            /* 0x170: Outdoor directional sun shadow height */
    uint32_t sun_sdw_layers;            /* 0x174: Outdoor directional sun shadow layers (3) */
    uint32_t point_sdw_passes_last_frame; /* 0x178: Point/spot shadow binds last frame (layers!=3) */
    uint32_t sun_sdw_passes_last_frame;   /* 0x17C: Directional sun shadow binds last frame (layers==3) */

    /* 0x180..0x35F: Exact 120-Frame CPU-to-Present Ring Buffer (480 bytes — v1 compatible) */
    uint32_t frametime_ring_us[TOTK_HOOK_FRAMETIME_RING_N];

    /* 0x360..0x4FF: v2.0 Top-8 Live Tegra GOB Offender Table (416 bytes) */
    TotkGobOffender gob_offenders[TOTK_HOOK_GOB_OFFENDERS_N]; /* 0x360..0x4DF (384 B) */
    uint32_t gob_offender_count;        /* 0x4E0: Active entries (0..8) */
    uint32_t gob_offender_overflow;     /* 0x4E4: Distinct non-GOB specs beyond top 8 */
    uint32_t reserved_gob[6];           /* 0x4E8..0x4FF */

    /* 0x500..0x57F: v2.0 NEON strcmp & FastLoad CPU Boost Telemetry (128 bytes) */
    uint64_t strcmp_calls;              /* 0x500: Total NEON strcmp calls across all threads */
    uint64_t strncmp_calls;             /* 0x508: Total NEON strncmp calls across all threads */
    uint32_t boost_mode_calls;          /* 0x510: Total nn::oe::SetCpuBoostMode calls */
    uint32_t load_count;                /* 0x514: Total Normal->FastLoad transitions */
    uint32_t in_fast_load;              /* 0x518: 1 while FastLoad (1785 MHz) is active */
    uint32_t last_load_ms;              /* 0x51C: Duration of most recent FastLoad screen (ms) */
    uint32_t total_load_ms;             /* 0x520: Cumulative FastLoad time (ms) */
    uint32_t auto_boost_activations;    /* 0x524: Auto-FastLoad activations (cpu_boost_override==2) */
    uint32_t gpu_timer_pool_status;     /* 0x528: TOTK_GPU_TIMER_* status code */
    uint32_t gpu_frame_min_us;          /* 0x52C: Rolling 60-frame GPU min (us) */
    uint32_t gpu_frame_max_us;          /* 0x530: Rolling 60-frame GPU max (us) */
    uint32_t gpu_frame_avg_us;          /* 0x534: Rolling 60-frame GPU average (us) */
    uint32_t host_cpu_mhz;              /* 0x538: Optional live CPU MHz written by USB host (0=standalone) */
    uint32_t host_gpu_mhz;              /* 0x53C: Optional live GPU MHz written by USB host (0=standalone) */
    uint32_t host_emc_mhz;              /* 0x540: Optional live EMC MHz written by USB host (0=standalone) */
    uint32_t oe_performance_mode;       /* 0x544: nn::oe::GetPerformanceMode() (0=Handheld, 1=Docked, ~0=N/A) */
    uint32_t detected_perf_tier;        /* 0x548: 0=Handheld 384, 1=Charging/Light, 2=Docked 768, 3=OC/Headroom */
    uint32_t adaptive_active_shadow_amort; /* 0x54C: Live effective shadow_amort_mode (manual or governor) */
    int32_t  adaptive_active_present_iv;   /* 0x550: Live effective present_interval_override (manual or governor) */
    uint32_t terrain_samplers_biased;   /* 0x554: Count of tiled mipmapped terrain samplers sharpened */
    uint32_t adaptive_switches;         /* 0x558: Count of Auto-Adaptive governor transitions */
    uint32_t hybrid_sleep_calls;        /* 0x55C: v2.1 Count of frames paced via svcSleepThread (post-present in v2.2) */
    uint32_t hybrid_last_sleep_us;      /* 0x560: v2.1 Last svcSleepThread duration (us, 0 if GPU-bound) */
    uint32_t hybrid_active_cap;         /* 0x564: v2.1 Live effective hybrid FPS cap (0, 30, 60, ...) */
    uint32_t reflex_fence_ready;        /* 0x568: v2.2 TOTK_REFLEX_* status (1=ready) */
    uint32_t reflex_sync_wait_us;       /* 0x56C: v2.2 Last nvnSyncWait(N-1) wait duration (us) */
    uint32_t reflex_work_us;            /* 0x570: v2.2 Last frame work duration wake->post-present+wait (us) */
    uint32_t reflex_timeouts;           /* 0x574: v2.2 Count of 50ms nvnSyncWait timeouts/failures */
    uint32_t reserved_v2[2];            /* 0x578..0x57F */

    /* 0x580..0x66F: v2.0 60-Frame Hardware GPU Frametime Ring Buffer (240 bytes) */
    uint32_t gpu_frame_ring_us[TOTK_HOOK_GPU_RING_N];

    /* 0x670..0x69F: v2.3 Standalone 4-Profile PS5 Engine, Live OC Detector & Save Persistence (48 bytes) */
    uint32_t active_gfx_profile;        /* 0x670: 0=Quality30, 1=Eco30, 2=PerfStock30-60, 3=AutoOC60 */
    uint32_t desired_gfx_profile;       /* 0x674: Writable via CMD_MEM_POKE or in-game UI (0..3) */
    uint32_t measured_cpu_mhz;          /* 0x678: Live CNTPCT_EL0 dependent-chain CPU MHz */
    uint32_t oc_detected;               /* 0x67C: 0=Stock, 1=Real OC/Headroom detected (never during FastLoad!) */
    uint32_t oc_tier;                   /* 0x680: 0=Stock, 1=MidOC, 2=FullOC60 */
    uint32_t active_perf_cfg;           /* 0x684: Official SetPerformanceConfiguration (0x92220008 / 0x00020003) */
    uint32_t cfg_save_status;           /* 0x688: TOTK_CFG_* persistence status */
    uint32_t ui_hook_active;            /* 0x68C: 1 once UISystemOptionScreen callback invoked */
    uint32_t save_mount_ready;          /* 0x690: 1 once nn::fs::MountSaveData("save") succeeded */
    uint32_t cpu_probe_count;           /* 0x694: Count of live CPU MHz micro-benchmarks executed */
    uint32_t drs_force_100;             /* 0x698: v2.5 1=locked native 720p/1080p, 0=Smart-DRS 85-100% */

    /* 0x69C..0x6BB: v2.5.2 Optional Dev-Plugin Auto-OC Handshake & Heartbeat (32 bytes) */
    uint32_t sysmod_oc_cap;             /* 0x69C: Written by totk-usb-agent v2.3 (1=Auto-OC plugin ready, 0=standalone) */
    uint32_t sysmod_oc_status;          /* 0x6A0: 0=Stock, 1=HH-Bat, 2=HH-Chg, 3=Docked, 4=ThermalStepdown */
    uint32_t sysmod_oc_cpu_mhz;         /* 0x6A4: Live Auto-OC CPU MHz (0 when stock) */
    uint32_t sysmod_oc_gpu_mhz;         /* 0x6A8: Live Auto-OC GPU MHz (0 when stock) */
    uint32_t sysmod_oc_emc_mhz;         /* 0x6AC: Live Auto-OC EMC MHz (0 when stock) */
    uint32_t sysmod_soc_temp_c;         /* 0x6B0: Live SoC temp (C) from dev plugin */
    uint32_t sysmod_oc_backend;         /* 0x6B4: 0=None, 1=sys:clk IPC v4, 2=clkrst fallback */
    uint32_t sysmod_heartbeat;          /* 0x6B8: Monotonic 500ms tick from plugin ONLY when clock backend healthy */

    /* 0x6BC..0x6E3: v3.0.0 Multi-Channel Audio Mixer State & Telemetry (40 bytes) */
    uint32_t audio_vol_pct[TOTK_AUDIO_CH_COUNT]; /* 0x6BC..0x6D3: 0..100% per category (Master/Music/Env/SFX/Voice/UI) */
    uint32_t audio_buses_mapped;        /* 0x6D4: Number of live aal SubMix buses mapped */
    uint32_t audio_apply_count;         /* 0x6D8: Number of audio-thread volume sync passes applied */
    uint32_t audio_hook_calls;          /* 0x6DC: Cumulative nn::audio SetSubMix/FinalMix calls intercepted */
    uint32_t audio_mixer_active;        /* 0x6E0: 1 once sdk nn::audio hooks resolved & active */

    /* 0x6E4..0x7FF: Future expansion (284 bytes) */
    uint32_t reserved_v2_tail[71];
} TotkHookSharedBlock;

#ifdef __cplusplus
static_assert(sizeof(TotkHookSharedBlock) == 2048u, "TotkHookSharedBlock v2 must be 2048 bytes");
static_assert(offsetof(TotkHookSharedBlock, reflex_mode) == 0x040u, "reflex_mode offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, control_seq) == 0x060u, "control_seq offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, frame_idx) == 0x0A0u, "frame_idx offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, gob_wasted_bytes_est) == 0x120u, "gob_wasted_bytes_est offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, gpu_frame_us) == 0x158u, "gpu_frame_us offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, frametime_ring_us) == 0x180u, "frametime_ring_us offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, gob_offenders) == 0x360u, "gob_offenders offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, gob_offender_count) == 0x4E0u, "gob_offender_count offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, auto_adaptive_mode) == 0x090u, "auto_adaptive_mode offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, terrain_lod_bias_override) == 0x094u, "terrain_lod_bias_override offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, terrain_lod_bias_f32) == 0x098u, "terrain_lod_bias_f32 offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, hybrid_fps_cap) == 0x09Cu, "hybrid_fps_cap offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, strcmp_calls) == 0x500u, "strcmp_calls offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, host_cpu_mhz) == 0x538u, "host_cpu_mhz offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, detected_perf_tier) == 0x548u, "detected_perf_tier offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, hybrid_sleep_calls) == 0x55Cu, "hybrid_sleep_calls offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, reflex_fence_ready) == 0x568u, "reflex_fence_ready offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, reflex_sync_wait_us) == 0x56Cu, "reflex_sync_wait_us offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, reflex_work_us) == 0x570u, "reflex_work_us offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, reflex_timeouts) == 0x574u, "reflex_timeouts offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, gpu_frame_ring_us) == 0x580u, "gpu_frame_ring_us offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, active_gfx_profile) == 0x670u, "active_gfx_profile offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, desired_gfx_profile) == 0x674u, "desired_gfx_profile offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, measured_cpu_mhz) == 0x678u, "measured_cpu_mhz offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, oc_detected) == 0x67Cu, "oc_detected offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, oc_tier) == 0x680u, "oc_tier offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, active_perf_cfg) == 0x684u, "active_perf_cfg offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, cfg_save_status) == 0x688u, "cfg_save_status offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, ui_hook_active) == 0x68Cu, "ui_hook_active offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, save_mount_ready) == 0x690u, "save_mount_ready offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, cpu_probe_count) == 0x694u, "cpu_probe_count offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, drs_force_100) == 0x698u, "drs_force_100 offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_cap) == 0x69Cu, "sysmod_oc_cap offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_status) == 0x6A0u, "sysmod_oc_status offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_cpu_mhz) == 0x6A4u, "sysmod_oc_cpu_mhz offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_gpu_mhz) == 0x6A8u, "sysmod_oc_gpu_mhz offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_emc_mhz) == 0x6ACu, "sysmod_oc_emc_mhz offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_soc_temp_c) == 0x6B0u, "sysmod_soc_temp_c offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_oc_backend) == 0x6B4u, "sysmod_oc_backend offset mismatch");
static_assert(offsetof(TotkHookSharedBlock, sysmod_heartbeat) == 0x6B8u, "sysmod_heartbeat offset mismatch");
#endif

#ifdef __cplusplus
}
#endif
