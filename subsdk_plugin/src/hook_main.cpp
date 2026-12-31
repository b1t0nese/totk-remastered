#include <stddef.h>
#include <stdint.h>

#include "nvn_types.h"
#include "rtld_discovery.h"
#include "totk_hook_shared.h"
#include "v100_offsets.h"

/* Per-thread cache-line-separated counters updated by src/neon_strcmp.S */
extern "C" uint64_t g_neon_strcmp_slots[4][8];

/*
 * Pinned at offset 0x0000 of subsdk1's RW segment (.totk_shared) so
 * totk-usb-agent can read the entire v2.0 telemetry + GPU timers + Top-8 GOB
 * offenders + 120-frame ring buffer in ONE 0.1 ms CMD_MEM_PEEK (2048 <= 4096 B).
 */
extern "C" {
__attribute__((section(".totk_shared"), aligned(64), visibility("default"), used))
TotkHookSharedBlock g_totk_hook_shared = {
    /* 0x000..0x05F: Header */
    TOTK_HOOK_MAGIC,
    TOTK_HOOK_ABI_VERSION,
    sizeof(TotkHookSharedBlock),
    0u,          /* init_flags */
    0ull,        /* self_base_va */
    0ull,        /* main_base_va */
    0ull,        /* sdk_base_va */
    0ull,        /* shared_block_va */
    0u,          /* nvn_procs_resolved */
    0u,          /* nvn_hooks_installed */
    0u,          /* nvn_device_init_count */
    TOTK_VER_UNKNOWN,
    0u,          /* reflex_mode (0x040: v2.2 0=OFF, 1=NVNsync QD=1 + Post-Present Reflex; auto=1 w/ DYNFPS) */
    {0u, 0u, 0u, 0u, 0u, 0u, 0u},

    /* 0x060..0x09F: Controls (safe passive defaults at boot; live-toggle via CMD_MEM_POKE) */
    0u,          /* control_seq */
    0u,          /* enable_af16x */
    -0.5f,       /* lod_bias_f32 */
    0u,          /* lod_bias_override */
    0u,          /* shadow_amort_mode (0=OFF, 1=Staggered, 2=Alt, 3=ZeroDiffFar) */
    0,           /* present_interval_override */
    1u,          /* prof_enabled */
    0u,          /* triple_buffer_override */
    512u,        /* shadow_min_dim (v2.2: sun DepthShadowArray 512..2048, layers 3 or 4) */
    2048u,       /* shadow_max_dim */
    1u,          /* gpu_timer_enabled (v2: ON by default when prof_enabled != 0) */
    0u,          /* cpu_boost_override (v2: 0=passthrough, 1=force FastLoad, 2=auto 0-draw) */
    0u,          /* auto_adaptive_mode (v2: 0=OFF/manual, 1=Auto-Stock-Smart, 2=Auto-OC-Dynamic60) */
    0u,          /* terrain_lod_bias_override (v2: 0=OFF, 1=tiled mipmapped terrain/world ONLY) */
    -0.4f,       /* terrain_lod_bias_f32 (v2: selective terrain LOD bias) */
    0u,          /* hybrid_fps_cap (v2.1: auto-set to 30 if Dynamic-60FPS-SyncSafe detected, else 0) */

    /* 0x0A0..0x17F: Telemetry */
    0ull, 0ull,
    0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u,
    {0u, 0u, 0u, 0u},
    {0u, 0u, 0u, 0u},
    0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u,
    0ull, 0ull,
    0ull, 0ull,
    0u, 0u, 0u, 0u,
    0u, 0u,
    0u, 0u, 0u, 0u, 0u,
    0u, 0u, 0u, 0u, 0u,

    /* 0x180..0x35F: 120-frame CPU frametime ring buffer */
    {0u},

    /* 0x360..0x4FF: Top-8 Tegra GOB Offender table */
    {
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
        {0u, 0u, 0u, 0u, 0u, 0u, 0ull, 0ull, 0ull},
    },
    0u, 0u,
    {0u, 0u, 0u, 0u, 0u, 0u},

    /* 0x500..0x57F: NEON strcmp, FastLoad & Auto-Adaptive Governor telemetry */
    0ull, 0ull,
    0u, 0u, 0u, 0u, 0u, 0u,
    TOTK_GPU_TIMER_UNINIT,
    0u, 0u, 0u,
    0u, 0u, 0u,          /* host_cpu_mhz, host_gpu_mhz, host_emc_mhz */
    0xFFFFFFFFu,         /* oe_performance_mode (not polled yet) */
    0u,                  /* detected_perf_tier */
    0u,                  /* adaptive_active_shadow_amort */
    0,                   /* adaptive_active_present_iv */
    0u,                  /* terrain_samplers_biased */
    0u,                  /* adaptive_switches */
    0u,                  /* hybrid_sleep_calls */
    0u,                  /* hybrid_last_sleep_us */
    0u,                  /* hybrid_active_cap */
    TOTK_REFLEX_UNINIT,  /* reflex_fence_ready */
    0u,                  /* reflex_sync_wait_us */
    0u,                  /* reflex_work_us */
    0u,                  /* reflex_timeouts */
    {0u, 0u},

    /* 0x580..0x66F: 60-frame GPU frametime ring buffer */
    {0u},

    /* 0x670..0x69F: v3.0.0 Unified 3-Preset Graphics Engine (No Auto-OC) & Save Persistence */
    TOTK_PROFILE_BALANCE,           /* active_gfx_profile (0=Perf, 1=Balance, 2=Quality) */
    TOTK_PROFILE_BALANCE,           /* desired_gfx_profile */
    0u,                             /* measured_cpu_mhz */
    0u,                             /* oc_detected */
    0u,                             /* oc_tier */
    0u,                             /* active_perf_cfg (0 = stock game clock management untouched!) */
    TOTK_CFG_UNINIT,                /* cfg_save_status */
    0u,                             /* ui_hook_active */
    0u,                             /* save_mount_ready */
    0u,                             /* cpu_probe_count */
    0u,                             /* drs_force_100 (0=Smart-DRS for Balance default, 1=Locked 100% for Quality) */

    /* 0x69C..0x6BB: Unused legacy dev-plugin fields (zeroed — NO auto-OC!) */
    0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,

    /* 0x6BC..0x6E3: v3.0.0 Multi-Channel Audio Mixer State & Telemetry */
    {100u, 100u, 100u, 100u, 100u, 100u}, /* audio_vol_pct[6] */
    0u,                             /* audio_buses_mapped */
    0u,                             /* audio_apply_count */
    0u,                             /* audio_hook_calls */
    0u,                             /* audio_mixer_active */

    /* 0x6E4..0x7FF: Future expansion */
    {0u}
};
} /* extern "C" */

namespace {

/* Atomic helper wrappers (zero libc / libstdc++ dependency) */
template <typename T>
inline T atomic_load(const T *p) {
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

template <typename T>
inline void atomic_store(T *p, T v) {
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}

template <typename T>
inline T atomic_add(T *p, T v) {
    return __atomic_fetch_add(p, v, __ATOMIC_RELAXED);
}

template <typename T>
inline T atomic_xchg(T *p, T v) {
    return __atomic_exchange_n(p, v, __ATOMIC_RELAXED);
}

inline float atomic_load_f32(const float *p) {
    const uint32_t bits = __atomic_load_n(reinterpret_cast<const uint32_t *>(p), __ATOMIC_RELAXED);
    return __builtin_bit_cast(float, bits);
}

static bool streq(const char *a, const char *b) {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return false;
        }
        ++a;
        ++b;
    }
    return (*a == '\0' && *b == '\0');
}

/* Discovery state */
uint32_t g_discovery_done = 0u;
DiscoveredModules g_mods{};

/* Dynamically discovered SDK/main helpers */
PFNNVNBOOTSTRAPLOADERPROC                       g_sdk_nvnBootstrapLoader = nullptr;
PFNSETCPUBOOSTMODEPROC                          g_sdk_SetCpuBoostMode = nullptr;
PFNGETPERFORMANCEMODEPROC                       g_sdk_GetPerformanceMode = nullptr;
PFNSETPERFORMANCECONFIGURATIONPROC              g_sdk_SetPerformanceConfiguration = nullptr;
PFNGETDESIREDLANGUAGEPROC                       g_sdk_GetDesiredLanguage = nullptr;
PFNNNFSMOUNTSAVEDATAPROC                        g_sdk_fs_MountSaveData = nullptr;
PFNNNFSUNMOUNTPROC                              g_sdk_fs_Unmount = nullptr;
PFNNNFSGETENTRYTYPEPROC                         g_sdk_fs_GetEntryType = nullptr;
PFNNNFSCREATEFILEPROC                           g_sdk_fs_CreateFile = nullptr;
PFNNNFSOPENFILEPROC                             g_sdk_fs_OpenFile = nullptr;
PFNNNFSREADFILEPROC                             g_sdk_fs_ReadFile = nullptr;
PFNNNFSWRITEFILEPROC                            g_sdk_fs_WriteFile = nullptr;
PFNNNFSFLUSHFILEPROC                            g_sdk_fs_FlushFile = nullptr;
PFNNNFSCLOSEFILEPROC                            g_sdk_fs_CloseFile = nullptr;
PFNNNFSCOMMITPROC                               g_sdk_fs_Commit = nullptr;
PFNNNAUDIOSETFINALMIXVOLPROC                    g_sdk_audio_SetFinalMixVolume = nullptr;
PFNNNAUDIOSETSUBMIXVOLPROC                      g_sdk_audio_SetSubMixVolume = nullptr;
PFNNNAUDIOSETSUBMIXDESTSUBPROC                  g_sdk_audio_SetSubMixDestSub = nullptr;
PFNNNAUDIOSETSUBMIXDESTFINPROC                  g_sdk_audio_SetSubMixDestFin = nullptr;
PFNNNAUDIOREQUESTUPDATEPROC                     g_sdk_audio_RequestUpdate = nullptr;
PFNALIGNEDALLOCPROC                             g_main_aligned_alloc = nullptr;

/* Real NVN function pointers populated via sdk::nvnBootstrapLoader & nvnDeviceGetProcAddress */
NVNdevice                                      *g_nvn_device = nullptr;
PFNNVNDEVICEINITIALIZEPROC                      g_real_nvnDeviceInitialize = nullptr;
PFNNVNDEVICEGETPROCADDRESSPROC                  g_real_nvnDeviceGetProcAddress = nullptr;
PFNNVNDEVICEGETTIMESTAMPINNANOSECONDSPROC       g_real_nvnDeviceGetTimestampInNanoseconds = nullptr;

PFNNVNQUEUEPRESENTTEXTUREPROC                   g_real_nvnQueuePresentTexture = nullptr;
PFNNVNCOMMANDBUFFERBEGINRECORDINGPROC           g_real_nvnCommandBufferBeginRecording = nullptr;
PFNNVNCOMMANDBUFFERENDRECORDINGPROC             g_real_nvnCommandBufferEndRecording = nullptr;
PFNNVNCOMMANDBUFFERSETRENDERTARGETSPROC         g_real_nvnCommandBufferSetRenderTargets = nullptr;
PFNNVNCOMMANDBUFFERCLEARDEPTHSTENCILPROC        g_real_nvnCommandBufferClearDepthStencil = nullptr;
PFNNVNCOMMANDBUFFERSETSCISSORPROC               g_real_nvnCommandBufferSetScissor = nullptr;
PFNNVNCOMMANDBUFFERDRAWELEMENTSPROC             g_real_nvnCommandBufferDrawElements = nullptr;
PFNNVNCOMMANDBUFFERDRAWELEMENTSBASEVERTEXPROC   g_real_nvnCommandBufferDrawElementsBaseVertex = nullptr;
PFNNVNCOMMANDBUFFERDRAWELEMENTSINSTANCEDPROC    g_real_nvnCommandBufferDrawElementsInstanced = nullptr;
PFNNVNCOMMANDBUFFERDRAWARRAYSPROC               g_real_nvnCommandBufferDrawArrays = nullptr;
PFNNVNCOMMANDBUFFERDRAWARRAYSINSTANCEDPROC      g_real_nvnCommandBufferDrawArraysInstanced = nullptr;
PFNNVNCOMMANDBUFFERREPORTCOUNTERPROC            g_real_nvnCommandBufferReportCounter = nullptr;

PFNNVNTEXTUREBUILDERSETSIZE2DPROC               g_real_nvnTextureBuilderSetSize2D = nullptr;
PFNNVNTEXTUREBUILDERSETSIZE3DPROC               g_real_nvnTextureBuilderSetSize3D = nullptr;
PFNNVNTEXTUREBUILDERSETTARGETPROC               g_real_nvnTextureBuilderSetTarget = nullptr;
PFNNVNTEXTUREINITIALIZEPROC                     g_real_nvnTextureInitialize = nullptr;
PFNNVNTEXTUREGETSTORAGESIZEPROC                 g_real_nvnTextureGetStorageSize = nullptr;
PFNNVNTEXTUREGETWIDTHPROC                       g_real_nvnTextureGetWidth = nullptr;
PFNNVNTEXTUREGETHEIGHTPROC                      g_real_nvnTextureGetHeight = nullptr;
PFNNVNTEXTUREGETDEPTHPROC                       g_real_nvnTextureGetDepth = nullptr;
PFNNVNTEXTUREGETLEVELSPROC                      g_real_nvnTextureGetLevels = nullptr;
PFNNVNTEXTUREGETFORMATPROC                      g_real_nvnTextureGetFormat = nullptr;
PFNNVNTEXTUREGETTARGETPROC                      g_real_nvnTextureGetTarget = nullptr;
PFNNVNTEXTUREVIEWGETLAYERSPROC                  g_real_nvnTextureViewGetLayers = nullptr;

PFNNVNSAMPLERBUILDERSETMAXANISOTROPYPROC        g_real_nvnSamplerBuilderSetMaxAnisotropy = nullptr;
PFNNVNSAMPLERBUILDERSETLODBIASPROC              g_real_nvnSamplerBuilderSetLodBias = nullptr;
PFNNVNSAMPLERBUILDERGETMINMAGFILTERPROC         g_real_nvnSamplerBuilderGetMinMagFilter = nullptr;
PFNNVNSAMPLERBUILDERGETWRAPMODEPROC             g_real_nvnSamplerBuilderGetWrapMode = nullptr;
PFNNVNSAMPLERBUILDERGETLODCLAMPPROC             g_real_nvnSamplerBuilderGetLodClamp = nullptr;

PFNNVNWINDOWSETPRESENTINTERVALPROC              g_real_nvnWindowSetPresentInterval = nullptr;
PFNNVNWINDOWBUILDERSETTEXTURESPROC              g_real_nvnWindowBuilderSetTextures = nullptr;

PFNNVNPROGRAMSETSHADERSPROC                     g_real_nvnProgramSetShaders = nullptr;

PFNNVNMEMORYPOOLBUILDERSETDEFAULTSPROC          g_real_nvnMemoryPoolBuilderSetDefaults = nullptr;
PFNNVNMEMORYPOOLBUILDERSETDEVICEPROC            g_real_nvnMemoryPoolBuilderSetDevice = nullptr;
PFNNVNMEMORYPOOLBUILDERSETFLAGSPROC             g_real_nvnMemoryPoolBuilderSetFlags = nullptr;
PFNNVNMEMORYPOOLBUILDERSETSTORAGEPROC           g_real_nvnMemoryPoolBuilderSetStorage = nullptr;
PFNNVNMEMORYPOOLINITIALIZEPROC                  g_real_nvnMemoryPoolInitialize = nullptr;
PFNNVNMEMORYPOOLMAPPROC                         g_real_nvnMemoryPoolMap = nullptr;
PFNNVNMEMORYPOOLGETBUFFERADDRESSPROC            g_real_nvnMemoryPoolGetBufferAddress = nullptr;
PFNNVNMEMORYPOOLGETSIZEPROC                     g_real_nvnMemoryPoolGetSize = nullptr;

PFNNVNSYNCINITIALIZEPROC                        g_real_nvnSyncInitialize = nullptr;
PFNNVNSYNCFINALIZEPROC                          g_real_nvnSyncFinalize = nullptr;
PFNNVNQUEUEFENCESYNCPROC                        g_real_nvnQueueFenceSync = nullptr;
PFNNVNSYNCWAITPROC                              g_real_nvnSyncWait = nullptr;

/* Per-frame accumulators (atomically swapped on nvnQueuePresentTexture) */
uint32_t g_acc_draw_calls         = 0u;
uint32_t g_acc_rt_switches        = 0u;
uint32_t g_acc_clear_depth        = 0u;
uint32_t g_acc_report_counter     = 0u;
uint32_t g_acc_shadow_passes      = 0u;
uint32_t g_acc_sun_sdw_passes     = 0u;
uint32_t g_acc_point_sdw_passes   = 0u;
uint32_t g_acc_shadow_skips       = 0u;

int32_t  g_last_game_present_iv   = 2;
int32_t  g_last_applied_override  = 0;

/* FastLoad CPU boost tracking (passive telemetry only) */
uint64_t g_fast_load_start_tick   = 0ull;
int32_t  g_game_requested_boost   = 0;

/* Auto-Adaptive Clock / Headroom Governor hysteresis state */
uint32_t g_gov_prev_mode          = 0u;
uint32_t g_gov_shadow_amort       = 0u;
int32_t  g_gov_present_iv         = 0;
uint32_t g_gov_hybrid_cap         = 0u;
uint32_t g_gov_headroom_frames    = 0u;
uint32_t g_gov_heavy_gpu_frames   = 0u;
uint32_t g_gov_light_gpu_frames   = 0u;
uint32_t g_gov_oc60_good_frames   = 0u;
uint32_t g_gov_oc60_bad_frames    = 0u;
uint32_t g_gov_oc60_cooldown      = 0u;

/* v2.2 Switch-Reflex Low-Latency NVNsync Queue-Depth=1 Limiter & Post-Present Pacer */
alignas(16) uint8_t g_reflex_sync_obj[2][0x40]; /* Verified sizeof(NVNsync) == 0x40 (v100 0x00e9dc14) */
uint32_t g_reflex_init_state        = 0u;       /* 0=uninit, 1=initing, 2=ready, 3=failed */
uint32_t g_reflex_cur_slot          = 0u;       /* 0 or 1 alternating fence slot */
uint32_t g_reflex_slot_fenced[2]    = {0u, 0u}; /* 1 once slot has a live QueueFenceSync */
uint64_t g_reflex_frame_start_tick  = 0ull;     /* 19.2 MHz tick stamped post-sleep (start of Frame N+1) */

/* v3.0.0 Unified 3-Preset Engine & Save-Safe Persistence State */
uint32_t g_save_mounted             = 0u;
uint32_t g_cfg_load_attempted       = 0u;
uint32_t g_last_applied_profile     = TOTK_PROFILE_BALANCE;
uint32_t g_post_fastload_cooldown   = 0u;
uint32_t g_oc_gpu_good_frames       = 0u;
uint32_t g_oc_gpu_ultra_frames      = 0u;
uint32_t g_oc_gpu_bad_frames        = 0u;
uint32_t g_oc_clear_strikes         = 0u;
volatile bool g_fs_cfg_lock         = false;

/* v2.5 Native In-Game Options Menu & Live Per-Profile DRS Flag (v1.0.0 & v1.4.3 parity) */
struct OptionUiOffsets {
    uint64_t bss_hook_ptr_off;      /* 0x04665FD0 (v1.0.0) | 0x03ADEFD0 (v1.4.3) */
    uint64_t bss_drs_flag_off;      /* 0x04665FD8 (v1.0.0) | 0x03ADEFD8 (v1.4.3) */
    uint64_t fn_set_text_pane;      /* 0x00B90810 (v1.0.0) | 0x00BA1730 (v1.4.3) */
    uint64_t fn_arrow_play_anim;    /* 0x01A861F8 (v1.0.0) | 0x021071E8 (v1.4.3) */
    uint64_t fn_arrow_set_disabled; /* 0x01A85D64 (v1.0.0) | 0x021071FC (v1.4.3) */
    uint32_t btn_opt_type_off;      /* 0x40       (v1.0.0) | 0x48       (v1.4.3) */
    uint32_t btn_choice_idx_off;    /* 0x44       (v1.0.0) | 0x4C       (v1.4.3) */
    uint32_t btn_sub_id_off;        /* 0x48       (v1.0.0) | 0x50       (v1.4.3) */
    uint32_t btn_gd_hash_off;       /* 0x4C       (v1.0.0) | 0x54       (v1.4.3) */
    bool     has_decide_anim;       /* false      (v1.0.0) | true       (v1.4.3) */
    bool     valid;
};

OptionUiOffsets g_opt_ui{};
int32_t  g_opt_orig_visible_count   = -1;
void    *g_cached_opt_screen        = nullptr;
void    *g_cached_opt_btn           = nullptr;

/* v3.0.0 Native In-Game Options Menu: 1 Graphics Preset Row (3 choices) + 6 Audio Volume Rows (0..100%) */
static constexpr uint32_t kCustomOptGfx      = totk_v143::kCustomOptionType;       /* 99 */
static constexpr uint32_t kCustomOptVolBase  = totk_v143::kCustomOptionType + 1u;  /* 100..105 */
static constexpr uint32_t kCustomRowCount    = 1u + TOTK_AUDIO_CH_COUNT;           /* 7 custom rows */
static constexpr uint32_t kVolStepsCount     = 11u;                                /* 0%, 10%, ..., 100% */

static const uint32_t kGfxChoices_Unified[TOTK_PROFILE_COUNT] = { 0u, 1u, 2u };
static const uint32_t kVolChoices_Steps[kVolStepsCount]       = { 0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u };

static const TotkOptionSetEntry g_custom_option_entries[kCustomRowCount] = {
    { kCustomOptGfx,          1u, 0u, 0u, TOTK_PROFILE_COUNT, 0u, kGfxChoices_Unified, 0u, 0u },
    { kCustomOptVolBase + 0u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
    { kCustomOptVolBase + 1u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
    { kCustomOptVolBase + 2u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
    { kCustomOptVolBase + 3u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
    { kCustomOptVolBase + 4u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
    { kCustomOptVolBase + 5u, 1u, 0u, 0u, kVolStepsCount,     0u, kVolChoices_Steps,   0u, 0u },
};

extern const TotkOptionHookTable g_option_hook_table;

/* v1 legacy config (16 B) kept for graceful upgrade to v2 (40 B) */
struct TotkRemasterCfgV1 {
    uint32_t magic;      /* 0x4D524B54 = "TKRM" */
    uint32_t version;    /* 1 */
    uint32_t profile_id; /* 0..3 */
    uint32_t crc32;
};

struct TotkRemasterCfg {
    uint32_t magic;                              /* 0x4D524B54 = "TKRM" */
    uint32_t version;                            /* 2 */
    uint32_t profile_id;                         /* 0=Perf, 1=Balance, 2=Quality */
    uint32_t vol_pct[TOTK_AUDIO_CH_COUNT];       /* 0..100 per channel */
    uint32_t crc32;                              /* IEEE CRC32 over first 36 bytes */
};
static_assert(sizeof(TotkRemasterCfg) == 40u, "TotkRemasterCfg v2 must be 40 bytes");
constexpr uint32_t kRemasterCfgMagic = 0x4D524B54u; /* 'T','K','R','M' */
constexpr uint32_t kRemasterCfgVer   = 2u;
constexpr const char kRemasterCfgPath[]   = "save:/totk_remaster.cfg";
constexpr const char kRemasterSaveMount[] = "save";

/* ==================== v3.0.0 TOPOLOGY-AWARE LIVE AUDIO MIXER ==================== */
constexpr uint32_t kAudioMaxSubMixes = 64u;

struct AudioSubMixTrack {
    void    *submix_ptr;      /* nn::audio::SubMixType* */
    void    *parent_ptr;      /* Parent SubMixType* (nullptr if FinalMix or unknown) */
    float    game_vol;        /* Last raw volume set by ToTK (default 1.0f) */
    uint8_t  category;        /* TOTK_AUDIO_CH_* (1..5), or 0xFF if unclassified/root */
    uint8_t  parent_is_final; /* 1 if routes directly to FinalMix */
    uint8_t  used;
    uint8_t  _pad;
};

AudioSubMixTrack g_audio_tracks[kAudioMaxSubMixes]{};
void            *g_audio_final_mix_ptr  = nullptr;
float            g_audio_final_game_vol = 1.0f;
uint32_t         g_audio_dirty          = 1u;
uint32_t         g_audio_bus_scan_tick  = 0u;
volatile bool    g_audio_lock           = false;

/* Bounded spinlock for Top-8 Tegra GOB Offender table */
volatile bool g_gob_table_lock    = false;

/* ==================== NVN HARDWARE GPU PASS TIMER ==================== */
constexpr uint32_t kGpuTimerFrames     = 4u;
constexpr uint32_t kGpuTimerSlotsPerFr = 8u;
constexpr uint32_t kGpuTimerPoolBytes  = 4096u;

enum GpuTsSlot : uint32_t {
    kTsFrameStart  = 0u,
    kTsFrameEnd    = 1u,
    kTsShadowStart = 2u,
    kTsShadowEnd   = 3u,
    kTsWorldStart  = 4u,
    kTsWorldEnd    = 5u,
    kTsPostStart   = 6u,
    kTsPostEnd     = 7u,
};

enum GpuPassKind : uint32_t {
    kPassNone   = 0u,
    kPassShadow = 1u,
    kPassWorld  = 2u,
    kPassPost   = 3u,
};

alignas(16) uint8_t g_gpu_timer_pool_obj[0x100];
uint32_t            g_gpu_timer_init_state = 0u; /* 0=uninit, 1=initing, 2=ready, 3=failed */
NVNcounterData     *g_gpu_timer_cpu_ptr    = nullptr;
NVNbufferAddress    g_gpu_timer_gpu_addr   = 0ull;
uint32_t            g_gpu_write_slot       = 0u;
uint32_t            g_ts_written_mask[kGpuTimerFrames] = {0u, 0u, 0u, 0u};

/* Lock-free 16-slot per-NVNcommandBuffer state (shadow skip + GPU pass tracking) */
constexpr uint32_t kCmdSlotCount = 16u;
struct CmdBufStateSlot {
    uintptr_t cmdbuf_key;
    uint32_t  skipping;
    uint32_t  cascade_idx;
    uint32_t  active_pass;
    uint32_t  had_rt_bind;
};
CmdBufStateSlot g_cmd_slots[kCmdSlotCount];

static inline uint32_t cmdbuf_slot_hash(const NVNcommandBuffer *cb) {
    const uintptr_t p = reinterpret_cast<uintptr_t>(cb);
    return static_cast<uint32_t>(((p >> 6) ^ (p >> 12)) & (kCmdSlotCount - 1u));
}

static CmdBufStateSlot *cmdbuf_find_or_alloc_slot(const NVNcommandBuffer *cb) {
    const uintptr_t key = reinterpret_cast<uintptr_t>(cb);
    const uint32_t base = cmdbuf_slot_hash(cb);
    for (uint32_t i = 0u; i < 4u; ++i) {
        CmdBufStateSlot &s = g_cmd_slots[(base + i) & (kCmdSlotCount - 1u)];
        const uintptr_t cur = atomic_load(&s.cmdbuf_key);
        if (cur == key || cur == 0u) {
            if (cur == 0u) {
                atomic_store(&s.cmdbuf_key, key);
            }
            return &s;
        }
    }
    CmdBufStateSlot &s = g_cmd_slots[base];
    atomic_store(&s.cmdbuf_key, key);
    return &s;
}

static CmdBufStateSlot *cmdbuf_find_slot(const NVNcommandBuffer *cb) {
    const uintptr_t key = reinterpret_cast<uintptr_t>(cb);
    const uint32_t base = cmdbuf_slot_hash(cb);
    for (uint32_t i = 0u; i < 4u; ++i) {
        CmdBufStateSlot &s = g_cmd_slots[(base + i) & (kCmdSlotCount - 1u)];
        if (atomic_load(&s.cmdbuf_key) == key) {
            return &s;
        }
    }
    return nullptr;
}

static void cmdbuf_reset_all(const NVNcommandBuffer *cb) {
    CmdBufStateSlot *s = cmdbuf_find_slot(cb);
    if (s != nullptr) {
        atomic_store(&s->skipping, 0u);
        atomic_store(&s->active_pass, static_cast<uint32_t>(kPassNone));
        atomic_store(&s->had_rt_bind, 0u);
    }
}

static bool cmdbuf_is_skipping(const NVNcommandBuffer *cb) {
    CmdBufStateSlot *s = cmdbuf_find_slot(cb);
    return (s != nullptr) && (atomic_load(&s->skipping) != 0u);
}

static void ensure_discovered() {
    if (__atomic_load_n(&g_discovery_done, __ATOMIC_ACQUIRE) != 0u) {
        return;
    }

    DiscoveredModules local{};
    totk_discover_modules(&local);

    g_mods                            = local;
    g_sdk_nvnBootstrapLoader          = local.sdk_nvn_bootstrap_loader;
    g_sdk_SetCpuBoostMode             = local.sdk_set_cpu_boost_mode;
    g_sdk_GetPerformanceMode          = local.sdk_get_performance_mode;
    g_sdk_SetPerformanceConfiguration = local.sdk_set_performance_configuration;
    g_sdk_GetDesiredLanguage          = local.sdk_get_desired_language;
    g_sdk_fs_MountSaveData            = local.sdk_fs_mount_save_data;
    g_sdk_fs_Unmount                  = local.sdk_fs_unmount;
    g_sdk_fs_GetEntryType             = local.sdk_fs_get_entry_type;
    g_sdk_fs_CreateFile               = local.sdk_fs_create_file;
    g_sdk_fs_OpenFile                 = local.sdk_fs_open_file;
    g_sdk_fs_ReadFile                 = local.sdk_fs_read_file;
    g_sdk_fs_WriteFile                = local.sdk_fs_write_file;
    g_sdk_fs_FlushFile                = local.sdk_fs_flush_file;
    g_sdk_fs_CloseFile                = local.sdk_fs_close_file;
    g_sdk_fs_Commit                   = local.sdk_fs_commit;
    g_sdk_audio_SetFinalMixVolume     = local.sdk_audio_set_final_mix_vol;
    g_sdk_audio_SetSubMixVolume       = local.sdk_audio_set_sub_mix_vol;
    g_sdk_audio_SetSubMixDestSub      = local.sdk_audio_set_sub_mix_dest_sub;
    g_sdk_audio_SetSubMixDestFin      = local.sdk_audio_set_sub_mix_dest_fin;
    g_sdk_audio_RequestUpdate         = local.sdk_audio_request_update;
    g_main_aligned_alloc              = local.main_aligned_alloc;

    g_totk_hook_shared.self_base_va    = local.self_base;
    g_totk_hook_shared.main_base_va    = local.main_base;
    g_totk_hook_shared.sdk_base_va     = local.sdk_base;
    g_totk_hook_shared.shared_block_va = reinterpret_cast<uint64_t>(&g_totk_hook_shared);

    uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    if (local.sdk_base != 0u && local.sdk_nvn_bootstrap_loader != nullptr) {
        flags |= TOTK_INIT_FLAG_SDK_FOUND;
    }
    if (local.main_base != 0u) {
        flags |= TOTK_INIT_FLAG_MAIN_FOUND;
    }
    if (local.v100_signature_ok) {
        flags |= TOTK_INIT_FLAG_V100_VERIFIED;
        g_totk_hook_shared.totk_version_tag = TOTK_VER_100;
        /*
         * Populate verified TotK v1.0.0 UISystemOptionScreen / SelectOptionButton ABI
         * (btn+0x40..+0x4C, NO decide_anim) & publish TotkOptionHookTable to main+0x04665FD0!
         */
        g_opt_ui.bss_hook_ptr_off      = totk_v100::kBssOptionHookTablePtr;
        g_opt_ui.bss_drs_flag_off      = totk_v100::kBssDrsForce100Flag;
        g_opt_ui.fn_set_text_pane      = totk_v100::kFnSetTextPane;
        g_opt_ui.fn_arrow_play_anim    = totk_v100::kFnArrowPlayPressAnim;
        g_opt_ui.fn_arrow_set_disabled = totk_v100::kFnArrowSetDisabled;
        g_opt_ui.btn_opt_type_off      = 0x40u;
        g_opt_ui.btn_choice_idx_off    = 0x44u;
        g_opt_ui.btn_sub_id_off        = 0x48u;
        g_opt_ui.btn_gd_hash_off       = 0x4Cu;
        g_opt_ui.has_decide_anim       = false;
        g_opt_ui.valid                 = true;

        const uint64_t opt_slot_va = local.main_base + g_opt_ui.bss_hook_ptr_off;
        if (totk_is_writable_addr(opt_slot_va)) {
            __atomic_store_n(reinterpret_cast<uint64_t *>(opt_slot_va),
                             reinterpret_cast<uint64_t>(&g_option_hook_table),
                             __ATOMIC_RELEASE);
            atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
        }
        const uint64_t drs_slot_va = local.main_base + g_opt_ui.bss_drs_flag_off;
        if (totk_is_writable_addr(drs_slot_va)) {
            __atomic_store_n(reinterpret_cast<uint32_t *>(drs_slot_va), 0u, __ATOMIC_RELEASE);
        }
    } else if (local.v143_signature_ok) {
        g_totk_hook_shared.totk_version_tag = TOTK_VER_143;
        /*
         * Populate verified TotK v1.4.3 UISystemOptionScreen / SelectOptionButton ABI
         * (decide_anim=+0x40, btn+0x48..+0x54) & publish TotkOptionHookTable to main+0x03ADEFD0!
         */
        g_opt_ui.bss_hook_ptr_off      = totk_v143::kBssOptionHookTablePtr;
        g_opt_ui.bss_drs_flag_off      = totk_v143::kBssDrsForce100Flag;
        g_opt_ui.fn_set_text_pane      = totk_v143::kFnSetTextPane;
        g_opt_ui.fn_arrow_play_anim    = totk_v143::kFnArrowPlayPressAnim;
        g_opt_ui.fn_arrow_set_disabled = totk_v143::kFnArrowSetDisabled;
        g_opt_ui.btn_opt_type_off      = 0x48u;
        g_opt_ui.btn_choice_idx_off    = 0x4Cu;
        g_opt_ui.btn_sub_id_off        = 0x50u;
        g_opt_ui.btn_gd_hash_off       = 0x54u;
        g_opt_ui.has_decide_anim       = true;
        g_opt_ui.valid                 = true;

        const uint64_t opt_slot_va = local.main_base + g_opt_ui.bss_hook_ptr_off;
        if (totk_is_writable_addr(opt_slot_va)) {
            __atomic_store_n(reinterpret_cast<uint64_t *>(opt_slot_va),
                             reinterpret_cast<uint64_t>(&g_option_hook_table),
                             __ATOMIC_RELEASE);
            atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
        }
        const uint64_t drs_slot_va = local.main_base + g_opt_ui.bss_drs_flag_off;
        if (totk_is_writable_addr(drs_slot_va)) {
            __atomic_store_n(reinterpret_cast<uint32_t *>(drs_slot_va), 0u, __ATOMIC_RELEASE);
        }
    }
    if (local.sdk_set_cpu_boost_mode != nullptr) {
        flags |= TOTK_INIT_FLAG_BOOST_HOOKED;
    }
    if (local.main_aligned_alloc != nullptr) {
        flags |= TOTK_INIT_FLAG_ALIGNED_ALLOC_OK;
    }
    if (local.sdk_get_performance_mode != nullptr) {
        flags |= TOTK_INIT_FLAG_PERF_MODE_OK;
    }
    if (local.sdk_set_performance_configuration != nullptr) {
        flags |= TOTK_INIT_FLAG_PERF_CFG_OK;
    }
    if (local.sdk_fs_create_file != nullptr &&
        local.sdk_fs_open_file != nullptr &&
        local.sdk_fs_read_file != nullptr &&
        local.sdk_fs_write_file != nullptr &&
        local.sdk_fs_flush_file != nullptr &&
        local.sdk_fs_close_file != nullptr &&
        local.sdk_fs_commit != nullptr)
    {
        flags |= TOTK_INIT_FLAG_FS_READY;
    }
    if (local.sdk_audio_set_final_mix_vol != nullptr &&
        local.sdk_audio_set_sub_mix_vol != nullptr &&
        local.sdk_audio_request_update != nullptr)
    {
        flags |= TOTK_AUDIO_INIT_FLAG_READY;
        atomic_store(&g_totk_hook_shared.audio_mixer_active, 1u);
    }
    if (local.dynfps_patch_detected) {
        /*
         * Dynamic-60FPS-SyncSafe ExeFS wall-clock dTicks patch detected!
         * Engage unlocked Dynamic FPS (up to 60 FPS) + Switch-Reflex (NVNsync QD=1)
         * — zero automatic CPU/GPU overclocking; performance depends purely on hardware!
         */
        flags |= TOTK_INIT_FLAG_DYNFPS_DETECTED;
        atomic_store(&g_totk_hook_shared.hybrid_fps_cap, 60u);
        atomic_store(&g_totk_hook_shared.hybrid_active_cap, 60u);
        atomic_store(&g_totk_hook_shared.present_interval_override, 1);
        atomic_store(&g_totk_hook_shared.reflex_mode, 1u);
        atomic_store(&g_totk_hook_shared.enable_af16x, 2u); /* Balance default: 8x AF */
    }
    atomic_store(&g_totk_hook_shared.init_flags, flags);
    __atomic_store_n(&g_discovery_done, 1u, __ATOMIC_RELEASE);
}

/*
 * Lazily initializes ONE 4 KiB CPU-coherent NVN MemoryPool (CPU_UNCACHED | GPU_CACHED = 0x22)
 * backed by HOS Heap memory via main::aligned_alloc(4096, 4096).
 * Safe on HOS 23.6.0 (never passes MemType_CodeMutable .bss to nvmap!).
 */
static bool ensure_gpu_timer_pool() {
    const uint32_t st = __atomic_load_n(&g_gpu_timer_init_state, __ATOMIC_ACQUIRE);
    if (st == 2u) {
        return true;
    }
    if (st == 3u || st == 1u) {
        return false;
    }
    if (g_nvn_device == nullptr ||
        (atomic_load(&g_totk_hook_shared.init_flags) & TOTK_INIT_FLAG_NVN_PROCS_LOADED) == 0u) {
        return false;
    }

    uint32_t expected = 0u;
    if (!__atomic_compare_exchange_n(&g_gpu_timer_init_state, &expected, 1u,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return (__atomic_load_n(&g_gpu_timer_init_state, __ATOMIC_ACQUIRE) == 2u);
    }

    /* Belt-and-suspenders: query any unpopulated GPU timer NVN procs directly from device */
    if (g_real_nvnDeviceGetProcAddress != nullptr) {
        if (g_real_nvnMemoryPoolBuilderSetDefaults == nullptr) {
            g_real_nvnMemoryPoolBuilderSetDefaults = reinterpret_cast<PFNNVNMEMORYPOOLBUILDERSETDEFAULTSPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolBuilderSetDefaults"));
        }
        if (g_real_nvnMemoryPoolBuilderSetDevice == nullptr) {
            g_real_nvnMemoryPoolBuilderSetDevice = reinterpret_cast<PFNNVNMEMORYPOOLBUILDERSETDEVICEPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolBuilderSetDevice"));
        }
        if (g_real_nvnMemoryPoolBuilderSetFlags == nullptr) {
            g_real_nvnMemoryPoolBuilderSetFlags = reinterpret_cast<PFNNVNMEMORYPOOLBUILDERSETFLAGSPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolBuilderSetFlags"));
        }
        if (g_real_nvnMemoryPoolBuilderSetStorage == nullptr) {
            g_real_nvnMemoryPoolBuilderSetStorage = reinterpret_cast<PFNNVNMEMORYPOOLBUILDERSETSTORAGEPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolBuilderSetStorage"));
        }
        if (g_real_nvnMemoryPoolInitialize == nullptr) {
            g_real_nvnMemoryPoolInitialize = reinterpret_cast<PFNNVNMEMORYPOOLINITIALIZEPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolInitialize"));
        }
        if (g_real_nvnMemoryPoolMap == nullptr) {
            g_real_nvnMemoryPoolMap = reinterpret_cast<PFNNVNMEMORYPOOLMAPPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolMap"));
        }
        if (g_real_nvnMemoryPoolGetBufferAddress == nullptr) {
            g_real_nvnMemoryPoolGetBufferAddress = reinterpret_cast<PFNNVNMEMORYPOOLGETBUFFERADDRESSPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnMemoryPoolGetBufferAddress"));
        }
        if (g_real_nvnDeviceGetTimestampInNanoseconds == nullptr) {
            g_real_nvnDeviceGetTimestampInNanoseconds = reinterpret_cast<PFNNVNDEVICEGETTIMESTAMPINNANOSECONDSPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnDeviceGetTimestampInNanoseconds"));
        }
        if (g_real_nvnCommandBufferReportCounter == nullptr) {
            g_real_nvnCommandBufferReportCounter = reinterpret_cast<PFNNVNCOMMANDBUFFERREPORTCOUNTERPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnCommandBufferReportCounter"));
        }
    }

    if (g_real_nvnMemoryPoolBuilderSetDefaults == nullptr ||
        g_real_nvnMemoryPoolBuilderSetDevice == nullptr ||
        g_real_nvnMemoryPoolBuilderSetFlags == nullptr ||
        g_real_nvnMemoryPoolBuilderSetStorage == nullptr ||
        g_real_nvnMemoryPoolInitialize == nullptr ||
        g_real_nvnMemoryPoolGetBufferAddress == nullptr ||
        g_real_nvnDeviceGetTimestampInNanoseconds == nullptr ||
        g_real_nvnCommandBufferReportCounter == nullptr) {
        atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_NO_PROCS);
        __atomic_store_n(&g_gpu_timer_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    if (g_main_aligned_alloc == nullptr) {
        atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_NO_ALLOC);
        __atomic_store_n(&g_gpu_timer_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    void *storage = g_main_aligned_alloc(4096u, kGpuTimerPoolBytes);
    if (storage == nullptr) {
        atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_ALLOC_FAIL);
        __atomic_store_n(&g_gpu_timer_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    /* Zero 4 KiB storage explicitly (no implicit memset call) */
    auto *p64 = static_cast<volatile uint64_t *>(storage);
    for (uint32_t i = 0u; i < (kGpuTimerPoolBytes / 8u); ++i) {
        p64[i] = 0ull;
    }

    alignas(16) uint8_t builder_storage[0x80];
    auto *builder = reinterpret_cast<NVNmemoryPoolBuilder *>(builder_storage);
    auto *pool    = reinterpret_cast<NVNmemoryPool *>(g_gpu_timer_pool_obj);

    g_real_nvnMemoryPoolBuilderSetDefaults(builder);
    g_real_nvnMemoryPoolBuilderSetDevice(builder, g_nvn_device);
    g_real_nvnMemoryPoolBuilderSetFlags(
        builder, NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED | NVN_MEMORY_POOL_FLAGS_GPU_CACHED);
    g_real_nvnMemoryPoolBuilderSetStorage(builder, storage, kGpuTimerPoolBytes);

    if (!g_real_nvnMemoryPoolInitialize(pool, builder)) {
        atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_POOL_INIT_FAIL);
        __atomic_store_n(&g_gpu_timer_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    const NVNbufferAddress gpu_addr = g_real_nvnMemoryPoolGetBufferAddress(pool);
    void *mapped = (g_real_nvnMemoryPoolMap != nullptr) ? g_real_nvnMemoryPoolMap(pool) : storage;
    if (mapped == nullptr) {
        mapped = storage;
    }

    if (gpu_addr == 0ull) {
        atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_POOL_INIT_FAIL);
        __atomic_store_n(&g_gpu_timer_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    g_gpu_timer_cpu_ptr  = static_cast<NVNcounterData *>(mapped);
    g_gpu_timer_gpu_addr = gpu_addr;

    atomic_store(&g_totk_hook_shared.gpu_timer_pool_status, TOTK_GPU_TIMER_READY);
    const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_GPU_TIMER_READY);
    __atomic_store_n(&g_gpu_timer_init_state, 2u, __ATOMIC_RELEASE);
    return true;
}

static inline void emit_gpu_timestamp(NVNcommandBuffer *cmdBuf, GpuTsSlot ts_slot, bool only_once) {
    if (cmdBuf == nullptr || g_gpu_timer_gpu_addr == 0ull || g_real_nvnCommandBufferReportCounter == nullptr) {
        return;
    }
    const uint32_t fslot = atomic_load(&g_gpu_write_slot) & (kGpuTimerFrames - 1u);
    const uint32_t bit = (1u << static_cast<uint32_t>(ts_slot));
    if (only_once) {
        const uint32_t prev = __atomic_fetch_or(&g_ts_written_mask[fslot], bit, __ATOMIC_RELAXED);
        if ((prev & bit) != 0u) {
            return;
        }
    } else {
        __atomic_fetch_or(&g_ts_written_mask[fslot], bit, __ATOMIC_RELAXED);
    }

    const uint64_t offset =
        (static_cast<uint64_t>(fslot) * kGpuTimerSlotsPerFr + static_cast<uint64_t>(ts_slot)) *
        sizeof(NVNcounterData);
    g_real_nvnCommandBufferReportCounter(cmdBuf, NVN_COUNTER_TYPE_TIMESTAMP, g_gpu_timer_gpu_addr + offset);
}

static uint32_t calc_gpu_delta_us(uint32_t rslot, uint32_t mask, GpuTsSlot s_start, GpuTsSlot s_end) {
    const uint32_t need = (1u << static_cast<uint32_t>(s_start)) | (1u << static_cast<uint32_t>(s_end));
    if ((mask & need) != need || g_gpu_timer_cpu_ptr == nullptr ||
        g_real_nvnDeviceGetTimestampInNanoseconds == nullptr || g_nvn_device == nullptr) {
        return 0u;
    }
    const NVNcounterData *base = g_gpu_timer_cpu_ptr + (rslot * kGpuTimerSlotsPerFr);
    const uint64_t ns0 = g_real_nvnDeviceGetTimestampInNanoseconds(g_nvn_device, &base[s_start]);
    const uint64_t ns1 = g_real_nvnDeviceGetTimestampInNanoseconds(g_nvn_device, &base[s_end]);
    if (ns1 <= ns0) {
        return 0u;
    }
    const uint64_t delta_ns = ns1 - ns0;
    /* Reject absurd >500ms stale wrap deltas */
    if (delta_ns > 500000000ull) {
        return 0u;
    }
    return static_cast<uint32_t>(delta_ns / 1000ull);
}

/* ==================== TEGRA GOB FORMAT & TOP-8 OFFENDER AUDIT ==================== */

struct FormatMetric {
    uint32_t bytes_per_unit;
    uint32_t block_w;
    uint32_t block_h;
};

static inline bool is_depth_nvn_format(NVNenum fmt) {
    /* Verified against TotK v1.0.0 main LUT at 0x040e08f0: D16=0x32, D32F=0x34, D24S8=0x35, D32FS8=0x36 */
    return (fmt == 0x32 || fmt == 0x34 || fmt == 0x35 || fmt == 0x36);
}

static FormatMetric get_nvn_format_metric(NVNenum fmt) {
    switch (fmt) {
        case 0x01: case 0x02: case 0x03: case 0x04: case 0x39:
            return {1u, 1u, 1u};
        case 0x05: case 0x06: case 0x07: case 0x08: case 0x09:
        case 0x0d: case 0x0e: case 0x0f: case 0x10:
        case 0x32: case 0x3b: case 0x3c: case 0x95: case 0x98:
            return {2u, 1u, 1u};
        case 0x0a: case 0x0b: case 0x0c:
        case 0x11: case 0x12: case 0x13: case 0x14: case 0x15:
        case 0x25: case 0x26: case 0x27: case 0x28:
        case 0x34: case 0x35: case 0x38:
        case 0x3d: case 0x3e: case 0x3f: case 0x40:
        case 0x9a: case 0x9c:
            return {4u, 1u, 1u};
        case 0x16: case 0x17: case 0x18:
        case 0x29: case 0x2a: case 0x2b: case 0x2c: case 0x2d:
        case 0x36:
            return {8u, 1u, 1u};
        case 0x22: case 0x23: case 0x24:
            return {12u, 1u, 1u};
        case 0x2e: case 0x2f: case 0x30:
            return {16u, 1u, 1u};
        case 0x42: case 0x46: case 0x49: case 0x4a:
            return {8u, 4u, 4u};
        case 0x43: case 0x44: case 0x47: case 0x48:
        case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: case 0x50:
            return {16u, 4u, 4u};
        case 0x79: case 0x87: return {16u, 4u, 4u};
        case 0x7a: case 0x88: return {16u, 5u, 4u};
        case 0x7b: case 0x89: return {16u, 5u, 5u};
        case 0x7c: case 0x8a: return {16u, 6u, 5u};
        case 0x7d: case 0x8b: return {16u, 6u, 6u};
        case 0x7e: case 0x8c: return {16u, 8u, 5u};
        case 0x7f: case 0x8d: return {16u, 8u, 6u};
        case 0x80: case 0x8e: return {16u, 8u, 8u};
        case 0x81: case 0x8f: return {16u, 10u, 5u};
        case 0x82: case 0x90: return {16u, 10u, 6u};
        case 0x83: case 0x91: return {16u, 10u, 8u};
        case 0x84: case 0x92: return {16u, 10u, 10u};
        case 0x85: case 0x93: return {16u, 12u, 10u};
        case 0x86: case 0x94: return {16u, 12u, 12u};
        default:
            return {0u, 1u, 1u};
    }
}

static void record_gob_offender(
    uint32_t w, uint32_t h, uint32_t d, uint32_t fmt, uint32_t target,
    uint64_t waste_bytes, uint64_t actual_bytes)
{
    /* Bounded try-spinlock: never blocks render thread if contended */
    bool locked = false;
    for (uint32_t spin = 0u; spin < 64u; ++spin) {
        if (!__atomic_test_and_set(&g_gob_table_lock, __ATOMIC_ACQUIRE)) {
            locked = true;
            break;
        }
        asm volatile("yield" ::: "memory");
    }
    if (!locked) {
        return;
    }

    uint32_t cnt = g_totk_hook_shared.gob_offender_count;
    if (cnt > TOTK_HOOK_GOB_OFFENDERS_N) {
        cnt = TOTK_HOOK_GOB_OFFENDERS_N;
    }

    /* Update existing matching (w, h, d, fmt, target) entry */
    for (uint32_t i = 0u; i < cnt; ++i) {
        TotkGobOffender &e = g_totk_hook_shared.gob_offenders[i];
        if (e.width == w && e.height == h && e.depth == d && e.format == fmt && e.target == target) {
            e.count += 1u;
            e.wasted_bytes_per_tex = waste_bytes;
            e.actual_bytes_per_tex = actual_bytes;
            e.total_wasted_bytes += waste_bytes;
            __atomic_clear(&g_gob_table_lock, __ATOMIC_RELEASE);
            return;
        }
    }

    if (cnt < TOTK_HOOK_GOB_OFFENDERS_N) {
        TotkGobOffender &e = g_totk_hook_shared.gob_offenders[cnt];
        e.width                = w;
        e.height               = h;
        e.depth                = d;
        e.format               = fmt;
        e.target               = target;
        e.count                = 1u;
        e.wasted_bytes_per_tex = waste_bytes;
        e.actual_bytes_per_tex = actual_bytes;
        e.total_wasted_bytes   = waste_bytes;
        g_totk_hook_shared.gob_offender_count = cnt + 1u;
    } else {
        /* Evict only a rare (count <= 2) lower-waste slot so frequent transient offenders stick */
        uint32_t victim = TOTK_HOOK_GOB_OFFENDERS_N;
        uint64_t min_waste = waste_bytes;
        for (uint32_t i = 0u; i < TOTK_HOOK_GOB_OFFENDERS_N; ++i) {
            const TotkGobOffender &e = g_totk_hook_shared.gob_offenders[i];
            if (e.count <= 2u && e.total_wasted_bytes < min_waste) {
                min_waste = e.total_wasted_bytes;
                victim = i;
            }
        }
        if (victim < TOTK_HOOK_GOB_OFFENDERS_N) {
            TotkGobOffender &e = g_totk_hook_shared.gob_offenders[victim];
            e.width                = w;
            e.height               = h;
            e.depth                = d;
            e.format               = fmt;
            e.target               = target;
            e.count                = 1u;
            e.wasted_bytes_per_tex = waste_bytes;
            e.actual_bytes_per_tex = actual_bytes;
            e.total_wasted_bytes   = waste_bytes;
        }
        g_totk_hook_shared.gob_offender_overflow += 1u;
    }

    __atomic_clear(&g_gob_table_lock, __ATOMIC_RELEASE);
}

static void audit_texture_gob(const NVNtexture *tex) {
    if (tex == nullptr ||
        g_real_nvnTextureGetStorageSize == nullptr ||
        g_real_nvnTextureGetWidth == nullptr ||
        g_real_nvnTextureGetHeight == nullptr ||
        g_real_nvnTextureGetDepth == nullptr ||
        g_real_nvnTextureGetLevels == nullptr ||
        g_real_nvnTextureGetFormat == nullptr ||
        g_real_nvnTextureGetTarget == nullptr) {
        return;
    }

    const uint64_t actual = static_cast<uint64_t>(g_real_nvnTextureGetStorageSize(tex));
    if (actual == 0u) {
        return;
    }

    atomic_add(&g_totk_hook_shared.gob_textures_seen, 1u);
    atomic_add(&g_totk_hook_shared.total_tex_bytes, actual);

    const int iw = g_real_nvnTextureGetWidth(tex);
    const int ih = g_real_nvnTextureGetHeight(tex);
    const int id = g_real_nvnTextureGetDepth(tex);
    const int il = g_real_nvnTextureGetLevels(tex);
    const NVNenum target = g_real_nvnTextureGetTarget(tex);
    const NVNenum fmt = g_real_nvnTextureGetFormat(tex);

    if (iw <= 0 || ih <= 0) {
        return;
    }

    const FormatMetric m = get_nvn_format_metric(fmt);
    if (m.bytes_per_unit == 0u) {
        return;
    }

    const uint32_t w = static_cast<uint32_t>(iw);
    const uint32_t h = static_cast<uint32_t>(ih);
    const uint32_t raw_d = (id > 0) ? static_cast<uint32_t>(id) : 1u;
    uint32_t layers = raw_d;
    uint32_t depth3d = 1u;
    if (target == NVN_TEXTURE_TARGET_3D) {
        depth3d = raw_d;
        layers = 1u;
    } else if (target == NVN_TEXTURE_TARGET_CUBEMAP) {
        layers = 6u;
    } else if (target == NVN_TEXTURE_TARGET_CUBEMAP_ARRAY) {
        layers = raw_d * 6u;
    }

    const uint32_t levels = (il > 0 && il <= 16) ? static_cast<uint32_t>(il) : 1u;

    /* Check Tegra X1 64-byte x 8-row GOB alignment on base mip */
    const uint32_t row_units = (w + m.block_w - 1u) / m.block_w;
    const uint32_t col_units = (h + m.block_h - 1u) / m.block_h;
    const uint32_t row_bytes = row_units * m.bytes_per_unit;
    const bool gob_misaligned = ((row_bytes & 63u) != 0u) || ((col_units & 7u) != 0u);
    if (gob_misaligned) {
        atomic_add(&g_totk_hook_shared.gob_misaligned_textures, 1u);
    }

    /* Compute ideal tightly packed mip chain size across all layers */
    uint64_t ideal_per_layer = 0u;
    uint32_t mw = w;
    uint32_t mh = h;
    uint32_t md = depth3d;
    for (uint32_t lvl = 0u; lvl < levels; ++lvl) {
        const uint64_t bw = (mw + m.block_w - 1u) / m.block_w;
        const uint64_t bh = (mh + m.block_h - 1u) / m.block_h;
        ideal_per_layer += bw * bh * static_cast<uint64_t>(md) * static_cast<uint64_t>(m.bytes_per_unit);
        if (mw > 1u) mw >>= 1;
        if (mh > 1u) mh >>= 1;
        if (md > 1u) md >>= 1;
    }

    const uint64_t ideal_total = ideal_per_layer * static_cast<uint64_t>(layers);
    if (actual > ideal_total) {
        const uint64_t waste = actual - ideal_total;
        atomic_add(&g_totk_hook_shared.gob_wasted_bytes_est, waste);
        if (gob_misaligned) {
            record_gob_offender(w, h, raw_d, static_cast<uint32_t>(fmt),
                                static_cast<uint32_t>(target), waste, actual);
        }
    }
}

static int32_t compute_effective_interval(int32_t requested, int32_t ov) {
    if (ov >= 1 && ov <= 5) {
        return ov;
    }
    if (ov == -1) {
        return (requested > 2) ? 2 : requested;
    }
    return requested;
}

static uint32_t get_effective_shadow_amort() {
    if (atomic_load(&g_totk_hook_shared.auto_adaptive_mode) != 0u) {
        return atomic_load(&g_totk_hook_shared.adaptive_active_shadow_amort);
    }
    return atomic_load(&g_totk_hook_shared.shadow_amort_mode);
}

static bool is_hybrid_adaptive_eligible() {
    if ((atomic_load(&g_totk_hook_shared.init_flags) & TOTK_INIT_FLAG_DYNFPS_DETECTED) != 0u) {
        return true;
    }
    return (atomic_load(&g_totk_hook_shared.hybrid_fps_cap) > 0u);
}

static uint32_t get_effective_hybrid_fps_cap() {
    if (atomic_load(&g_totk_hook_shared.auto_adaptive_mode) == 2u && is_hybrid_adaptive_eligible()) {
        const uint32_t gov_cap = atomic_load(&g_gov_hybrid_cap);
        if (gov_cap > 0u) {
            return gov_cap;
        }
    }
    return atomic_load(&g_totk_hook_shared.hybrid_fps_cap);
}

static int32_t get_effective_present_iv_override() {
    /* Any active hybrid FPS cap (25..59 paced OR >=60 unlocked) requires PresentInterval = 1 */
    if (get_effective_hybrid_fps_cap() > 0u) {
        return 1;
    }
    if (atomic_load(&g_totk_hook_shared.auto_adaptive_mode) != 0u) {
        return atomic_load(&g_totk_hook_shared.adaptive_active_present_iv);
    }
    return atomic_load(&g_totk_hook_shared.present_interval_override);
}

static void apply_present_interval_override(NVNwindow *window, int32_t ov) {
    if (ov != g_last_applied_override && window != nullptr && g_real_nvnWindowSetPresentInterval != nullptr) {
        const int32_t target_iv = compute_effective_interval(g_last_game_present_iv, ov);
        g_real_nvnWindowSetPresentInterval(window, target_iv);
        atomic_store(&g_totk_hook_shared.active_present_interval, static_cast<uint32_t>(target_iv));
        g_last_applied_override = ov;
    }
}

/*
 * Lazily initializes 2 alternating NVNsync fence objects (g_reflex_sync_obj[2][0x40])
 * for Switch-Reflex Queue-Depth=1 latency limiting. Zero heap allocation, zero W^X.
 */
static bool ensure_reflex_syncs() {
    const uint32_t st = __atomic_load_n(&g_reflex_init_state, __ATOMIC_ACQUIRE);
    if (st == 2u) {
        return true;
    }
    if (st == 3u || st == 1u) {
        return false;
    }
    if (g_nvn_device == nullptr ||
        (atomic_load(&g_totk_hook_shared.init_flags) & TOTK_INIT_FLAG_NVN_PROCS_LOADED) == 0u) {
        return false;
    }

    uint32_t expected = 0u;
    if (!__atomic_compare_exchange_n(&g_reflex_init_state, &expected, 1u,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        return (__atomic_load_n(&g_reflex_init_state, __ATOMIC_ACQUIRE) == 2u);
    }

    /* Belt-and-suspenders lookup via nvnDeviceGetProcAddress if not cached yet */
    if (g_real_nvnDeviceGetProcAddress != nullptr) {
        if (g_real_nvnSyncInitialize == nullptr) {
            g_real_nvnSyncInitialize = reinterpret_cast<PFNNVNSYNCINITIALIZEPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnSyncInitialize"));
        }
        if (g_real_nvnSyncFinalize == nullptr) {
            g_real_nvnSyncFinalize = reinterpret_cast<PFNNVNSYNCFINALIZEPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnSyncFinalize"));
        }
        if (g_real_nvnQueueFenceSync == nullptr) {
            g_real_nvnQueueFenceSync = reinterpret_cast<PFNNVNQUEUEFENCESYNCPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnQueueFenceSync"));
        }
        if (g_real_nvnSyncWait == nullptr) {
            g_real_nvnSyncWait = reinterpret_cast<PFNNVNSYNCWAITPROC>(
                g_real_nvnDeviceGetProcAddress(g_nvn_device, "nvnSyncWait"));
        }
    }

    if (g_real_nvnSyncInitialize == nullptr ||
        g_real_nvnQueueFenceSync == nullptr ||
        g_real_nvnSyncWait == nullptr)
    {
        atomic_store(&g_totk_hook_shared.reflex_fence_ready, TOTK_REFLEX_NO_PROCS);
        __atomic_store_n(&g_reflex_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    auto *s0 = reinterpret_cast<NVNsync *>(g_reflex_sync_obj[0]);
    auto *s1 = reinterpret_cast<NVNsync *>(g_reflex_sync_obj[1]);
    if (!g_real_nvnSyncInitialize(s0, g_nvn_device) ||
        !g_real_nvnSyncInitialize(s1, g_nvn_device))
    {
        atomic_store(&g_totk_hook_shared.reflex_fence_ready, TOTK_REFLEX_INIT_FAIL);
        __atomic_store_n(&g_reflex_init_state, 3u, __ATOMIC_RELEASE);
        return false;
    }

    g_reflex_cur_slot = 0u;
    g_reflex_slot_fenced[0] = 0u;
    g_reflex_slot_fenced[1] = 0u;
    atomic_store(&g_totk_hook_shared.reflex_fence_ready, TOTK_REFLEX_READY);
    const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_REFLEX_READY);
    __atomic_store_n(&g_reflex_init_state, 2u, __ATOMIC_RELEASE);
    return true;
}

/*
 * v2.2 Switch-Reflex Post-Present Hybrid Frame Pacer (PresentInterval = 1 + svcSleepThread):
 *   Runs AFTER nvnQueuePresentTexture + nvnSyncWait(N-1) so:
 *     - ZERO sleep ever delays Present (saves 25-31 ms input latency vs pre-present sleep!),
 *     - TotK wakes up right before Frame N+1 reads fresh Joy-Cons and starts CPU simulation!
 *   Target period: (19,200,000 / eff_cap) - 9,600 ticks (0.5 ms VSync landing margin ->
 *   32.833 ms at 30 FPS -> exact 33.333 ms lock when light, 0 ns sleep when heavy -> dynamic 27-29 FPS!).
 *   Hard-clamped <= 33,000,000 ns (33 ms), never sleeps in FastLoad or <10-draw fades.
 */
static void hybrid_pace_after_present(uint32_t draws_this_frame, uint32_t rts_this_frame) {
    const uint32_t eff_cap = get_effective_hybrid_fps_cap();
    atomic_store(&g_totk_hook_shared.hybrid_active_cap, eff_cap);

    const uint64_t now_after = totk_get_system_tick();
    uint64_t work_ticks = 0ull;
    if (g_reflex_frame_start_tick != 0ull && now_after > g_reflex_frame_start_tick) {
        work_ticks = now_after - g_reflex_frame_start_tick;
        const uint64_t work_us64 = (work_ticks * 5ull) / 96ull;
        atomic_store(&g_totk_hook_shared.reflex_work_us,
                     (work_us64 > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<uint32_t>(work_us64));
    } else {
        atomic_store(&g_totk_hook_shared.reflex_work_us, 0u);
    }

    if (eff_cap < 25u || eff_cap >= 60u ||
        atomic_load(&g_totk_hook_shared.in_fast_load) != 0u ||
        (draws_this_frame < 10u && rts_this_frame < 10u) ||
        work_ticks == 0ull)
    {
        atomic_store(&g_totk_hook_shared.hybrid_last_sleep_us, 0u);
        g_reflex_frame_start_tick = now_after;
        return;
    }

    const uint64_t period_ticks = 19200000ull / static_cast<uint64_t>(eff_cap);
    const uint64_t target_ticks = (period_ticks > 9600ull) ? (period_ticks - 9600ull) : 0ull;

    if (work_ticks >= target_ticks) {
        /* Heavy frame (>= 32.833 ms at 30 FPS): 0 ns sleep -> immediate Frame N+1 start! */
        atomic_store(&g_totk_hook_shared.hybrid_last_sleep_us, 0u);
        g_reflex_frame_start_tick = now_after;
        return;
    }

    /* Exact 19.2 MHz ticks -> nanoseconds: (ticks * 1,000,000,000) / 19,200,000 == (ticks * 625) / 12 */
    const uint64_t remain_ticks = target_ticks - work_ticks;
    uint64_t sleep_ns = (remain_ticks * 625ull) / 12ull;
    if (sleep_ns > 33000000ull) {
        sleep_ns = 33000000ull; /* Hard 33 ms clamp: exact 30.00 FPS even on 1 ms menus, never hangs */
    }
    if (sleep_ns > 0ull) {
        totk_svc_sleep_thread(static_cast<int64_t>(sleep_ns));
        atomic_add(&g_totk_hook_shared.hybrid_sleep_calls, 1u);
        atomic_store(&g_totk_hook_shared.hybrid_last_sleep_us, static_cast<uint32_t>(sleep_ns / 1000ull));
    } else {
        atomic_store(&g_totk_hook_shared.hybrid_last_sleep_us, 0u);
    }

    /* Stamp exact wake tick as start of Frame N+1 (input read + CPU sim)! */
    g_reflex_frame_start_tick = totk_get_system_tick();
}

/*
 * Auto-Adaptive Clock / Headroom Governor (v2.0):
 *  - Safely polls nn::oe::GetPerformanceMode() (0=Handheld, 1=Docked) at frame 1 & every 120 frames.
 *  - Continuously detects performance tier 0..3 from PerformanceMode + optional USB host MHz +
 *    live hardware GPU frame time & CPU frametime.
 *  - Mode 0 (OFF): 100% manual passthrough.
 *  - Mode 1 (Auto-Stock-Smart): Anti-20fps cliff (-1, locked 30 FPS) + auto shadow_amort=1 when
 *    gpu_frame_us > 24000 us (hysteresis release < 19000 us for 45 frames).
 *  - Mode 2 (Auto-OC-Dynamic60): Smooth hysteresis-guarded 30<->60 FPS switching (promotes to 60
 *    after 60 consecutive frames < 14500 us; falls back to 30 after 15 frames > 18000 us with
 *    180-frame cooldown) + auto shadow_amort=1 when > 15500 us.
 */
static void update_adaptive_governor(uint64_t frame, NVNwindow *window) {
    /* 1. Safe periodic poll of nn::oe::GetPerformanceMode() (never called in DT_INIT!) */
    if (g_sdk_GetPerformanceMode != nullptr && (frame == 1ull || (frame % 120ull) == 1ull)) {
        const int pm = g_sdk_GetPerformanceMode();
        if (pm == 0 || pm == 1) {
            atomic_store(&g_totk_hook_shared.oe_performance_mode, static_cast<uint32_t>(pm));
        }
    }

    const uint32_t pm       = atomic_load(&g_totk_hook_shared.oe_performance_mode);
    const uint32_t h_cpu    = atomic_load(&g_totk_hook_shared.host_cpu_mhz);
    const uint32_t h_gpu    = atomic_load(&g_totk_hook_shared.host_gpu_mhz);
    const uint32_t gpu_cur  = atomic_load(&g_totk_hook_shared.gpu_frame_us);
    const uint32_t gpu_avg  = atomic_load(&g_totk_hook_shared.gpu_frame_avg_us);
    const uint32_t gpu_us   = (gpu_cur > 0u) ? gpu_cur : gpu_avg;
    const uint32_t ft_cur   = atomic_load(&g_totk_hook_shared.frametime_us);
    const uint32_t ft_avg   = atomic_load(&g_totk_hook_shared.frametime_avg_us);

    /* 2. Detect performance tier (0=Handheld 384, 1=Charging/Light, 2=Docked 768, 3=OC/Headroom) */
    if (gpu_us > 0u && gpu_us < 14000u && ft_avg > 0u && ft_avg < 15000u) {
        if (g_gov_headroom_frames < 600u) {
            ++g_gov_headroom_frames;
        }
    } else {
        g_gov_headroom_frames = 0u;
    }

    const bool is_docked = (pm == 1u);
    const bool host_oc = (h_cpu >= 1581u) &&
                         ((!is_docked && h_gpu >= 768u) || (is_docked && h_gpu >= 921u));
    uint32_t tier = 0u;
    if (host_oc || g_gov_headroom_frames >= 30u) {
        tier = 3u;
    } else if (is_docked || h_gpu >= 614u) {
        tier = 2u;
    } else if (h_gpu >= 460u || (gpu_us > 0u && gpu_us < 18000u)) {
        tier = 1u;
    } else {
        tier = 0u;
    }
    atomic_store(&g_totk_hook_shared.detected_perf_tier, tier);

    /* 3. Execute Auto-Adaptive Governor */
    const uint32_t mode = atomic_load(&g_totk_hook_shared.auto_adaptive_mode);
    const bool hybrid_dyn = is_hybrid_adaptive_eligible();
    if (mode != g_gov_prev_mode) {
        g_gov_heavy_gpu_frames = 0u;
        g_gov_light_gpu_frames = 0u;
        g_gov_oc60_good_frames = 0u;
        g_gov_oc60_bad_frames  = 0u;
        g_gov_oc60_cooldown    = 0u;
        if (mode == 1u) {
            g_gov_present_iv   = hybrid_dyn ? 1 : -1; /* PI=1 if Dynamic Hybrid, else anti-20fps cliff (-1) */
            g_gov_shadow_amort = atomic_load(&g_totk_hook_shared.shadow_amort_mode);
            atomic_store(&g_gov_hybrid_cap, 0u);
        } else if (mode == 2u) {
            if (hybrid_dyn) {
                const uint32_t cur_cap = atomic_load(&g_totk_hook_shared.hybrid_fps_cap);
                atomic_store(&g_gov_hybrid_cap, (cur_cap >= 25u) ? cur_cap : 30u);
                g_gov_present_iv = 1;
            } else {
                /* Non-hybrid fallback: start safely at 30 FPS (2) until 60 frames <14.5 ms confirmed */
                atomic_store(&g_gov_hybrid_cap, 0u);
                g_gov_present_iv = 2;
            }
            g_gov_shadow_amort = atomic_load(&g_totk_hook_shared.shadow_amort_mode);
        } else {
            atomic_store(&g_gov_hybrid_cap, 0u);
        }
        g_gov_prev_mode = mode;
    }

    if (mode == 0u) {
        const uint32_t man_sa = atomic_load(&g_totk_hook_shared.shadow_amort_mode);
        const int32_t  eff_iv = get_effective_present_iv_override();
        atomic_store(&g_totk_hook_shared.adaptive_active_shadow_amort, man_sa);
        atomic_store(&g_totk_hook_shared.adaptive_active_present_iv, eff_iv);
        apply_present_interval_override(window, eff_iv);
        return;
    }

    if (mode == 1u) {
        /* Auto-Stock-Smart: keep PI=1 if Dynamic Hybrid active, else -1 (anti-20fps cliff); v2.5.2 NEVER enables shadow flicker! */
        g_gov_present_iv   = (get_effective_hybrid_fps_cap() > 0u) ? 1 : -1;
        g_gov_shadow_amort = atomic_load(&g_totk_hook_shared.shadow_amort_mode);
    } else if (mode == 2u) {
        /* Auto-OC-Dynamic60: smooth 30<->60 FPS switching with hysteresis + cooldown */
        if (g_gov_oc60_cooldown > 0u) {
            --g_gov_oc60_cooldown;
        }

        if (hybrid_dyn) {
            /* v2.1 Hybrid Dynamic 30 <-> 60 cap via gpu_frame_avg_us (<14ms for 30f -> 60; >16.5ms -> 30) */
            g_gov_present_iv = 1;
            uint32_t cur_gcap = atomic_load(&g_gov_hybrid_cap);
            if (cur_gcap == 0u) {
                cur_gcap = 30u;
                atomic_store(&g_gov_hybrid_cap, cur_gcap);
            }
            const uint32_t gpu_metric = (gpu_avg > 0u) ? gpu_avg : gpu_cur;
            if (cur_gcap < 60u) {
                if (gpu_metric > 0u && gpu_metric < 14000u && g_gov_oc60_cooldown == 0u) {
                    ++g_gov_oc60_good_frames;
                    if (g_gov_oc60_good_frames >= 30u) {
                        atomic_store(&g_gov_hybrid_cap, 60u);
                        atomic_store(&g_totk_hook_shared.hybrid_active_cap, 60u);
                        g_gov_oc60_good_frames = 0u;
                        g_gov_oc60_bad_frames  = 0u;
                        atomic_add(&g_totk_hook_shared.adaptive_switches, 1u);
                    }
                } else {
                    g_gov_oc60_good_frames = 0u;
                }
            } else {
                if (gpu_cur > 16500u || gpu_avg > 16500u) {
                    ++g_gov_oc60_bad_frames;
                    if (g_gov_oc60_bad_frames >= 15u) {
                        atomic_store(&g_gov_hybrid_cap, 30u);
                        atomic_store(&g_totk_hook_shared.hybrid_active_cap, 30u);
                        g_gov_oc60_bad_frames  = 0u;
                        g_gov_oc60_good_frames = 0u;
                        g_gov_oc60_cooldown    = 180u;
                        atomic_add(&g_totk_hook_shared.adaptive_switches, 1u);
                    }
                } else {
                    g_gov_oc60_bad_frames = 0u;
                }
            }
        } else if (g_gov_present_iv != 1) {
            /* Currently at 30 FPS: promote to 60 FPS only after 60 frames of GPU < 14.5 ms */
            const bool gpu_ready = (gpu_us > 0u && gpu_us < 14500u);
            if (gpu_ready && g_gov_oc60_cooldown == 0u) {
                ++g_gov_oc60_good_frames;
                if (g_gov_oc60_good_frames >= 60u) {
                    g_gov_present_iv = 1;
                    g_gov_oc60_good_frames = 0u;
                    g_gov_oc60_bad_frames  = 0u;
                    atomic_add(&g_totk_hook_shared.adaptive_switches, 1u);
                }
            } else {
                g_gov_oc60_good_frames = 0u;
            }
        } else {
            /* Currently at 60 FPS: fall back cleanly to 30 FPS if GPU or CPU > 18 ms for 15 frames */
            if (gpu_us > 18000u || ft_cur > 18000u) {
                ++g_gov_oc60_bad_frames;
                if (g_gov_oc60_bad_frames >= 15u) {
                    g_gov_present_iv = 2;
                    g_gov_oc60_bad_frames  = 0u;
                    g_gov_oc60_good_frames = 0u;
                    g_gov_oc60_cooldown    = 180u;
                    atomic_add(&g_totk_hook_shared.adaptive_switches, 1u);
                }
            } else {
                g_gov_oc60_bad_frames = 0u;
            }
        }

        /* v2.5.2: NEVER silently enable shadow_amort (causes 15 Hz stripe flicker on camera rotation!) */
        g_gov_shadow_amort = atomic_load(&g_totk_hook_shared.shadow_amort_mode);
    }

    atomic_store(&g_totk_hook_shared.adaptive_active_shadow_amort, g_gov_shadow_amort);
    atomic_store(&g_totk_hook_shared.adaptive_active_present_iv, g_gov_present_iv);
    apply_present_interval_override(window, g_gov_present_iv);
}

/* ==================== v2.3 LIVE CPU MHz OC DETECTOR & 4-PROFILE ENGINE ==================== */

static uint32_t remaster_crc32(const void *buf, size_t len) {
    const auto *p = static_cast<const uint8_t *>(buf);
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; ++i) {
        crc ^= static_cast<uint32_t>(p[i]);
        for (uint32_t b = 0u; b < 8u; ++b) {
            const uint32_t mask = static_cast<uint32_t>(-(static_cast<int32_t>(crc & 1u)));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

/*
 * Zero-Sysmodule Live CPU MHz Micro-Benchmark & Hardware OC Detector:
 *   - Runs 3 bursts of 32,768 dependent ARM64 ADD cycles (~95 us total) taking minimum ticks
 *     to filter OS preemption: measured_cpu_mhz = 629146 / min_ticks.
 *   - CRITICAL GUARD: NEVER probes or flags OC during FastLoad (in_fast_load != 0), since
 *     official FastLoad boosts CPU to 1785 MHz while dropping GPU to 76.8 MHz!
 *   - Combines measured_cpu_mhz >= 1400 (or host_cpu_mhz >= 1400) OR sustained 3D GPU headroom
 *     (gpu_frame_avg_us < 16500 for 15 consecutive 3D frames) with hysteresis clear.
 */
static void probe_cpu_mhz_and_oc(
    bool run_cpu_bench, uint32_t draws_this_frame, uint32_t rts_this_frame, bool update_gpu_hyst)
{
    if (atomic_load(&g_totk_hook_shared.in_fast_load) != 0u) {
        g_post_fastload_cooldown = 15u;
        return;
    }

    if (run_cpu_bench) {
        if (g_post_fastload_cooldown > 0u) {
            --g_post_fastload_cooldown;
        } else {
            uint64_t min_ticks = 0xFFFFFFFFFFFFFFFFull;
            for (uint32_t burst = 0u; burst < 3u; ++burst) {
                const uint64_t dt = totk_bench_cpu_chain_ticks();
                if (dt > 0ull && dt < min_ticks) {
                    min_ticks = dt;
                }
            }
            if (min_ticks >= 150ull && min_ticks <= 20000ull) {
                const uint32_t mhz = static_cast<uint32_t>((629146ull + (min_ticks >> 1)) / min_ticks);
                atomic_store(&g_totk_hook_shared.measured_cpu_mhz, mhz);
                atomic_add(&g_totk_hook_shared.cpu_probe_count, 1u);
            }
        }
    } else if (g_post_fastload_cooldown > 0u) {
        --g_post_fastload_cooldown;
    }

    const uint32_t gpu_avg = atomic_load(&g_totk_hook_shared.gpu_frame_avg_us);
    const uint32_t gpu_cur = atomic_load(&g_totk_hook_shared.gpu_frame_us);
    const uint32_t gpu_m   = (gpu_avg > 0u) ? gpu_avg : gpu_cur;
    const uint32_t oe_pm   = atomic_load(&g_totk_hook_shared.oe_performance_mode);
    (void)rts_this_frame;

    if (update_gpu_hyst) {
        /*
         * v2.4.1 Strict Heavy-3D Handheld GPU OC Guard:
         * NEVER let light Title/Options/Map/Shrine/Docked scenes false-positive OC!
         * Require Handheld mode (oe_pm == 0), heavy 3D (draws >= 500), and real GPU time in (5..15.5 ms)
         * for 30 consecutive frames; ANY lighter/slower/docked frame immediately resets counters.
         */
        const bool heavy_hh_3d = (oe_pm == 0u) && (draws_this_frame >= 500u);
        if (heavy_hh_3d && gpu_cur > 5000u && gpu_cur < 15500u) {
            if (g_oc_gpu_good_frames < 600u) {
                ++g_oc_gpu_good_frames;
            }
            if (gpu_m > 5000u && gpu_m < 13500u) {
                if (g_oc_gpu_ultra_frames < 600u) {
                    ++g_oc_gpu_ultra_frames;
                }
            } else {
                g_oc_gpu_ultra_frames = 0u;
            }
            g_oc_gpu_bad_frames = 0u;
        } else {
            g_oc_gpu_good_frames  = 0u;
            g_oc_gpu_ultra_frames = 0u;
            if (gpu_cur >= 15500u && g_oc_gpu_bad_frames < 600u) {
                ++g_oc_gpu_bad_frames;
            }
        }
    }

    const uint32_t mhz   = atomic_load(&g_totk_hook_shared.measured_cpu_mhz);
    const uint32_t h_cpu = atomic_load(&g_totk_hook_shared.host_cpu_mhz);
    const bool cpu_oc    = (mhz >= 1350u) || (h_cpu >= 1350u);
    const bool gpu_oc    = (g_oc_gpu_good_frames >= 30u);

    if (cpu_oc || gpu_oc) {
        g_oc_clear_strikes = 0u;
        /*
         * v2.5.5 Smart Standalone OC Tier Classification (zero false positives on stock 1020 MHz!):
         *   Tier 2 (FullOC — Erista Cable/Dock 1785 MHz & Mariko/OLED 1785..2397 MHz):
         *     CPU >= 1680 MHz OR (cpu_oc && heavy-3D GPU < 13.5 ms for 30f) -> HH locks 100% Native 720p!
         *   Tier 1 (MidOC — Erista Battery safe OC 1581/460/1600 MHz & mild OCs):
         *     CPU 1350..1679 MHz OR heavy-3D Handheld GPU < 15.5 ms for 30f -> crisp Smart-DRS 85-100%!
         */
        const bool full_oc = (mhz >= 1680u) || (h_cpu >= 1680u) || (cpu_oc && g_oc_gpu_ultra_frames >= 30u);
        atomic_store(&g_totk_hook_shared.oc_detected, 1u);
        atomic_store(&g_totk_hook_shared.oc_tier, full_oc ? 2u : 1u);
    } else if (atomic_load(&g_totk_hook_shared.oc_detected) != 0u) {
        if (run_cpu_bench && mhz > 0u && mhz < 1250u && h_cpu < 1350u && g_oc_gpu_good_frames == 0u) {
            ++g_oc_clear_strikes;
            if (g_oc_clear_strikes >= 2u) {
                atomic_store(&g_totk_hook_shared.oc_detected, 0u);
                atomic_store(&g_totk_hook_shared.oc_tier, 0u);
                g_oc_clear_strikes = 0u;
            }
        } else if (g_oc_gpu_bad_frames >= 30u && mhz < 1350u && h_cpu < 1350u) {
            atomic_store(&g_totk_hook_shared.oc_detected, 0u);
            atomic_store(&g_totk_hook_shared.oc_tier, 0u);
            g_oc_clear_strikes = 0u;
        }
    } else {
        atomic_store(&g_totk_hook_shared.oc_tier, 0u);
    }
}

/*
 * 100% Save-Safe Standalone Persistence ("save:/totk_remaster.cfg", 16 B + CRC32):
 *   - ONLY runs when MountSaveData("save") has been observed (g_save_mounted == 1) ->
 *     ZERO possibility of nn::fs ResultMountNameNotFound abort!
 *   - NEVER touches progress.sav, caption.sav, or slot_00..05!
 */
static bool is_readable_mem(uint64_t addr) {
    if (addr < 0x10000ull) {
        return false;
    }
    TotkMemoryInfo info{};
    uint32_t pageinfo = 0u;
    if (totk_svc_query_memory(&info, &pageinfo, addr) != 0u) {
        return false;
    }
    return (info.type != 0u) && ((info.perm & 1u) != 0u) &&
           (addr >= info.addr) && ((addr - info.addr) + 8u <= info.size);
}

static bool load_remaster_cfg(uint32_t *out_profile, uint32_t out_vols[TOTK_AUDIO_CH_COUNT]) {
    if (atomic_load(&g_save_mounted) == 0u ||
        g_sdk_fs_OpenFile == nullptr ||
        g_sdk_fs_ReadFile == nullptr ||
        g_sdk_fs_CloseFile == nullptr)
    {
        atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_ERR_NO_FS);
        return false;
    }

    if (__atomic_test_and_set(&g_fs_cfg_lock, __ATOMIC_ACQUIRE)) {
        return false;
    }

    if (g_sdk_fs_GetEntryType != nullptr) {
        int32_t etype = 0;
        if (g_sdk_fs_GetEntryType(&etype, kRemasterCfgPath) != 0u) {
            atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_DEFAULT_NOFILE);
            __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
            return false;
        }
    }

    NnFsFileHandle fh{0ull};
    if (g_sdk_fs_OpenFile(&fh, kRemasterCfgPath, NN_FS_OPEN_MODE_READ) != 0u) {
        atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_DEFAULT_NOFILE);
        __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
        return false;
    }

    uint8_t raw[sizeof(TotkRemasterCfg)]{};
    size_t read_sz = 0u;
    const uint32_t rc = g_sdk_fs_ReadFile(&read_sz, fh, 0, raw, sizeof(raw));
    g_sdk_fs_CloseFile(fh);

    if (rc == 0u && read_sz == sizeof(TotkRemasterCfg)) {
        TotkRemasterCfg cfg{};
        const auto *src = raw;
        auto *dst = reinterpret_cast<uint8_t *>(&cfg);
        for (size_t i = 0u; i < sizeof(cfg); ++i) {
            dst[i] = src[i];
        }
        if (cfg.magic == kRemasterCfgMagic &&
            cfg.version == kRemasterCfgVer &&
            cfg.profile_id < TOTK_PROFILE_COUNT &&
            cfg.crc32 == remaster_crc32(&cfg, sizeof(cfg) - 4u))
        {
            *out_profile = cfg.profile_id;
            for (uint32_t c = 0u; c < TOTK_AUDIO_CH_COUNT; ++c) {
                const uint32_t v = (cfg.vol_pct[c] <= 100u) ? cfg.vol_pct[c] : 100u;
                out_vols[c] = (v / 10u) * 10u;
            }
            atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_LOADED_OK);
            __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
            return true;
        }
    }

    /* Backward-compatible v1 (16 B) upgrade path: map old 4-profile ID to unified 3-preset */
    if (rc == 0u && read_sz == sizeof(TotkRemasterCfgV1)) {
        TotkRemasterCfgV1 v1{};
        auto *dst = reinterpret_cast<uint8_t *>(&v1);
        for (size_t i = 0u; i < sizeof(v1); ++i) {
            dst[i] = raw[i];
        }
        if (v1.magic == kRemasterCfgMagic && v1.version == 1u && v1.crc32 == remaster_crc32(&v1, 12u)) {
            uint32_t mapped = TOTK_PROFILE_BALANCE;
            if (v1.profile_id == 0u) mapped = TOTK_PROFILE_QUALITY;
            else if (v1.profile_id == 2u) mapped = TOTK_PROFILE_PERFORMANCE;
            *out_profile = mapped;
            for (uint32_t c = 0u; c < TOTK_AUDIO_CH_COUNT; ++c) {
                out_vols[c] = 100u;
            }
            atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_LOADED_OK);
            __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
            return true;
        }
    }

    atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_DEFAULT_BADCRC);
    __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
    return false;
}

static bool save_remaster_cfg(uint32_t profile_id) {
    if (profile_id >= TOTK_PROFILE_COUNT) {
        return false;
    }
    if (atomic_load(&g_save_mounted) == 0u ||
        g_sdk_fs_CreateFile == nullptr ||
        g_sdk_fs_OpenFile == nullptr ||
        g_sdk_fs_WriteFile == nullptr ||
        g_sdk_fs_FlushFile == nullptr ||
        g_sdk_fs_CloseFile == nullptr ||
        g_sdk_fs_Commit == nullptr)
    {
        atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_ERR_NO_FS);
        return false;
    }

    if (__atomic_test_and_set(&g_fs_cfg_lock, __ATOMIC_ACQUIRE)) {
        return false;
    }

    bool need_create = true;
    if (g_sdk_fs_GetEntryType != nullptr) {
        int32_t etype = 0;
        if (g_sdk_fs_GetEntryType(&etype, kRemasterCfgPath) == 0u) {
            need_create = false;
        }
    }
    if (need_create) {
        (void)g_sdk_fs_CreateFile(kRemasterCfgPath, static_cast<int64_t>(sizeof(TotkRemasterCfg)));
    }

    NnFsFileHandle fh{0ull};
    /* Open with WRITE|ALLOW_APPEND (0x6) or WRITE (0x2) — if old v1 16B file exists, 0x6 allows growing to 40B */
    if (g_sdk_fs_OpenFile(&fh, kRemasterCfgPath, NN_FS_OPEN_MODE_WRITE | 4) != 0u) {
        if (g_sdk_fs_OpenFile(&fh, kRemasterCfgPath, NN_FS_OPEN_MODE_WRITE) != 0u) {
            atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_ERR_IO);
            __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
            return false;
        }
    }

    TotkRemasterCfg cfg{};
    cfg.magic      = kRemasterCfgMagic;
    cfg.version    = kRemasterCfgVer;
    cfg.profile_id = profile_id;
    for (uint32_t c = 0u; c < TOTK_AUDIO_CH_COUNT; ++c) {
        uint32_t v = atomic_load(&g_totk_hook_shared.audio_vol_pct[c]);
        if (v > 100u) v = 100u;
        cfg.vol_pct[c] = v;
    }
    cfg.crc32 = remaster_crc32(&cfg, sizeof(cfg) - 4u);

    const NnFsWriteOption opt{1}; /* WriteOptionFlag_Flush */
    const uint32_t wrc = g_sdk_fs_WriteFile(fh, 0, &cfg, sizeof(cfg), &opt);
    const uint32_t frc = (wrc == 0u) ? g_sdk_fs_FlushFile(fh) : wrc;
    g_sdk_fs_CloseFile(fh);

    if (wrc != 0u || frc != 0u) {
        atomic_store(&g_totk_hook_shared.cfg_save_status, TOTK_CFG_ERR_IO);
        __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
        return false;
    }

    const uint32_t crc = g_sdk_fs_Commit(kRemasterSaveMount);
    atomic_store(&g_totk_hook_shared.cfg_save_status, (crc == 0u) ? TOTK_CFG_SAVED_OK : TOTK_CFG_ERR_IO);
    __atomic_clear(&g_fs_cfg_lock, __ATOMIC_RELEASE);
    return (crc == 0u);
}

/* ==================== v3.0.0 TOPOLOGY-AWARE MULTI-CHANNEL AUDIO MIXER ==================== */

static bool ascii_icontains(const char *haystack, const char *needle) {
    if (haystack == nullptr || needle == nullptr || needle[0] == '\0') {
        return false;
    }
    for (size_t i = 0u; i < 64u && haystack[i] != '\0'; ++i) {
        size_t j = 0u;
        while (needle[j] != '\0' && (i + j) < 64u && haystack[i + j] != '\0') {
            char a = haystack[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + ('a' - 'A'));
            if (a != b) break;
            ++j;
        }
        if (needle[j] == '\0') {
            return true;
        }
    }
    return false;
}

static uint8_t audio_classify_bus_name(const char *name) {
    if (name == nullptr || name[0] == '\0') {
        return 0xFFu;
    }
    /* Root / master / dry-wet buses: do not scale as a leaf category (Master uses FinalMix!) */
    if (ascii_icontains(name, "finalmix") || ascii_icontains(name, "master") ||
        ascii_icontains(name, "mainout") || ascii_icontains(name, "limiter") ||
        ascii_icontains(name, "root"))
    {
        return 0xFFu;
    }
    /* Music / BGM */
    if (ascii_icontains(name, "bgm") || ascii_icontains(name, "music") ||
        ascii_icontains(name, "fanfare") || ascii_icontains(name, "jingle"))
    {
        return static_cast<uint8_t>(TOTK_AUDIO_CH_MUSIC);
    }
    /* Voices / Cutscenes / Dialogue */
    if (ascii_icontains(name, "voice") || ascii_icontains(name, "vo_") ||
        ascii_icontains(name, "demo") || ascii_icontains(name, "movie") ||
        ascii_icontains(name, "talk") || ascii_icontains(name, "speech") ||
        ascii_icontains(name, "npc_vo"))
    {
        return static_cast<uint8_t>(TOTK_AUDIO_CH_VOICE);
    }
    /* UI / System */
    if (ascii_icontains(name, "system") || ascii_icontains(name, "ui") ||
        ascii_icontains(name, "menu") || ascii_icontains(name, "hud") ||
        ascii_icontains(name, "pouch") || ascii_icontains(name, "pause"))
    {
        return static_cast<uint8_t>(TOTK_AUDIO_CH_UI);
    }
    /* Environment / Ambience / Weather */
    if (ascii_icontains(name, "env") || ascii_icontains(name, "amb") ||
        ascii_icontains(name, "wind") || ascii_icontains(name, "rain") ||
        ascii_icontains(name, "weather") || ascii_icontains(name, "nature") ||
        ascii_icontains(name, "water") || ascii_icontains(name, "bird") ||
        ascii_icontains(name, "insect") || ascii_icontains(name, "reverb") ||
        ascii_icontains(name, "field"))
    {
        return static_cast<uint8_t>(TOTK_AUDIO_CH_ENV);
    }
    /* Sound Effects (SFX / World / Player / Enemy / Weapon / Action / Aux) */
    return static_cast<uint8_t>(TOTK_AUDIO_CH_SFX);
}

static float audio_pct_to_gain(uint32_t pct) {
    if (pct == 0u) {
        return 0.0f;
    }
    if (pct >= 100u) {
        return 1.0f;
    }
    /* Smooth perceptual curve: 0.5*x + 0.5*x^2 (0% -> 0.0, 50% -> 0.375, 100% -> 1.0) */
    const float x = static_cast<float>(pct) * 0.01f;
    return x * (0.5f + 0.5f * x);
}

static AudioSubMixTrack *audio_find_or_add_track_locked(void *submix_ptr) {
    if (submix_ptr == nullptr) {
        return nullptr;
    }
    AudioSubMixTrack *empty = nullptr;
    for (uint32_t i = 0u; i < kAudioMaxSubMixes; ++i) {
        if (g_audio_tracks[i].used != 0u && g_audio_tracks[i].submix_ptr == submix_ptr) {
            return &g_audio_tracks[i];
        }
        if (g_audio_tracks[i].used == 0u && empty == nullptr) {
            empty = &g_audio_tracks[i];
        }
    }
    if (empty != nullptr) {
        empty->submix_ptr      = submix_ptr;
        empty->parent_ptr      = nullptr;
        empty->game_vol        = 1.0f;
        empty->category        = 0xFFu;
        empty->parent_is_final = 0u;
        empty->used            = 1u;
    }
    return empty;
}

static const AudioSubMixTrack *audio_find_track_locked(void *submix_ptr) {
    if (submix_ptr == nullptr) {
        return nullptr;
    }
    for (uint32_t i = 0u; i < kAudioMaxSubMixes; ++i) {
        if (g_audio_tracks[i].used != 0u && g_audio_tracks[i].submix_ptr == submix_ptr) {
            return &g_audio_tracks[i];
        }
    }
    return nullptr;
}

/*
 * Scans live ToTK v1.4.3 aal::BusMgr (main+0x03ACE3D8 -> +0x50) and aal::MixMgr
 * (main+0x03ACE3E8 -> +0x190) to bind every active SubMixType* to its exact BusSetting.byml name!
 */
static void audio_refresh_from_aal_busmgr_locked() {
    if (!g_mods.v143_signature_ok || g_mods.main_base == 0ull) {
        return;
    }
    const uint64_t aal_sys_slot = g_mods.main_base + totk_v143::kBssAalSystemPtr;
    const uint64_t aal_rnd_slot = g_mods.main_base + totk_v143::kBssAalAudioRendPtr;
    if (!is_readable_mem(aal_sys_slot) || !is_readable_mem(aal_rnd_slot)) {
        return;
    }
    const uint64_t aal_sys = *reinterpret_cast<const uint64_t *>(aal_sys_slot);
    const uint64_t aal_rnd = *reinterpret_cast<const uint64_t *>(aal_rnd_slot);
    if (!is_readable_mem(aal_sys + 0x50u) || !is_readable_mem(aal_rnd + 0x190u)) {
        return;
    }
    const uint64_t bus_mgr = *reinterpret_cast<const uint64_t *>(aal_sys + 0x50u);
    const uint64_t mix_mgr = *reinterpret_cast<const uint64_t *>(aal_rnd + 0x190u);
    if (!is_readable_mem(bus_mgr + 0x188u) || !is_readable_mem(mix_mgr + 0x130u)) {
        return;
    }

    if (g_audio_final_mix_ptr == nullptr) {
        g_audio_final_mix_ptr = reinterpret_cast<void *>(mix_mgr + 0x130u);
    }

    const int32_t  bus_cnt    = *reinterpret_cast<const int32_t *>(bus_mgr + 0x180u);
    const uint64_t bus_arr_va = *reinterpret_cast<const uint64_t *>(bus_mgr + 0x188u);
    const uint64_t sub_arr_va = *reinterpret_cast<const uint64_t *>(mix_mgr + 0x30u);
    const uint16_t sub_cap    = *reinterpret_cast<const uint16_t *>(mix_mgr + 0x48u);
    if (bus_cnt <= 0 || bus_cnt > 128 || !is_readable_mem(bus_arr_va) ||
        sub_cap == 0u || sub_cap > 256u || !is_readable_mem(sub_arr_va))
    {
        return;
    }

    uint32_t mapped = 0u;
    const auto *bus_ptrs = reinterpret_cast<const uint64_t *>(bus_arr_va);
    for (int32_t i = 0; i < bus_cnt; ++i) {
        const uint64_t bus_va = bus_ptrs[i];
        if (!is_readable_mem(bus_va) || !is_readable_mem(bus_va + 0x10u)) {
            continue;
        }
        const uint32_t handle = (*reinterpret_cast<const uint32_t *>(bus_va)) & 0x3FFFu;
        const uint64_t name_va = *reinterpret_cast<const uint64_t *>(bus_va + 0x08u);
        if (handle >= sub_cap || !is_readable_mem(name_va)) {
            continue;
        }
        const uint64_t sub_obj_va = sub_arr_va + static_cast<uint64_t>(handle) * 0xE8ull;
        if (!is_readable_mem(sub_obj_va + 0xE0u)) {
            continue;
        }
        const uint16_t stored_handle = *reinterpret_cast<const uint16_t *>(sub_obj_va + 0xE0u);
        if (stored_handle != static_cast<uint16_t>(handle)) {
            continue;
        }
        void *submix_ptr = reinterpret_cast<void *>(sub_obj_va + 0xD0u);
        const char *bus_name = reinterpret_cast<const char *>(name_va);
        const uint8_t cat = audio_classify_bus_name(bus_name);
        AudioSubMixTrack *tr = audio_find_or_add_track_locked(submix_ptr);
        if (tr != nullptr) {
            tr->category = cat;
            if (cat < TOTK_AUDIO_CH_COUNT) {
                ++mapped;
            }
        }
    }
    atomic_store(&g_totk_hook_shared.audio_buses_mapped, mapped);
}

/*
 * Computes effective category multiplier for a SubMixType*, preventing double attenuation
 * if ANY ancestor in the SubMix destination graph already applies the exact same category!
 */
static float audio_compute_submix_mult_locked(const AudioSubMixTrack *tr) {
    if (tr == nullptr || tr->category == 0xFFu || tr->category >= TOTK_AUDIO_CH_COUNT) {
        return 1.0f;
    }
    const uint8_t cat = tr->category;
    void *cur = tr->parent_ptr;
    for (uint32_t hop = 0u; hop < 8u && cur != nullptr; ++hop) {
        const AudioSubMixTrack *p = audio_find_track_locked(cur);
        if (p == nullptr) {
            break;
        }
        if (p->category == cat) {
            return 1.0f; /* Ancestor already scales this category -> zero double-attenuation! */
        }
        cur = p->parent_ptr;
    }
    return audio_pct_to_gain(atomic_load(&g_totk_hook_shared.audio_vol_pct[cat]));
}

static void audio_sync_all_volumes_on_audio_thread() {
    if (g_sdk_audio_SetFinalMixVolume == nullptr || g_sdk_audio_SetSubMixVolume == nullptr) {
        return;
    }
    const uint32_t tick = ++g_audio_bus_scan_tick;
    const bool need_scan = (atomic_load(&g_totk_hook_shared.audio_buses_mapped) == 0u && (tick % 40u) == 1u) ||
                           (atomic_load(&g_audio_dirty) != 0u);
    if (!need_scan) {
        return;
    }
    if (__atomic_test_and_set(&g_audio_lock, __ATOMIC_ACQUIRE)) {
        return;
    }
    audio_refresh_from_aal_busmgr_locked();

    const bool dirty = (atomic_xchg(&g_audio_dirty, 0u) != 0u);
    if (dirty) {
        if (g_audio_final_mix_ptr != nullptr) {
            const float m_gain = audio_pct_to_gain(atomic_load(&g_totk_hook_shared.audio_vol_pct[TOTK_AUDIO_CH_MASTER]));
            g_sdk_audio_SetFinalMixVolume(g_audio_final_mix_ptr, g_audio_final_game_vol * m_gain);
        }
        for (uint32_t i = 0u; i < kAudioMaxSubMixes; ++i) {
            if (g_audio_tracks[i].used != 0u && g_audio_tracks[i].submix_ptr != nullptr) {
                const float mult = audio_compute_submix_mult_locked(&g_audio_tracks[i]);
                g_sdk_audio_SetSubMixVolume(g_audio_tracks[i].submix_ptr, g_audio_tracks[i].game_vol * mult);
            }
        }
        atomic_add(&g_totk_hook_shared.audio_apply_count, 1u);
    }
    __atomic_clear(&g_audio_lock, __ATOMIC_RELEASE);
}

static void publish_drs_force_100(uint32_t lock_100) {
    const uint32_t v = (lock_100 != 0u) ? 1u : 0u;
    atomic_store(&g_totk_hook_shared.drs_force_100, v);
    if (g_opt_ui.valid && g_mods.main_base != 0ull && g_opt_ui.bss_drs_flag_off != 0ull) {
        const uint64_t drs_slot_va = g_mods.main_base + g_opt_ui.bss_drs_flag_off;
        if (totk_is_writable_addr(drs_slot_va)) {
            __atomic_store_n(reinterpret_cast<uint32_t *>(drs_slot_va), v, __ATOMIC_RELEASE);
        }
    }
}

/*
 * Unified 3-Preset Graphics Engine (v3.0.0 — ZERO Automatic CPU/GPU Overclocking!):
 *   NEVER touches CPU/GPU/EMC clocks (SetPerformanceConfiguration & SetCpuBoostMode stay 100% stock game!).
 *   Performance on every preset depends strictly on current hardware capabilities & user settings.
 *   0: Производительность (Performance) -> Unlocked up to 60 FPS (Dynamic VFR + Switch-Reflex QD=1),
 *                                          Smart-DRS 85-100%, 4x AF, far-cascade shadow opt (C0/C1@1x, C2@2x, C3@4x), LOD 0.0
 *   1: Баланс (Balance, Default)        -> Unlocked up to 60 FPS (Dynamic VFR + Switch-Reflex QD=1),
 *                                          Smart-DRS 85-100%, 8x AF, full 4-cascade shadows (zero flicker), Terrain LOD -0.15
 *   2: Качество (Quality)               -> Unlocked up to 60 FPS (Dynamic VFR + Switch-Reflex QD=1),
 *                                          Locked Native 100% (720p HH / 1080p DK), 16x AF, full 4-cascade shadows, Terrain LOD -0.35
 */
static void apply_gfx_profile(uint32_t profile_id, bool persist) {
    if (profile_id >= TOTK_PROFILE_COUNT) {
        profile_id = TOTK_PROFILE_BALANCE;
    }

    const bool has_dynfps =
        ((atomic_load(&g_totk_hook_shared.init_flags) & TOTK_INIT_FLAG_DYNFPS_DETECTED) != 0u);

    const uint32_t target_hcap   = has_dynfps ? 60u : 0u;
    const uint32_t target_reflex = has_dynfps ? 1u : 0u;
    uint32_t target_amort        = 0u;
    uint32_t target_af           = 2u;     /* 8x AF */
    uint32_t target_drs_100      = 0u;     /* Smart-DRS */
    uint32_t target_tlod_on      = 0u;
    float    target_tlod_f32     = 0.0f;

    if (profile_id == TOTK_PROFILE_PERFORMANCE) {
        target_amort    = 3u;     /* ZeroDiffFar: C0/C1 every frame, C2@2x, C3@4x */
        target_af       = 3u;     /* 4x AF */
        target_drs_100  = 0u;     /* Smart-DRS 85-100% */
        target_tlod_on  = 0u;
        target_tlod_f32 = 0.0f;
    } else if (profile_id == TOTK_PROFILE_BALANCE) {
        target_amort    = 0u;     /* All 4 shadow cascades every frame */
        target_af       = 2u;     /* 8x AF */
        target_drs_100  = 0u;     /* Smart-DRS 85-100% */
        target_tlod_on  = 1u;
        target_tlod_f32 = -0.15f;
    } else { /* TOTK_PROFILE_QUALITY */
        target_amort    = 0u;     /* All 4 shadow cascades every frame */
        target_af       = 1u;     /* 16x AF */
        target_drs_100  = 1u;     /* Locked native 100% (720p HH / 1080p DK) */
        target_tlod_on  = 1u;
        target_tlod_f32 = -0.35f;
    }

    publish_drs_force_100(target_drs_100);
    atomic_store(&g_totk_hook_shared.hybrid_fps_cap,            target_hcap);
    atomic_store(&g_totk_hook_shared.hybrid_active_cap,         target_hcap);
    atomic_store(&g_totk_hook_shared.reflex_mode,               target_reflex);
    atomic_store(&g_totk_hook_shared.shadow_amort_mode,         target_amort);
    atomic_store(&g_totk_hook_shared.enable_af16x,              target_af);
    atomic_store(&g_totk_hook_shared.terrain_lod_bias_override, target_tlod_on);
    {
        union { float f; uint32_t u; } conv{target_tlod_f32};
        __atomic_store_n(reinterpret_cast<uint32_t *>(&g_totk_hook_shared.terrain_lod_bias_f32), conv.u, __ATOMIC_RELAXED);
    }
    atomic_store(&g_totk_hook_shared.active_gfx_profile,        profile_id);
    g_last_applied_profile = profile_id;

    if (persist) {
        (void)save_remaster_cfg(profile_id);
    }
}

/* ==================== v3.0.0 NATIVE IN-GAME OPTIONS MENU (GRAPHICS + 6-CH AUDIO) ==================== */

static_assert(sizeof(char16_t) == sizeof(uint16_t), "char16_t must be 16-bit UTF-16LE");

static size_t u16_strlen(const char16_t *s) {
    if (s == nullptr) {
        return 0u;
    }
    size_t n = 0u;
    while (s[n] != u'\0') {
        ++n;
    }
    return n;
}

static void u16_append_str(char16_t *dst, size_t cap, size_t &pos, const char16_t *src) {
    if (dst == nullptr || src == nullptr || cap == 0u) {
        return;
    }
    while (*src != u'\0' && (pos + 1u) < cap) {
        dst[pos++] = *src++;
    }
    dst[pos] = u'\0';
}

static void u16_append_u32(char16_t *dst, size_t cap, size_t &pos, uint32_t val) {
    if (dst == nullptr || cap == 0u) {
        return;
    }
    char16_t digits[12];
    size_t nd = 0u;
    do {
        digits[nd++] = static_cast<char16_t>(u'0' + (val % 10u));
        val /= 10u;
    } while (val != 0u && nd < sizeof(digits) / sizeof(digits[0]));
    while (nd > 0u && (pos + 1u) < cap) {
        dst[pos++] = digits[--nd];
    }
    dst[pos] = u'\0';
}

static bool ui_is_russian() {
    if (g_sdk_GetDesiredLanguage == nullptr) {
        return false;
    }
    const uint64_t lang = g_sdk_GetDesiredLanguage();
    return ((lang & 0xFFFFull) == 0x7572ull);
}

static void ui_set_text_pane(void *layout, const char *pane_name, const char16_t *text) {
    if (layout == nullptr || pane_name == nullptr || text == nullptr) {
        return;
    }
    if (!g_opt_ui.valid || g_mods.main_base == 0ull || g_opt_ui.fn_set_text_pane == 0ull) {
        return;
    }
    TotkUiTextSpan span{};
    span.utf16_ptr  = reinterpret_cast<const uint16_t *>(text);
    span.char_len   = static_cast<uint32_t>(u16_strlen(text) + 1u);
    span._pad       = 0u;
    span.unk_minus1 = -1ll;

    const auto set_text_fn = reinterpret_cast<PFNTOTKSETTEXTPANEPROC>(
        g_mods.main_base + g_opt_ui.fn_set_text_pane);
    (void)set_text_fn(layout, pane_name, &span, 1u, nullptr);
}

static void ui_update_arrows(void *btn, uint32_t ui_idx, uint32_t ui_cnt) {
    if (btn == nullptr || !g_opt_ui.valid || g_mods.main_base == 0ull ||
        g_opt_ui.fn_arrow_set_disabled == 0ull || ui_cnt == 0u)
    {
        return;
    }
    const auto set_disabled = reinterpret_cast<PFNTOTKARROWSETDISABLEDPROC>(
        g_mods.main_base + g_opt_ui.fn_arrow_set_disabled);

    void *arrow_right = *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(btn) + 0x30u);
    void *arrow_left  = *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(btn) + 0x38u);

    if (arrow_right != nullptr &&
        *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(arrow_right) + 0x38u) != nullptr)
    {
        set_disabled(arrow_right, (ui_idx >= (ui_cnt - 1u)) ? 1u : 0u);
    }
    if (arrow_left != nullptr &&
        *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(arrow_left) + 0x38u) != nullptr)
    {
        set_disabled(arrow_left, (ui_idx == 0u) ? 1u : 0u);
    }
}

static void ui_play_arrow_anim(void *arrow) {
    if (arrow == nullptr || !g_opt_ui.valid || g_mods.main_base == 0ull ||
        g_opt_ui.fn_arrow_play_anim == 0ull)
    {
        return;
    }
    if (*reinterpret_cast<void * const *>(static_cast<const uint8_t *>(arrow) + 0x30u) == nullptr) {
        return;
    }
    const auto play_fn = reinterpret_cast<PFNTOTKARROWPLAYANIMPROC>(
        g_mods.main_base + g_opt_ui.fn_arrow_play_anim);
    play_fn(arrow);
}

static void ui_play_decide_anim(void *btn) {
    if (btn == nullptr || !g_opt_ui.has_decide_anim) {
        return;
    }
    void *decide = *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(btn) + 0x40u);
    if (decide == nullptr) {
        return;
    }
    const auto *vtab = *reinterpret_cast<const uintptr_t * const *>(decide);
    if (vtab == nullptr) {
        return;
    }
    const auto fn = reinterpret_cast<PFNTOTKDECIDEANIMPROC>(vtab[0xC0u / sizeof(uintptr_t)]);
    if (fn != nullptr) {
        fn(decide, 1.0f);
    }
}

static const char16_t *ui_get_row_title(uint32_t opt_type, bool ru) {
    if (opt_type == kCustomOptGfx) {
        return ru ? u"Режим графики" : u"Graphics Mode";
    }
    const uint32_t ch = opt_type - kCustomOptVolBase;
    switch (ch) {
        case TOTK_AUDIO_CH_MASTER: return ru ? u"Общая громкость" : u"Master Volume";
        case TOTK_AUDIO_CH_MUSIC:  return ru ? u"Музыка"          : u"Music Volume";
        case TOTK_AUDIO_CH_ENV:    return ru ? u"Окружение"       : u"Ambience Volume";
        case TOTK_AUDIO_CH_SFX:    return ru ? u"Эффекты"         : u"SFX Volume";
        case TOTK_AUDIO_CH_VOICE:  return ru ? u"Голоса"          : u"Voice Volume";
        case TOTK_AUDIO_CH_UI:     return ru ? u"Интерфейс"       : u"UI Volume";
        default:                   return ru ? u"Звук"            : u"Audio";
    }
}

static void ui_format_choice_text(char16_t *buf, size_t cap, uint32_t opt_type, uint32_t choice_idx, bool ru) {
    size_t pos = 0u;
    buf[0] = u'\0';
    if (opt_type == kCustomOptGfx) {
        switch (choice_idx) {
            case TOTK_PROFILE_PERFORMANCE:
                u16_append_str(buf, cap, pos, ru ? u"Производительность" : u"Performance");
                break;
            case TOTK_PROFILE_BALANCE:
                u16_append_str(buf, cap, pos, ru ? u"Баланс" : u"Balance");
                break;
            case TOTK_PROFILE_QUALITY:
            default:
                u16_append_str(buf, cap, pos, ru ? u"Качество" : u"Quality");
                break;
        }
        return;
    }
    const uint32_t pct = (choice_idx <= 10u) ? (choice_idx * 10u) : 100u;
    if (pct == 0u) {
        u16_append_str(buf, cap, pos, ru ? u"Выкл (0%)" : u"Muted (0%)");
    } else {
        u16_append_u32(buf, cap, pos, pct);
        u16_append_str(buf, cap, pos, u"%");
    }
}

static void ui_format_caption(char16_t *buf, size_t cap, uint32_t opt_type, bool ru) {
    size_t pos = 0u;
    buf[0] = u'\0';
    if (opt_type == kCustomOptGfx) {
        const uint32_t prof = atomic_load(&g_totk_hook_shared.desired_gfx_profile);
        if (prof == TOTK_PROFILE_PERFORMANCE) {
            u16_append_str(buf, cap, pos, ru
                ? u"Приоритет FPS: разблокированный FPS до 60,\nSmart-DRS 85–100%, 4x AF, оптимизация дальних теней.\nЧастоты консоли не изменяются (без авто-разгона)."
                : u"FPS priority: unlocked up to 60 FPS, Smart-DRS 85-100%,\n4x AF, far-shadow optimization, Switch-Reflex.\nStock/user hardware clocks untouched (no auto-OC).");
        } else if (prof == TOTK_PROFILE_BALANCE) {
            u16_append_str(buf, cap, pos, ru
                ? u"Оптимальный баланс: FPS до 60 (Switch-Reflex),\nSmart-DRS 85–100%, 8x AF, все 4 каскада теней.\nЧастоты консоли не изменяются (без авто-разгона)."
                : u"Balanced clarity & smoothness: up to 60 FPS + Reflex,\nSmart-DRS 85-100%, 8x AF, full 4 shadow cascades.\nStock/user hardware clocks untouched (no auto-OC).");
        } else {
            u16_append_str(buf, cap, pos, ru
                ? u"Максимум графики: натив 100% (720p/1080p),\n16x AF, чёткий LOD, все 4 каскада теней, до 60 FPS.\nЧастоты консоли не изменяются (без авто-разгона)."
                : u"Max visual fidelity: locked native 720p/1080p,\n16x AF, crisp terrain LOD, full shadows, up to 60 FPS.\nStock/user hardware clocks untouched (no auto-OC).");
        }
        return;
    }
    const uint32_t ch = opt_type - kCustomOptVolBase;
    switch (ch) {
        case TOTK_AUDIO_CH_MASTER:
            u16_append_str(buf, cap, pos, ru
                ? u"Общий уровень громкости всех звуковых каналов игры (FinalMix)."
                : u"Master output volume scaling all game audio channels (FinalMix).");
            break;
        case TOTK_AUDIO_CH_MUSIC:
            u16_append_str(buf, cap, pos, ru
                ? u"Громкость фоновой музыки, боевых тем и музыкальных фанфар (BGM)."
                : u"Volume of background music, battle themes, and fanfares (BGM).");
            break;
        case TOTK_AUDIO_CH_ENV:
            u16_append_str(buf, cap, pos, ru
                ? u"Громкость звуков окружения: ветер, дождь, природа, вода и эхо."
                : u"Volume of ambient environment: wind, weather, water, and nature.");
            break;
        case TOTK_AUDIO_CH_SFX:
            u16_append_str(buf, cap, pos, ru
                ? u"Громкость игровых эффектов: шаги, удары, оружие, враги и физика."
                : u"Volume of gameplay SFX: footsteps, weapons, combat, and physics.");
            break;
        case TOTK_AUDIO_CH_VOICE:
            u16_append_str(buf, cap, pos, ru
                ? u"Громкость реплик персонажей, озвучки кат-сцен и диалогов."
                : u"Volume of character voices, cutscene dialogue, and speech.");
            break;
        case TOTK_AUDIO_CH_UI:
            u16_append_str(buf, cap, pos, ru
                ? u"Громкость звуков интерфейса, меню, инвентаря и уведомлений."
                : u"Volume of system UI, menus, inventory, and interface cues.");
            break;
        default:
            break;
    }
}

static void ui_render_caption_on_screen(void *scr, uint32_t opt_type) {
    if (scr == nullptr) {
        return;
    }
    void *layout = *reinterpret_cast<void * const *>(static_cast<const uint8_t *>(scr) + 0x28u);
    if (layout == nullptr) {
        return;
    }
    char16_t caption_buf[224];
    ui_format_caption(caption_buf, sizeof(caption_buf) / sizeof(caption_buf[0]), opt_type, ui_is_russian());
    ui_set_text_pane(layout, "T_Caption_00", caption_buf);
}

static int opt_cb_get_visible_count(int orig_count) {
    if (orig_count < 0) {
        return orig_count;
    }
    atomic_store(&g_opt_orig_visible_count, orig_count);
    return orig_count + static_cast<int>(kCustomRowCount);
}

static void *opt_cb_get_visible_entry(void *tbl, int vis_idx) {
    (void)tbl;
    const int32_t orig_cnt = atomic_load(&g_opt_orig_visible_count);
    if (orig_cnt >= 0 && vis_idx >= orig_cnt) {
        const uint32_t rel = static_cast<uint32_t>(vis_idx - orig_cnt);
        if (rel < kCustomRowCount) {
            return const_cast<TotkOptionSetEntry *>(&g_custom_option_entries[rel]);
        }
    }
    return nullptr;
}

static void *opt_cb_find_by_opt_type(void *tbl, uint32_t opt_type) {
    (void)tbl;
    if (opt_type >= kCustomOptGfx && opt_type < (kCustomOptGfx + kCustomRowCount)) {
        return const_cast<TotkOptionSetEntry *>(&g_custom_option_entries[opt_type - kCustomOptGfx]);
    }
    return nullptr;
}

static uint32_t ui_get_current_choice(uint32_t opt_type, uint32_t *out_cnt) {
    if (opt_type == kCustomOptGfx) {
        *out_cnt = TOTK_PROFILE_COUNT;
        uint32_t p = atomic_load(&g_totk_hook_shared.desired_gfx_profile);
        return (p < TOTK_PROFILE_COUNT) ? p : TOTK_PROFILE_BALANCE;
    }
    *out_cnt = kVolStepsCount;
    const uint32_t ch = opt_type - kCustomOptVolBase;
    if (ch < TOTK_AUDIO_CH_COUNT) {
        uint32_t pct = atomic_load(&g_totk_hook_shared.audio_vol_pct[ch]);
        if (pct > 100u) pct = 100u;
        return pct / 10u;
    }
    return 10u;
}

static void opt_cb_select_btn_setup(void *btn, void *entry) {
    if (btn == nullptr || entry == nullptr || !g_opt_ui.valid) {
        return;
    }
    const uint32_t opt_type = *reinterpret_cast<const uint32_t *>(entry);
    if (opt_type < kCustomOptGfx || opt_type >= (kCustomOptGfx + kCustomRowCount)) {
        return;
    }

    if (opt_type == kCustomOptGfx && btn != g_cached_opt_btn) {
        g_cached_opt_screen = nullptr;
        g_cached_opt_btn = btn;
    }
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);

    uint32_t ui_cnt = 0u;
    const uint32_t cur_ui = ui_get_current_choice(opt_type, &ui_cnt);

    auto *b = static_cast<uint8_t *>(btn);
    *reinterpret_cast<uint32_t *>(b + g_opt_ui.btn_opt_type_off)   = opt_type;
    *reinterpret_cast<uint32_t *>(b + g_opt_ui.btn_choice_idx_off) = cur_ui;
    *reinterpret_cast<uint32_t *>(b + g_opt_ui.btn_sub_id_off)     = 0u;
    *reinterpret_cast<uint32_t *>(b + g_opt_ui.btn_gd_hash_off)    = 0u;

    ui_update_arrows(btn, cur_ui, ui_cnt);

    void *layout = *reinterpret_cast<void * const *>(b + 0x20u);
    if (layout != nullptr) {
        const bool ru = ui_is_russian();
        char16_t val_buf[48];
        ui_format_choice_text(val_buf, sizeof(val_buf) / sizeof(val_buf[0]), opt_type, cur_ui, ru);
        ui_set_text_pane(layout, "T_Option_00", ui_get_row_title(opt_type, ru));
        ui_set_text_pane(layout, "T_Text_00", val_buf);
    }
}

static void opt_cb_select_btn_step(void *btn, int dir_or_a) {
    if (btn == nullptr || !g_opt_ui.valid) {
        return;
    }
    auto *b = static_cast<uint8_t *>(btn);
    const uint32_t opt_type = *reinterpret_cast<const uint32_t *>(b + g_opt_ui.btn_opt_type_off);
    if (opt_type < kCustomOptGfx || opt_type >= (kCustomOptGfx + kCustomRowCount)) {
        return;
    }

    uint32_t ui_cnt = 0u;
    const uint32_t cur_ui = ui_get_current_choice(opt_type, &ui_cnt);
    uint32_t next_ui = cur_ui;

    if (dir_or_a < 0) {
        next_ui = (cur_ui + 1u) % ui_cnt;
        ui_play_decide_anim(btn);
    } else if (dir_or_a == 0) {
        if ((cur_ui + 1u) < ui_cnt) {
            next_ui = cur_ui + 1u;
            void *arrow_right = *reinterpret_cast<void * const *>(b + 0x30u);
            ui_play_arrow_anim(arrow_right);
            ui_play_decide_anim(btn);
        }
    } else {
        if (cur_ui > 0u) {
            next_ui = cur_ui - 1u;
            void *arrow_left = *reinterpret_cast<void * const *>(b + 0x38u);
            ui_play_arrow_anim(arrow_left);
            ui_play_decide_anim(btn);
        }
    }

    *reinterpret_cast<uint32_t *>(b + g_opt_ui.btn_choice_idx_off) = next_ui;
    ui_update_arrows(btn, next_ui, ui_cnt);

    if (next_ui != cur_ui) {
        if (opt_type == kCustomOptGfx) {
            atomic_store(&g_totk_hook_shared.desired_gfx_profile, next_ui);
            apply_gfx_profile(next_ui, true);
        } else {
            const uint32_t ch = opt_type - kCustomOptVolBase;
            if (ch < TOTK_AUDIO_CH_COUNT) {
                atomic_store(&g_totk_hook_shared.audio_vol_pct[ch], next_ui * 10u);
                atomic_store(&g_audio_dirty, 1u);
                (void)save_remaster_cfg(atomic_load(&g_totk_hook_shared.desired_gfx_profile));
            }
        }
    }

    void *layout = *reinterpret_cast<void * const *>(b + 0x20u);
    if (layout != nullptr) {
        char16_t val_buf[48];
        ui_format_choice_text(val_buf, sizeof(val_buf) / sizeof(val_buf[0]), opt_type, next_ui, ui_is_russian());
        ui_set_text_pane(layout, "T_Text_00", val_buf);
    }

    if (g_cached_opt_screen != nullptr) {
        ui_render_caption_on_screen(g_cached_opt_screen, opt_type);
    }
}

static void opt_cb_update_caption(void *scr, uint32_t opt_type) {
    if (scr == nullptr || opt_type < kCustomOptGfx || opt_type >= (kCustomOptGfx + kCustomRowCount)) {
        return;
    }
    g_cached_opt_screen = scr;
    ui_render_caption_on_screen(scr, opt_type);
}

const TotkOptionHookTable g_option_hook_table = {
    totk_v143::kOptionHookMagicVer, /* +0x00: 0x544F4B3100000001ULL */
    &opt_cb_get_visible_count,      /* +0x08 */
    &opt_cb_get_visible_entry,      /* +0x10 */
    &opt_cb_find_by_opt_type,       /* +0x18 */
    &opt_cb_select_btn_setup,       /* +0x20 */
    &opt_cb_select_btn_step,        /* +0x28 */
    &opt_cb_update_caption,         /* +0x30 */
    0ull                            /* +0x38: reserved */
};

/* ==================== NVN HOOK WRAPPERS ==================== */

static NVNboolean hook_nvnDeviceInitialize(NVNdevice *device, const NVNdeviceBuilder *builder) {
    atomic_add(&g_totk_hook_shared.nvn_device_init_count, 1u);
    const NVNboolean ok = g_real_nvnDeviceInitialize(device, builder);
    if (ok) {
        g_nvn_device = device;
        const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
        atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_NVN_DEV_INITED);
    }
    return ok;
}

static void hook_nvnQueuePresentTexture(NVNqueue *queue, NVNwindow *window, int textureIndex) {
    const bool prof = (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u);
    const uint32_t draws_this_frame = atomic_xchg(&g_acc_draw_calls, 0u);
    const uint32_t rts_this_frame   = atomic_xchg(&g_acc_rt_switches, 0u);

    /* 1. Apply live manual present_interval_override if profiling is disabled */
    if (!prof) {
        apply_present_interval_override(window, get_effective_present_iv_override());
    }

    /* 2. Stock CPU/GPU boost policy untouched (ZERO automatic overclocking or boost override!) */
    (void)draws_this_frame;
    (void)rts_this_frame;

    /* 2b. Force PresentInterval = 1 before Present when hybrid cap is active (ZERO pre-present sleep!) */
    if (get_effective_hybrid_fps_cap() > 0u) {
        apply_present_interval_override(window, 1);
    }

    if (prof) {
        const uint64_t now = totk_get_system_tick();
        const uint64_t prev = g_totk_hook_shared.last_present_tick;
        g_totk_hook_shared.last_present_tick = now;

        const uint64_t frame = g_totk_hook_shared.frame_idx + 1ull;
        atomic_store(&g_totk_hook_shared.frame_idx, frame);

        /* 3. CPU-to-Present exact 19.2 MHz frametime + 120-frame ring */
        if (prev != 0ull && now > prev) {
            const uint64_t dt_ticks = now - prev;
            const uint64_t dt_us64 = (dt_ticks * 5ull) / 96ull;
            const uint32_t dt_us = (dt_us64 > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<uint32_t>(dt_us64);

            atomic_store(&g_totk_hook_shared.frametime_us, dt_us);
            const uint32_t slot = static_cast<uint32_t>((frame - 1ull) % TOTK_HOOK_FRAMETIME_RING_N);
            g_totk_hook_shared.frametime_ring_us[slot] = dt_us;
            atomic_store(&g_totk_hook_shared.ring_write_idx, (slot + 1u) % TOTK_HOOK_FRAMETIME_RING_N);

            const uint32_t count = (frame < TOTK_HOOK_FRAMETIME_RING_N)
                                       ? static_cast<uint32_t>(frame)
                                       : TOTK_HOOK_FRAMETIME_RING_N;
            uint32_t mn = 0xFFFFFFFFu;
            uint32_t mx = 0u;
            uint64_t sum = 0ull;
            for (uint32_t i = 0u; i < count; ++i) {
                const uint32_t v = g_totk_hook_shared.frametime_ring_us[i];
                if (v < mn) mn = v;
                if (v > mx) mx = v;
                sum += v;
            }
            atomic_store(&g_totk_hook_shared.frametime_min_us, mn);
            atomic_store(&g_totk_hook_shared.frametime_max_us, mx);
            atomic_store(&g_totk_hook_shared.frametime_avg_us, static_cast<uint32_t>(sum / count));
        }

        /* 4. Publish per-frame counters */
        atomic_store(&g_totk_hook_shared.draw_calls,                 draws_this_frame);
        atomic_store(&g_totk_hook_shared.rt_switches,                rts_this_frame);
        atomic_store(&g_totk_hook_shared.clear_depth_calls,          atomic_xchg(&g_acc_clear_depth, 0u));
        atomic_store(&g_totk_hook_shared.report_counter_calls,       atomic_xchg(&g_acc_report_counter, 0u));
        atomic_store(&g_totk_hook_shared.shadow_passes_last_frame,   atomic_xchg(&g_acc_shadow_passes, 0u));
        atomic_store(&g_totk_hook_shared.sun_sdw_passes_last_frame,  atomic_xchg(&g_acc_sun_sdw_passes, 0u));
        atomic_store(&g_totk_hook_shared.point_sdw_passes_last_frame,atomic_xchg(&g_acc_point_sdw_passes, 0u));
        atomic_store(&g_totk_hook_shared.shadow_skips_last_frame,    atomic_xchg(&g_acc_shadow_skips, 0u));

        /* 5. Sum cache-line-separated NEON strcmp/strncmp counters (zero hot-path contention!) */
        uint64_t sum_strcmp = 0ull;
        uint64_t sum_strncmp = 0ull;
        for (uint32_t i = 0u; i < 4u; ++i) {
            sum_strcmp  += atomic_load(&g_neon_strcmp_slots[i][0]);
            sum_strncmp += atomic_load(&g_neon_strcmp_slots[i][1]);
        }
        atomic_store(&g_totk_hook_shared.strcmp_calls, sum_strcmp);
        atomic_store(&g_totk_hook_shared.strncmp_calls, sum_strncmp);
        if ((sum_strcmp | sum_strncmp) != 0ull) {
            const uint32_t fl = atomic_load(&g_totk_hook_shared.init_flags);
            if ((fl & TOTK_INIT_FLAG_STRCMP_ACTIVE) == 0u) {
                atomic_store(&g_totk_hook_shared.init_flags, fl | TOTK_INIT_FLAG_STRCMP_ACTIVE);
            }
        }

        /* 6. Retire GPU hardware timestamps from 2 frames ago (ZERO GPU stall!) */
        const uint32_t cur_wslot = atomic_load(&g_gpu_write_slot) & (kGpuTimerFrames - 1u);
        if (atomic_load(&g_totk_hook_shared.gpu_timer_enabled) != 0u &&
            __atomic_load_n(&g_gpu_timer_init_state, __ATOMIC_ACQUIRE) == 2u &&
            frame >= 3ull)
        {
            const uint32_t rslot = (cur_wslot + 2u) & (kGpuTimerFrames - 1u); /* 2 frames behind */
            const uint32_t rmask = atomic_load(&g_ts_written_mask[rslot]);

            const uint32_t gpu_fr  = calc_gpu_delta_us(rslot, rmask, kTsFrameStart,  kTsFrameEnd);
            const uint32_t gpu_sdw = calc_gpu_delta_us(rslot, rmask, kTsShadowStart, kTsShadowEnd);
            const uint32_t gpu_wld = calc_gpu_delta_us(rslot, rmask, kTsWorldStart,  kTsWorldEnd);
            const uint32_t gpu_pst = calc_gpu_delta_us(rslot, rmask, kTsPostStart,   kTsPostEnd);

            if (gpu_fr > 0u) {
                atomic_store(&g_totk_hook_shared.gpu_frame_us,  gpu_fr);
                atomic_store(&g_totk_hook_shared.gpu_shadow_us, gpu_sdw);
                atomic_store(&g_totk_hook_shared.gpu_world_us,  gpu_wld);
                atomic_store(&g_totk_hook_shared.gpu_post_us,   gpu_pst);

                const uint32_t samples = atomic_add(&g_totk_hook_shared.gpu_timer_samples, 1u) + 1u;
                g_totk_hook_shared.gpu_frame_ring_us[(samples - 1u) % TOTK_HOOK_GPU_RING_N] = gpu_fr;

                const uint32_t n = (samples < TOTK_HOOK_GPU_RING_N) ? samples : TOTK_HOOK_GPU_RING_N;
                uint32_t gmn = 0xFFFFFFFFu;
                uint32_t gmx = 0u;
                uint64_t gsum = 0ull;
                for (uint32_t i = 0u; i < n; ++i) {
                    const uint32_t v = g_totk_hook_shared.gpu_frame_ring_us[i];
                    if (v < gmn) gmn = v;
                    if (v > gmx) gmx = v;
                    gsum += v;
                }
                atomic_store(&g_totk_hook_shared.gpu_frame_min_us, gmn);
                atomic_store(&g_totk_hook_shared.gpu_frame_max_us, gmx);
                atomic_store(&g_totk_hook_shared.gpu_frame_avg_us, static_cast<uint32_t>(gsum / n));
            }
        }

        /* Advance GPU timestamp write slot for next frame and clear its mask */
        const uint32_t next_wslot = (cur_wslot + 1u) & (kGpuTimerFrames - 1u);
        atomic_store(&g_ts_written_mask[next_wslot], 0u);
        atomic_store(&g_gpu_write_slot, next_wslot);

        /* 7. Apply effective presentInterval & passive telemetry */
        update_adaptive_governor(frame, window);

        /* 7b. v3.0.0 Save-Safe Lazy Config Load (Frame >= 10 once MountSaveData("save") succeeded) */
        if (frame >= 10ull && g_cfg_load_attempted == 0u && atomic_load(&g_save_mounted) != 0u) {
            g_cfg_load_attempted = 1u;
            uint32_t saved_prof = TOTK_PROFILE_BALANCE;
            uint32_t saved_vols[TOTK_AUDIO_CH_COUNT] = {100u, 100u, 100u, 100u, 100u, 100u};
            if (load_remaster_cfg(&saved_prof, saved_vols)) {
                for (uint32_t c = 0u; c < TOTK_AUDIO_CH_COUNT; ++c) {
                    atomic_store(&g_totk_hook_shared.audio_vol_pct[c], saved_vols[c]);
                }
                atomic_store(&g_audio_dirty, 1u);
                if (atomic_load(&g_totk_hook_shared.desired_gfx_profile) == g_last_applied_profile) {
                    atomic_store(&g_totk_hook_shared.desired_gfx_profile, saved_prof);
                    apply_gfx_profile(saved_prof, false);
                    apply_present_interval_override(window, get_effective_present_iv_override());
                }
            }
        }

        /* 7c. v3.0.0 Apply Unified 3-Preset Graphics Profile on live change (ZERO clock changes!) */
        const uint32_t desired_prof = atomic_load(&g_totk_hook_shared.desired_gfx_profile);
        if (frame >= 2ull && desired_prof < TOTK_PROFILE_COUNT && desired_prof != g_last_applied_profile) {
            apply_gfx_profile(desired_prof, true);
            apply_present_interval_override(window, get_effective_present_iv_override());
        }
    }

    /* 8. Switch-Reflex: Fence Frame N right BEFORE Present (PresentTexture flushes queue!) */
    const uint32_t reflex_on = atomic_load(&g_totk_hook_shared.reflex_mode);
    bool did_fence_cur = false;
    uint32_t fenced_slot = 0u;
    if (reflex_on != 0u) {
        if (queue != nullptr && ensure_reflex_syncs()) {
            fenced_slot = g_reflex_cur_slot & 1u;
            auto *cur_sync = reinterpret_cast<NVNsync *>(g_reflex_sync_obj[fenced_slot]);
            g_real_nvnQueueFenceSync(queue, cur_sync, NVN_SYNC_CONDITION_ALL_GPU_COMMANDS_COMPLETE, 0);
            g_reflex_slot_fenced[fenced_slot] = 1u;
            g_reflex_cur_slot = fenced_slot ^ 1u;
            did_fence_cur = true;
        }
    }

    /* 9. Present Frame N */
    g_real_nvnQueuePresentTexture(queue, window, textureIndex);

    /* 10. Switch-Reflex QD=1: Wait on Frame N-1 fence AFTER Present */
    if (did_fence_cur) {
        const uint32_t prev_slot = fenced_slot ^ 1u;
        if (g_reflex_slot_fenced[prev_slot] != 0u) {
            auto *prev_sync = reinterpret_cast<const NVNsync *>(g_reflex_sync_obj[prev_slot]);
            const uint64_t tw0 = totk_get_system_tick();
            const NVNenum wr = g_real_nvnSyncWait(prev_sync, 50000000ull);
            const uint64_t tw1 = totk_get_system_tick();
            const uint64_t wus = (tw1 > tw0) ? (((tw1 - tw0) * 5ull) / 96ull) : 0ull;
            atomic_store(&g_totk_hook_shared.reflex_sync_wait_us,
                         (wus > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<uint32_t>(wus));
            if (wr == NVN_SYNC_WAIT_RESULT_TIMEOUT_EXPIRED || wr == NVN_SYNC_WAIT_RESULT_FAILED) {
                atomic_add(&g_totk_hook_shared.reflex_timeouts, 1u);
            }
        } else {
            atomic_store(&g_totk_hook_shared.reflex_sync_wait_us, 0u);
        }
    } else {
        atomic_store(&g_totk_hook_shared.reflex_sync_wait_us, 0u);
    }

    /* 11. Post-Present Reflex Hybrid Pacer (sleeps AFTER Present+Wait, wakes right before Frame N+1 input!) */
    hybrid_pace_after_present(draws_this_frame, rts_this_frame);
}

static void hook_nvnCommandBufferBeginRecording(NVNcommandBuffer *cmdBuf) {
    cmdbuf_reset_all(cmdBuf);
    g_real_nvnCommandBufferBeginRecording(cmdBuf);
}

static uint64_t hook_nvnCommandBufferEndRecording(NVNcommandBuffer *cmdBuf) {
    CmdBufStateSlot *slot = cmdbuf_find_slot(cmdBuf);
    if (slot != nullptr) {
        if (atomic_load(&slot->had_rt_bind) != 0u &&
            atomic_load(&g_totk_hook_shared.prof_enabled) != 0u &&
            atomic_load(&g_totk_hook_shared.gpu_timer_enabled) != 0u &&
            __atomic_load_n(&g_gpu_timer_init_state, __ATOMIC_ACQUIRE) == 2u)
        {
            const uint32_t cur_pass = atomic_load(&slot->active_pass);
            const uint32_t fslot = atomic_load(&g_gpu_write_slot) & (kGpuTimerFrames - 1u);
            const uint32_t fmask = atomic_load(&g_ts_written_mask[fslot]);
            if (cur_pass == kPassShadow) {
                emit_gpu_timestamp(cmdBuf, kTsShadowEnd, false);
            } else if (cur_pass == kPassWorld && (fmask & (1u << kTsPostStart)) == 0u) {
                emit_gpu_timestamp(cmdBuf, kTsWorldEnd, false);
            } else if (cur_pass == kPassPost && (fmask & (1u << kTsPostStart)) != 0u) {
                emit_gpu_timestamp(cmdBuf, kTsPostEnd, false);
            }
            emit_gpu_timestamp(cmdBuf, kTsFrameEnd, false);
        }
        atomic_store(&slot->skipping, 0u);
        atomic_store(&slot->active_pass, static_cast<uint32_t>(kPassNone));
        atomic_store(&slot->had_rt_bind, 0u);
    }
    return g_real_nvnCommandBufferEndRecording(cmdBuf);
}

static void hook_nvnCommandBufferSetRenderTargets(
    NVNcommandBuffer *cmdBuf,
    int numColors,
    const NVNtexture * const *colors,
    const NVNtextureView * const *colorViews,
    const NVNtexture *depthStencil,
    const NVNtextureView *depthStencilView)
{
    CmdBufStateSlot *cb_slot = cmdbuf_find_or_alloc_slot(cmdBuf);
    atomic_store(&cb_slot->skipping, 0u);

    const bool prof = (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u);
    const uint32_t amort_mode = get_effective_shadow_amort();
    const bool gpu_timer_on = prof && (atomic_load(&g_totk_hook_shared.gpu_timer_enabled) != 0u);

    if (prof) {
        atomic_add(&g_acc_rt_switches, 1u);
    }

    /*
     * 1. Inspect depth-only 2D_ARRAY shadow target FIRST so hardware GPU pass timers
     *    accurately capture v1.4.3 4-layer (720x720x4) & v1.0.0 3-layer (680x680x3)
     *    sun shadows even if an earlier env/sky color+depth pass ran first!
     */
    bool is_shadow_array = false;
    bool is_sun_shadow   = false;
    bool skip_slice      = false;
    int  sun_min_layer   = -1;

    if ((prof || amort_mode != 0u) &&
        numColors == 0 &&
        depthStencil != nullptr &&
        depthStencilView != nullptr &&
        g_real_nvnTextureGetTarget != nullptr &&
        g_real_nvnTextureGetWidth != nullptr &&
        g_real_nvnTextureGetHeight != nullptr &&
        g_real_nvnTextureGetDepth != nullptr &&
        g_real_nvnTextureGetFormat != nullptr &&
        g_real_nvnTextureViewGetLayers != nullptr)
    {
        if (g_real_nvnTextureGetTarget(depthStencil) == NVN_TEXTURE_TARGET_2D_ARRAY) {
            const NVNenum fmt = g_real_nvnTextureGetFormat(depthStencil);
            const int w = g_real_nvnTextureGetWidth(depthStencil);
            const int h = g_real_nvnTextureGetHeight(depthStencil);
            const int d = g_real_nvnTextureGetDepth(depthStencil);
            const uint32_t min_dim = atomic_load(&g_totk_hook_shared.shadow_min_dim);
            const uint32_t max_dim = atomic_load(&g_totk_hook_shared.shadow_max_dim);

            if (is_depth_nvn_format(fmt) &&
                w == h && w >= 256 && w <= 2048 &&
                d >= 2 && d <= 6)
            {
                int min_layer = 0;
                int num_layers = 0;
                if (g_real_nvnTextureViewGetLayers(depthStencilView, &min_layer, &num_layers) &&
                    num_layers == 1 && min_layer >= 0 && min_layer < d)
                {
                    is_shadow_array = true;
                    atomic_add(&g_acc_shadow_passes, 1u);

                    /*
                     * Directional sun DepthShadowArray:
                     *   - v1.0.0: layers == 3 (680x680x3 or 1024x1024x3)
                     *   - v1.4.3: layers == 4 (720x720x4, C0..C3)
                     * Point/spot/cube shadows (layers == 2 or 6, e.g. 512x512x2) are NEVER amortized!
                     */
                    if ((d == 3 || d == 4) && min_layer < 4 &&
                        static_cast<uint32_t>(w) >= min_dim &&
                        static_cast<uint32_t>(w) <= max_dim)
                    {
                        is_sun_shadow = true;
                        sun_min_layer = min_layer;
                        atomic_store(&g_totk_hook_shared.sun_sdw_width,     static_cast<uint32_t>(w));
                        atomic_store(&g_totk_hook_shared.sun_sdw_height,    static_cast<uint32_t>(h));
                        atomic_store(&g_totk_hook_shared.sun_sdw_layers,    static_cast<uint32_t>(d));
                        atomic_store(&g_totk_hook_shared.shadow_tex_width,  static_cast<uint32_t>(w));
                        atomic_store(&g_totk_hook_shared.shadow_tex_height, static_cast<uint32_t>(h));
                        atomic_store(&g_totk_hook_shared.shadow_tex_layers, static_cast<uint32_t>(d));
                        atomic_add(&g_acc_sun_sdw_passes, 1u);

                        if (amort_mode != 0u) {
                            const uint64_t f = atomic_load(&g_totk_hook_shared.frame_idx);
                            if (amort_mode == 1u) {
                                /*
                                 * Staggered sun amortization (layers 3 or 4):
                                 *   C0: 1x every frame
                                 *   C1: 2x (f % 2 == 0)
                                 *   C2: 4x (f % 4 == 1)
                                 *   C3: 4x (f % 4 == 3)
                                 */
                                if (min_layer == 1) {
                                    skip_slice = ((f & 1ull) != 0ull);
                                } else if (min_layer == 2) {
                                    skip_slice = ((f & 3ull) != 1ull);
                                } else if (min_layer == 3) {
                                    skip_slice = ((f & 3ull) != 3ull);
                                }
                            } else if (amort_mode == 2u) {
                                /* Alternating mid/far: C0@1x, C1 even, C2 odd, C3@4x */
                                if (min_layer == 1) {
                                    skip_slice = ((f & 1ull) != 0ull);
                                } else if (min_layer == 2) {
                                    skip_slice = ((f & 1ull) == 0ull);
                                } else if (min_layer == 3) {
                                    skip_slice = ((f & 3ull) != 3ull);
                                }
                            } else if (amort_mode == 3u) {
                                /*
                                 * v2.2 Zero-Visual-Diff Far-Cascade Amortization:
                                 *   C0 (near 0-25m)   : 100% EVERY frame (1x)
                                 *   C1 (mid 25-90m)   : 100% EVERY frame (1x)
                                 *   C2 (far 100-250m) : every 2nd frame ((f & 1) == 0)
                                 *   C3 (horizon 250m+): every 4th frame ((f & 3) == 0)
                                 */
                                if (min_layer == 2) {
                                    skip_slice = ((f & 1ull) != 0ull);
                                } else if (min_layer == 3) {
                                    skip_slice = ((f & 3ull) != 0ull);
                                }
                            }
                        }
                    } else {
                        /* Point-light / spot / cubemap shadow array (layers == 2 or 6): never skip! */
                        atomic_add(&g_acc_point_sdw_passes, 1u);
                        if (atomic_load(&g_totk_hook_shared.sun_sdw_layers) == 0u) {
                            atomic_store(&g_totk_hook_shared.shadow_tex_width,  static_cast<uint32_t>(w));
                            atomic_store(&g_totk_hook_shared.shadow_tex_height, static_cast<uint32_t>(h));
                            atomic_store(&g_totk_hook_shared.shadow_tex_layers, static_cast<uint32_t>(d));
                        }
                    }
                }
            }
        }
    }

    /*
     * 2. Emit hardware NVN GPU timestamps across Frame / Shadow / World / Post passes.
     *    Genuine 2D_ARRAY shadow passes ALWAYS capture kTsShadowStart..kTsShadowEnd
     *    even if an early cubemap/sky color+depth pass ran before shadows, while late
     *    non-array UI 3D depth passes NEVER corrupt Shadow or World!
     */
    if (gpu_timer_on && ensure_gpu_timer_pool()) {
        const uint32_t prev_pass = atomic_load(&cb_slot->active_pass);
        const uint32_t fslot = atomic_load(&g_gpu_write_slot) & (kGpuTimerFrames - 1u);
        const uint32_t fmask = atomic_load(&g_ts_written_mask[fslot]);

        GpuPassKind new_pass = kPassNone;
        if (numColors == 0 && depthStencil != nullptr) {
            if (is_shadow_array) {
                new_pass = kPassShadow;
            } else if ((fmask & ((1u << kTsWorldStart) | (1u << kTsShadowStart))) == 0u) {
                new_pass = kPassShadow;
            }
        } else if (numColors > 0 && depthStencil != nullptr) {
            new_pass = kPassWorld;
        } else if (numColors > 0 && depthStencil == nullptr) {
            new_pass = kPassPost;
        }

        /* Emit TS_FRAME_START once on the very first RT bind of the frame */
        emit_gpu_timestamp(cmdBuf, kTsFrameStart, true);

        /* Close previous pass when switching pass categories */
        if (prev_pass != static_cast<uint32_t>(new_pass)) {
            if (prev_pass == kPassShadow) {
                emit_gpu_timestamp(cmdBuf, kTsShadowEnd, false);
            } else if (prev_pass == kPassWorld && (fmask & (1u << kTsPostStart)) == 0u) {
                emit_gpu_timestamp(cmdBuf, kTsWorldEnd, false);
            } else if (prev_pass == kPassPost && (fmask & (1u << kTsPostStart)) != 0u) {
                emit_gpu_timestamp(cmdBuf, kTsPostEnd, false);
            }
        }

        /* Start new pass timer */
        if (new_pass == kPassShadow) {
            emit_gpu_timestamp(cmdBuf, kTsShadowStart, true);
        } else if (new_pass == kPassWorld && (fmask & (1u << kTsPostStart)) == 0u) {
            emit_gpu_timestamp(cmdBuf, kTsWorldStart, true);
        } else if (new_pass == kPassPost && (fmask & (1u << kTsWorldStart)) != 0u) {
            emit_gpu_timestamp(cmdBuf, kTsPostStart, true);
        }

        atomic_store(&cb_slot->active_pass, static_cast<uint32_t>(new_pass));
        atomic_store(&cb_slot->had_rt_bind, 1u);
    }

    /* 3. Execute directional sun cascade skip or record update */
    if (is_sun_shadow && sun_min_layer >= 0 && sun_min_layer < 4) {
        if (skip_slice) {
            atomic_store(&cb_slot->cascade_idx, static_cast<uint32_t>(sun_min_layer));
            atomic_store(&cb_slot->skipping, 1u);
            atomic_add(&g_totk_hook_shared.shadow_cascade_skips[sun_min_layer], 1u);
            atomic_add(&g_acc_shadow_skips, 1u);

            g_real_nvnCommandBufferSetRenderTargets(cmdBuf, 0, nullptr, nullptr, nullptr, nullptr);
            if (g_real_nvnCommandBufferSetScissor != nullptr) {
                g_real_nvnCommandBufferSetScissor(cmdBuf, 0, 0, 0, 0);
            }
            return;
        } else {
            atomic_add(&g_totk_hook_shared.shadow_cascade_updates[sun_min_layer], 1u);
        }
    }

    g_real_nvnCommandBufferSetRenderTargets(cmdBuf, numColors, colors, colorViews, depthStencil, depthStencilView);
}

static void hook_nvnCommandBufferClearDepthStencil(
    NVNcommandBuffer *cmdBuf,
    float depthValue,
    NVNboolean depthMask,
    int stencilValue,
    int stencilMask)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_clear_depth, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferClearDepthStencil(cmdBuf, depthValue, depthMask, stencilValue, stencilMask);
}

static void hook_nvnCommandBufferSetScissor(NVNcommandBuffer *cmdBuf, int x, int y, int w, int h) {
    if (cmdbuf_is_skipping(cmdBuf)) {
        g_real_nvnCommandBufferSetScissor(cmdBuf, 0, 0, 0, 0);
        return;
    }
    g_real_nvnCommandBufferSetScissor(cmdBuf, x, y, w, h);
}

static void hook_nvnCommandBufferDrawElements(
    NVNcommandBuffer *cmdBuf, NVNenum mode, NVNenum type, int count, NVNbufferAddress indexBuffer)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_draw_calls, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferDrawElements(cmdBuf, mode, type, count, indexBuffer);
}

static void hook_nvnCommandBufferDrawElementsBaseVertex(
    NVNcommandBuffer *cmdBuf, NVNenum mode, NVNenum type, int count, NVNbufferAddress indexBuffer, int baseVertex)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_draw_calls, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferDrawElementsBaseVertex(cmdBuf, mode, type, count, indexBuffer, baseVertex);
}

static void hook_nvnCommandBufferDrawElementsInstanced(
    NVNcommandBuffer *cmdBuf, NVNenum mode, NVNenum type, int count,
    NVNbufferAddress indexBuffer, int baseVertex, int baseInstance, int instanceCount)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_draw_calls, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferDrawElementsInstanced(
        cmdBuf, mode, type, count, indexBuffer, baseVertex, baseInstance, instanceCount);
}

static void hook_nvnCommandBufferDrawArrays(NVNcommandBuffer *cmdBuf, NVNenum mode, int first, int count) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_draw_calls, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferDrawArrays(cmdBuf, mode, first, count);
}

static void hook_nvnCommandBufferDrawArraysInstanced(
    NVNcommandBuffer *cmdBuf, NVNenum mode, int first, int count, int baseInstance, int instanceCount)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_draw_calls, 1u);
    }
    if (cmdbuf_is_skipping(cmdBuf)) {
        return;
    }
    g_real_nvnCommandBufferDrawArraysInstanced(cmdBuf, mode, first, count, baseInstance, instanceCount);
}

static void hook_nvnCommandBufferReportCounter(
    NVNcommandBuffer *cmdBuf, NVNenum counter, NVNbufferAddress buffer)
{
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_acc_report_counter, 1u);
    }
    g_real_nvnCommandBufferReportCounter(cmdBuf, counter, buffer);
}

static void hook_nvnTextureBuilderSetSize2D(NVNtextureBuilder *builder, int width, int height) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.tex_size2d_calls, 1u);
    }
    g_real_nvnTextureBuilderSetSize2D(builder, width, height);
}

static void hook_nvnTextureBuilderSetSize3D(NVNtextureBuilder *builder, int width, int height, int depth) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.tex_size3d_calls, 1u);
    }
    g_real_nvnTextureBuilderSetSize3D(builder, width, height, depth);
}

static void hook_nvnTextureBuilderSetTarget(NVNtextureBuilder *builder, NVNenum target) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.tex_target_calls, 1u);
    }
    g_real_nvnTextureBuilderSetTarget(builder, target);
}

static size_t hook_nvnTextureGetStorageSize(const NVNtexture *texture) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.tex_storage_size_calls, 1u);
    }
    return g_real_nvnTextureGetStorageSize(texture);
}

static NVNboolean hook_nvnTextureInitialize(NVNtexture *texture, const NVNtextureBuilder *builder) {
    const NVNboolean ok = g_real_nvnTextureInitialize(texture, builder);
    if (ok && atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        audit_texture_gob(texture);
    }
    return ok;
}

static void hook_nvnSamplerBuilderSetMaxAnisotropy(NVNsamplerBuilder *builder, float maxAniso) {
    atomic_add(&g_totk_hook_shared.samplers_created_aniso, 1u);
    const uint32_t mode = atomic_load(&g_totk_hook_shared.enable_af16x);
    if (mode == 1u) {
        maxAniso = 16.0f;
    } else if (mode == 2u) {
        maxAniso = 8.0f;
    } else if (mode == 3u) {
        maxAniso = 4.0f;
    }
    g_real_nvnSamplerBuilderSetMaxAnisotropy(builder, maxAniso);
}

static void hook_nvnSamplerBuilderSetLodBias(NVNsamplerBuilder *builder, float bias) {
    atomic_add(&g_totk_hook_shared.samplers_created_lodbias, 1u);
    if (atomic_load(&g_totk_hook_shared.lod_bias_override) != 0u) {
        bias = atomic_load_f32(&g_totk_hook_shared.lod_bias_f32);
    } else if (atomic_load(&g_totk_hook_shared.terrain_lod_bias_override) != 0u &&
               builder != nullptr &&
               g_real_nvnSamplerBuilderGetMinMagFilter != nullptr &&
               g_real_nvnSamplerBuilderGetWrapMode != nullptr &&
               g_real_nvnSamplerBuilderGetLodClamp != nullptr)
    {
        /*
         * Verified against TotK v1.0.0 main @ 0x00030c04..0x00030c68:
         * agl ALWAYS calls SetMinMagFilter, SetWrapMode, and SetLodClamp BEFORE SetLodBias!
         * Selectively sharpen ONLY tiled mipmapped world/terrain samplers (REPEAT/MIRRORED_REPEAT
         * on S & T + linear mipmapped filter + maxLod > minLod + 0.5), leaving bloom, SSAO,
         * reflections, shadows, and UI CLAMP_TO_EDGE samplers 100% untouched!
         */
        NVNenum min_f = 0, mag_f = 0;
        NVNenum ws = 0, wt = 0, wr = 0;
        float min_lod = 0.0f, max_lod = 0.0f;
        g_real_nvnSamplerBuilderGetMinMagFilter(builder, &min_f, &mag_f);
        g_real_nvnSamplerBuilderGetWrapMode(builder, &ws, &wt, &wr);
        g_real_nvnSamplerBuilderGetLodClamp(builder, &min_lod, &max_lod);

        const bool mip_linear =
            (min_f == NVN_MIN_FILTER_LINEAR_MIPMAP_LINEAR || min_f == NVN_MIN_FILTER_LINEAR_MIPMAP_NEAREST) &&
            (mag_f == NVN_MAG_FILTER_LINEAR);
        const bool tiled_uv =
            (ws == NVN_WRAP_MODE_REPEAT || ws == NVN_WRAP_MODE_MIRRORED_REPEAT) &&
            (wt == NVN_WRAP_MODE_REPEAT || wt == NVN_WRAP_MODE_MIRRORED_REPEAT);
        if (mip_linear && tiled_uv && (max_lod > min_lod + 0.5f)) {
            bias = atomic_load_f32(&g_totk_hook_shared.terrain_lod_bias_f32);
            atomic_add(&g_totk_hook_shared.terrain_samplers_biased, 1u);
        }
    }
    g_real_nvnSamplerBuilderSetLodBias(builder, bias);
}

static void hook_nvnWindowSetPresentInterval(NVNwindow *window, int presentInterval) {
    g_last_game_present_iv = presentInterval;
    const int32_t ov = get_effective_present_iv_override();
    const int32_t effective = compute_effective_interval(presentInterval, ov);
    g_last_applied_override = ov;
    atomic_store(&g_totk_hook_shared.active_present_interval, static_cast<uint32_t>(effective));
    g_real_nvnWindowSetPresentInterval(window, effective);
}

static void hook_nvnWindowBuilderSetTextures(
    NVNwindowBuilder *builder, int numTextures, NVNtexture * const *textures)
{
    if (atomic_load(&g_totk_hook_shared.triple_buffer_override) == 3u &&
        numTextures == 2 && textures != nullptr && textures[2] != nullptr) {
        numTextures = 3;
    }
    atomic_store(&g_totk_hook_shared.swapchain_tex_count, static_cast<uint32_t>(numTextures));
    g_real_nvnWindowBuilderSetTextures(builder, numTextures, textures);
}

static NVNboolean hook_nvnProgramSetShaders(NVNprogram *program, int count, const NVNshaderData *stageData) {
    if (atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.shader_programs_bound, 1u);
    }
    return g_real_nvnProgramSetShaders(program, count, stageData);
}

static NVNboolean hook_nvnMemoryPoolInitialize(NVNmemoryPool *pool, const NVNmemoryPoolBuilder *builder) {
    const NVNboolean ok = g_real_nvnMemoryPoolInitialize(pool, builder);
    if (ok && atomic_load(&g_totk_hook_shared.prof_enabled) != 0u) {
        atomic_add(&g_totk_hook_shared.mem_pools_created, 1u);
        if (g_real_nvnMemoryPoolGetSize != nullptr) {
            const uint64_t sz = static_cast<uint64_t>(g_real_nvnMemoryPoolGetSize(pool));
            atomic_add(&g_totk_hook_shared.total_mem_pool_bytes, sz);
            uint64_t cur_max = atomic_load(&g_totk_hook_shared.max_mem_pool_bytes);
            while (sz > cur_max) {
                if (__atomic_compare_exchange_n(
                        &g_totk_hook_shared.max_mem_pool_bytes, &cur_max, sz,
                        true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                    break;
                }
            }
        }
    }
    return ok;
}

/* Intercept table entry for nvnDeviceGetProcAddress */
struct NvnHookEntry {
    const char *name;
    PFNNVNGENERICFUNCPTRPROC *real_slot;
    PFNNVNGENERICFUNCPTRPROC hook_fn;
};

static const NvnHookEntry kHookTable[] = {
    { "nvnDeviceInitialize",                      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnDeviceInitialize),                      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnDeviceInitialize) },
    { "nvnQueuePresentTexture",                   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnQueuePresentTexture),                   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnQueuePresentTexture) },
    { "nvnCommandBufferBeginRecording",           reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferBeginRecording),           reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferBeginRecording) },
    { "nvnCommandBufferEndRecording",             reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferEndRecording),             reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferEndRecording) },
    { "nvnCommandBufferSetRenderTargets",         reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferSetRenderTargets),         reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferSetRenderTargets) },
    { "nvnCommandBufferClearDepthStencil",        reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferClearDepthStencil),        reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferClearDepthStencil) },
    { "nvnCommandBufferSetScissor",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferSetScissor),               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferSetScissor) },
    { "nvnCommandBufferDrawElements",             reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferDrawElements),             reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferDrawElements) },
    { "nvnCommandBufferDrawElementsBaseVertex",   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferDrawElementsBaseVertex),   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferDrawElementsBaseVertex) },
    { "nvnCommandBufferDrawElementsInstanced",    reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferDrawElementsInstanced),    reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferDrawElementsInstanced) },
    { "nvnCommandBufferDrawArrays",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferDrawArrays),               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferDrawArrays) },
    { "nvnCommandBufferDrawArraysInstanced",      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferDrawArraysInstanced),      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferDrawArraysInstanced) },
    { "nvnCommandBufferReportCounter",            reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnCommandBufferReportCounter),            reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnCommandBufferReportCounter) },
    { "nvnTextureBuilderSetSize2D",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureBuilderSetSize2D),               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnTextureBuilderSetSize2D) },
    { "nvnTextureBuilderSetSize3D",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureBuilderSetSize3D),               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnTextureBuilderSetSize3D) },
    { "nvnTextureBuilderSetTarget",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureBuilderSetTarget),               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnTextureBuilderSetTarget) },
    { "nvnTextureInitialize",                     reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureInitialize),                     reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnTextureInitialize) },
    { "nvnTextureGetStorageSize",                 reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetStorageSize),                 reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnTextureGetStorageSize) },
    { "nvnSamplerBuilderSetMaxAnisotropy",        reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSamplerBuilderSetMaxAnisotropy),        reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnSamplerBuilderSetMaxAnisotropy) },
    { "nvnSamplerBuilderSetLodBias",              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSamplerBuilderSetLodBias),              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnSamplerBuilderSetLodBias) },
    { "nvnWindowSetPresentInterval",              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnWindowSetPresentInterval),              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnWindowSetPresentInterval) },
    { "nvnWindowBuilderSetTextures",              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnWindowBuilderSetTextures),              reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnWindowBuilderSetTextures) },
    { "nvnProgramSetShaders",                     reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnProgramSetShaders),                     reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnProgramSetShaders) },
    { "nvnMemoryPoolInitialize",                  reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolInitialize),                  reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnMemoryPoolInitialize) },
};

/* Passive NVN getters & pool builder helpers cached during nvnLoadCProcs */
struct NvnHelperEntry {
    const char *name;
    PFNNVNGENERICFUNCPTRPROC *real_slot;
};

static const NvnHelperEntry kHelperTable[] = {
    { "nvnDeviceGetTimestampInNanoseconds", reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnDeviceGetTimestampInNanoseconds) },
    { "nvnMemoryPoolBuilderSetDefaults",    reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolBuilderSetDefaults) },
    { "nvnMemoryPoolBuilderSetDevice",      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolBuilderSetDevice) },
    { "nvnMemoryPoolBuilderSetFlags",       reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolBuilderSetFlags) },
    { "nvnMemoryPoolBuilderSetStorage",     reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolBuilderSetStorage) },
    { "nvnMemoryPoolMap",                   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolMap) },
    { "nvnMemoryPoolGetBufferAddress",      reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolGetBufferAddress) },
    { "nvnMemoryPoolGetSize",               reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnMemoryPoolGetSize) },
    { "nvnTextureGetWidth",                 reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetWidth) },
    { "nvnTextureGetHeight",                reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetHeight) },
    { "nvnTextureGetDepth",                 reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetDepth) },
    { "nvnTextureGetLevels",                reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetLevels) },
    { "nvnTextureGetFormat",                reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetFormat) },
    { "nvnTextureGetTarget",                reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureGetTarget) },
    { "nvnTextureViewGetLayers",            reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnTextureViewGetLayers) },
    { "nvnSamplerBuilderGetMinMagFilter",   reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSamplerBuilderGetMinMagFilter) },
    { "nvnSamplerBuilderGetWrapMode",       reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSamplerBuilderGetWrapMode) },
    { "nvnSamplerBuilderGetLodClamp",       reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSamplerBuilderGetLodClamp) },
    { "nvnSyncInitialize",                  reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSyncInitialize) },
    { "nvnSyncFinalize",                    reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSyncFinalize) },
    { "nvnQueueFenceSync",                  reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnQueueFenceSync) },
    { "nvnSyncWait",                        reinterpret_cast<PFNNVNGENERICFUNCPTRPROC *>(&g_real_nvnSyncWait) },
};

static PFNNVNGENERICFUNCPTRPROC hook_nvnDeviceGetProcAddress(const NVNdevice *device, const char *name) {
    if (g_real_nvnDeviceGetProcAddress == nullptr || name == nullptr) {
        return nullptr;
    }

    PFNNVNGENERICFUNCPTRPROC real_fn = g_real_nvnDeviceGetProcAddress(device, name);
    if (real_fn == nullptr) {
        return nullptr;
    }

    atomic_add(&g_totk_hook_shared.nvn_procs_resolved, 1u);

    if (device != nullptr) {
        if (g_nvn_device == nullptr) {
            g_nvn_device = const_cast<NVNdevice *>(device);
        }
        const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
        if ((flags & TOTK_INIT_FLAG_NVN_PROCS_LOADED) == 0u) {
            atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_NVN_PROCS_LOADED);
        }
    }

    for (size_t i = 0u; i < sizeof(kHelperTable) / sizeof(kHelperTable[0]); ++i) {
        if (streq(name, kHelperTable[i].name)) {
            atomic_store(kHelperTable[i].real_slot, real_fn);
            return real_fn;
        }
    }

    for (size_t i = 0u; i < sizeof(kHookTable) / sizeof(kHookTable[0]); ++i) {
        if (streq(name, kHookTable[i].name)) {
            const PFNNVNGENERICFUNCPTRPROC prev = atomic_xchg(kHookTable[i].real_slot, real_fn);
            if (prev == nullptr) {
                atomic_add(&g_totk_hook_shared.nvn_hooks_installed, 1u);
            }
            return kHookTable[i].hook_fn;
        }
    }

    return real_fn;
}

template <typename FnPtr>
static void patch_v100_bss_slot(uint64_t main_base, uint64_t bss_off, FnPtr *real_out, FnPtr hook_fn) {
    auto *slot = reinterpret_cast<FnPtr *>(main_base + bss_off);
    FnPtr cur = atomic_load(slot);
    if (cur != nullptr && cur != hook_fn) {
        atomic_store(real_out, cur);
        atomic_store(slot, hook_fn);
        atomic_add(&g_totk_hook_shared.nvn_hooks_installed, 1u);
    }
}

template <typename FnPtr>
static void capture_v100_bss_slot(uint64_t main_base, uint64_t bss_off, FnPtr *real_out) {
    auto *slot = reinterpret_cast<FnPtr *>(main_base + bss_off);
    FnPtr cur = atomic_load(slot);
    if (cur != nullptr && atomic_load(real_out) == nullptr) {
        atomic_store(real_out, cur);
    }
}

} /* namespace */

/* ==================== SUBSDK LIFECYCLE & EXPORTED SYMBOLS ==================== */

extern "C" __attribute__((visibility("hidden"))) void totk_hook_init(void) {
    const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_INIT_CALLED);
    ensure_discovered();
}

extern "C" __attribute__((visibility("hidden"))) void totk_hook_fini(void) {
    /* Clean no-op on process teardown */
}

/*
 * Exported nn::oe::SetCpuBoostMode(nn::oe::CpuBoostMode) interposition:
 * Intercepts all 6 main callers (v1.0.0 & v1.4.3), tracks exact FastLoad
 * (1785 MHz) loading durations (last_load_ms, total_load_ms, load_count),
 * and honors live cpu_boost_override!
 */
extern "C" __attribute__((visibility("default")))
void _ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE(int mode) {
    ensure_discovered();
    atomic_add(&g_totk_hook_shared.boost_mode_calls, 1u);

    const int32_t prev_req = g_game_requested_boost;
    g_game_requested_boost = (mode != 0) ? 1 : 0;

    const uint64_t now = totk_get_system_tick();
    if (mode != 0 && prev_req == 0) {
        g_fast_load_start_tick = now;
        atomic_add(&g_totk_hook_shared.load_count, 1u);
    } else if (mode == 0 && prev_req != 0 && g_fast_load_start_tick != 0ull && now > g_fast_load_start_tick) {
        /* 19,200,000 Hz -> milliseconds: delta / 19200 */
        const uint64_t ms = (now - g_fast_load_start_tick) / 19200ull;
        const uint32_t ms32 = (ms > 0xFFFFFFFFull) ? 0xFFFFFFFFu : static_cast<uint32_t>(ms);
        atomic_store(&g_totk_hook_shared.last_load_ms, ms32);
        atomic_add(&g_totk_hook_shared.total_load_ms, ms32);
        g_fast_load_start_tick = 0ull;
    }

    /* 100% pure passthrough of game's stock CpuBoostMode (NO mod-driven OC/boost override!) */
    atomic_store(&g_totk_hook_shared.in_fast_load, static_cast<uint32_t>(mode != 0 ? 1 : 0));

    if (g_sdk_SetCpuBoostMode != nullptr) {
        g_sdk_SetCpuBoostMode(mode);
    }
}

/* ==================== v3.0.0 EXPORTED nn::audio INTERPOSITION HOOKS ==================== */

extern "C" __attribute__((visibility("default")))
void _ZN2nn5audio17SetFinalMixVolumeEPNS0_12FinalMixTypeEf(void *finalMix, float volume) {
    ensure_discovered();
    atomic_add(&g_totk_hook_shared.audio_hook_calls, 1u);
    g_audio_final_mix_ptr  = finalMix;
    g_audio_final_game_vol = volume;
    const float mult = audio_pct_to_gain(atomic_load(&g_totk_hook_shared.audio_vol_pct[TOTK_AUDIO_CH_MASTER]));
    if (g_sdk_audio_SetFinalMixVolume != nullptr) {
        g_sdk_audio_SetFinalMixVolume(finalMix, volume * mult);
    }
}

extern "C" __attribute__((visibility("default")))
void _ZN2nn5audio15SetSubMixVolumeEPNS0_10SubMixTypeEf(void *subMix, float volume) {
    ensure_discovered();
    atomic_add(&g_totk_hook_shared.audio_hook_calls, 1u);
    float mult = 1.0f;
    if (!__atomic_test_and_set(&g_audio_lock, __ATOMIC_ACQUIRE)) {
        AudioSubMixTrack *tr = audio_find_or_add_track_locked(subMix);
        if (tr != nullptr) {
            tr->game_vol = volume;
            if (tr->category == 0xFFu) {
                audio_refresh_from_aal_busmgr_locked();
            }
            mult = audio_compute_submix_mult_locked(tr);
        }
        __atomic_clear(&g_audio_lock, __ATOMIC_RELEASE);
    }
    if (g_sdk_audio_SetSubMixVolume != nullptr) {
        g_sdk_audio_SetSubMixVolume(subMix, volume * mult);
    }
}

extern "C" __attribute__((visibility("default")))
void _ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeES4_(
    void *config, void *srcSubMix, void *dstSubMix)
{
    ensure_discovered();
    if (!__atomic_test_and_set(&g_audio_lock, __ATOMIC_ACQUIRE)) {
        AudioSubMixTrack *tr = audio_find_or_add_track_locked(srcSubMix);
        if (tr != nullptr) {
            tr->parent_ptr      = dstSubMix;
            tr->parent_is_final = 0u;
        }
        atomic_store(&g_audio_dirty, 1u);
        __atomic_clear(&g_audio_lock, __ATOMIC_RELEASE);
    }
    if (g_sdk_audio_SetSubMixDestSub != nullptr) {
        g_sdk_audio_SetSubMixDestSub(config, srcSubMix, dstSubMix);
    }
}

extern "C" __attribute__((visibility("default")))
void _ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeEPNS0_12FinalMixTypeE(
    void *config, void *srcSubMix, void *dstFinalMix)
{
    ensure_discovered();
    if (!__atomic_test_and_set(&g_audio_lock, __ATOMIC_ACQUIRE)) {
        if (dstFinalMix != nullptr) {
            g_audio_final_mix_ptr = dstFinalMix;
        }
        AudioSubMixTrack *tr = audio_find_or_add_track_locked(srcSubMix);
        if (tr != nullptr) {
            tr->parent_ptr      = nullptr;
            tr->parent_is_final = 1u;
        }
        atomic_store(&g_audio_dirty, 1u);
        __atomic_clear(&g_audio_lock, __ATOMIC_RELEASE);
    }
    if (g_sdk_audio_SetSubMixDestFin != nullptr) {
        g_sdk_audio_SetSubMixDestFin(config, srcSubMix, dstFinalMix);
    }
}

extern "C" __attribute__((visibility("default")))
uint32_t _ZN2nn5audio26RequestUpdateAudioRendererENS0_19AudioRendererHandleEPKNS0_19AudioRendererConfigE(
    uint64_t handle, const void *config)
{
    ensure_discovered();
    audio_sync_all_volumes_on_audio_thread();
    if (g_sdk_audio_RequestUpdate != nullptr) {
        return g_sdk_audio_RequestUpdate(handle, config);
    }
    return 0u;
}

extern "C" __attribute__((visibility("default")))
uint32_t totk_ui_get_audio_volume(uint32_t channel) {
    ensure_discovered();
    if (channel >= TOTK_AUDIO_CH_COUNT) {
        return 100u;
    }
    return atomic_load(&g_totk_hook_shared.audio_vol_pct[channel]);
}

extern "C" __attribute__((visibility("default")))
void totk_ui_set_audio_volume(uint32_t channel, uint32_t pct) {
    ensure_discovered();
    if (channel >= TOTK_AUDIO_CH_COUNT) {
        return;
    }
    if (pct > 100u) pct = 100u;
    pct = (pct / 10u) * 10u;
    atomic_store(&g_totk_hook_shared.audio_vol_pct[channel], pct);
    atomic_store(&g_audio_dirty, 1u);
    (void)save_remaster_cfg(atomic_load(&g_totk_hook_shared.desired_gfx_profile));
}

/*
 * Save-mount lifecycle interposition (v1.0.0 & v1.4.3 main PLT):
 * Tracks exact MountSaveData("save") / Unmount("save") state so save:/totk_remaster.cfg
 * NEVER triggers nn::fs ResultMountNameNotFound abort!
 */
extern "C" __attribute__((visibility("default")))
uint32_t _ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE(const char *name, const void *uid) {
    ensure_discovered();
    if (g_sdk_fs_MountSaveData == nullptr) {
        return 0xFFFFFFFFu;
    }
    const uint32_t rc = g_sdk_fs_MountSaveData(name, uid);
    if (rc == 0u && name != nullptr && streq(name, kRemasterSaveMount)) {
        atomic_store(&g_save_mounted, 1u);
        atomic_store(&g_totk_hook_shared.save_mount_ready, 1u);
    }
    return rc;
}

extern "C" __attribute__((visibility("default")))
void _ZN2nn2fs7UnmountEPKc(const char *name) {
    ensure_discovered();
    if (name != nullptr && streq(name, kRemasterSaveMount)) {
        atomic_store(&g_save_mounted, 0u);
        atomic_store(&g_totk_hook_shared.save_mount_ready, 0u);
    }
    if (g_sdk_fs_Unmount != nullptr) {
        g_sdk_fs_Unmount(name);
    }
}

/*
 * Clean C-ABI UISystemOptionScreen callback hooks (ready for ExeFS_RE_Specialist UI wiring):
 */
extern "C" __attribute__((visibility("default")))
void totk_ui_on_options_open(void) {
    ensure_discovered();
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
    probe_cpu_mhz_and_oc(true, 0u, 0u, false);
}

extern "C" __attribute__((visibility("default")))
uint32_t totk_ui_get_profile(void) {
    ensure_discovered();
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
    return atomic_load(&g_totk_hook_shared.desired_gfx_profile);
}

extern "C" __attribute__((visibility("default")))
void totk_ui_set_profile(uint32_t profile_id) {
    ensure_discovered();
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
    if (profile_id >= TOTK_PROFILE_COUNT) {
        profile_id = TOTK_PROFILE_QUALITY_30;
    }
    atomic_store(&g_totk_hook_shared.desired_gfx_profile, profile_id);
    apply_gfx_profile(profile_id, true);
}

extern "C" __attribute__((visibility("default")))
uint32_t totk_ui_is_oc_detected(void) {
    ensure_discovered();
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
    if (atomic_load(&g_totk_hook_shared.cpu_probe_count) == 0u) {
        probe_cpu_mhz_and_oc(true, 0u, 0u, false);
    }
    return atomic_load(&g_totk_hook_shared.oc_detected);
}

extern "C" __attribute__((visibility("default")))
uint32_t totk_ui_get_measured_cpu_mhz(void) {
    ensure_discovered();
    atomic_store(&g_totk_hook_shared.ui_hook_active, 1u);
    if (atomic_load(&g_totk_hook_shared.cpu_probe_count) == 0u) {
        probe_cpu_mhz_and_oc(true, 0u, 0u, false);
    }
    return atomic_load(&g_totk_hook_shared.measured_cpu_mhz);
}

/*
 * Primary Zero-IPS NVN Interposition:
 * Switch rtld resolves main's & subsdk0's PLT:nvnBootstrapLoader directly here!
 */
extern "C" __attribute__((visibility("default")))
PFNNVNGENERICFUNCPTRPROC nvnBootstrapLoader(const char *name) {
    ensure_discovered();

    if (g_sdk_nvnBootstrapLoader == nullptr || name == nullptr) {
        return nullptr;
    }

    const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    if ((flags & TOTK_INIT_FLAG_NVN_BOOTSTRAPPED) == 0u) {
        atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_NVN_BOOTSTRAPPED);
    }

    PFNNVNGENERICFUNCPTRPROC real_fn = g_sdk_nvnBootstrapLoader(name);
    if (real_fn == nullptr) {
        return nullptr;
    }

    if (streq(name, "nvnDeviceInitialize")) {
        const auto prev = atomic_xchg(&g_real_nvnDeviceInitialize,
                                      reinterpret_cast<PFNNVNDEVICEINITIALIZEPROC>(real_fn));
        if (prev == nullptr) {
            atomic_add(&g_totk_hook_shared.nvn_hooks_installed, 1u);
        }
        return reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnDeviceInitialize);
    }

    if (streq(name, "nvnDeviceGetProcAddress")) {
        atomic_store(&g_real_nvnDeviceGetProcAddress,
                     reinterpret_cast<PFNNVNDEVICEGETPROCADDRESSPROC>(real_fn));
        return reinterpret_cast<PFNNVNGENERICFUNCPTRPROC>(&hook_nvnDeviceGetProcAddress);
    }

    return real_fn;
}

/*
 * Secondary Fallback Entrypoint (TotK v1.0.0 writable .bss NVN table):
 */
extern "C" __attribute__((visibility("default"))) void totk_hook_on_nvn_loaded(void) {
    ensure_discovered();
    if (!g_mods.v100_signature_ok || g_mods.main_base == 0u) {
        return;
    }

    const uint64_t b = g_mods.main_base;

    capture_v100_bss_slot(b, totk_v100::kBssNvnDeviceGetTimestampInNs,      &g_real_nvnDeviceGetTimestampInNanoseconds);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolBuilderSetDefaults,&g_real_nvnMemoryPoolBuilderSetDefaults);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolBuilderSetDevice,  &g_real_nvnMemoryPoolBuilderSetDevice);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolBuilderSetFlags,   &g_real_nvnMemoryPoolBuilderSetFlags);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolBuilderSetStorage, &g_real_nvnMemoryPoolBuilderSetStorage);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolMap,               &g_real_nvnMemoryPoolMap);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolGetBufferAddress,  &g_real_nvnMemoryPoolGetBufferAddress);
    capture_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolGetSize,           &g_real_nvnMemoryPoolGetSize);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetWidth,             &g_real_nvnTextureGetWidth);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetHeight,            &g_real_nvnTextureGetHeight);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetDepth,             &g_real_nvnTextureGetDepth);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetLevels,            &g_real_nvnTextureGetLevels);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetFormat,            &g_real_nvnTextureGetFormat);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureGetTarget,            &g_real_nvnTextureGetTarget);
    capture_v100_bss_slot(b, totk_v100::kBssNvnTextureViewGetLayers,        &g_real_nvnTextureViewGetLayers);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSamplerBuilderGetMinMagFilter,&g_real_nvnSamplerBuilderGetMinMagFilter);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSamplerBuilderGetWrapMode,   &g_real_nvnSamplerBuilderGetWrapMode);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSamplerBuilderGetLodClamp,   &g_real_nvnSamplerBuilderGetLodClamp);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSyncInitialize,              &g_real_nvnSyncInitialize);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSyncFinalize,                &g_real_nvnSyncFinalize);
    capture_v100_bss_slot(b, totk_v100::kBssNvnQueueFenceSync,              &g_real_nvnQueueFenceSync);
    capture_v100_bss_slot(b, totk_v100::kBssNvnSyncWait,                    &g_real_nvnSyncWait);

    patch_v100_bss_slot(b, totk_v100::kBssNvnDeviceInitialize,                 &g_real_nvnDeviceInitialize,                 &hook_nvnDeviceInitialize);
    patch_v100_bss_slot(b, totk_v100::kBssNvnQueuePresentTexture,              &g_real_nvnQueuePresentTexture,              &hook_nvnQueuePresentTexture);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferBeginRecording,      &g_real_nvnCommandBufferBeginRecording,      &hook_nvnCommandBufferBeginRecording);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferEndRecording,        &g_real_nvnCommandBufferEndRecording,        &hook_nvnCommandBufferEndRecording);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferSetRenderTargets,    &g_real_nvnCommandBufferSetRenderTargets,    &hook_nvnCommandBufferSetRenderTargets);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferClearDepthStencil,   &g_real_nvnCommandBufferClearDepthStencil,   &hook_nvnCommandBufferClearDepthStencil);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferSetScissor,          &g_real_nvnCommandBufferSetScissor,          &hook_nvnCommandBufferSetScissor);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferDrawElements,        &g_real_nvnCommandBufferDrawElements,        &hook_nvnCommandBufferDrawElements);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferDrawElementsBaseVtx, &g_real_nvnCommandBufferDrawElementsBaseVertex, &hook_nvnCommandBufferDrawElementsBaseVertex);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferDrawElementsInst,    &g_real_nvnCommandBufferDrawElementsInstanced,  &hook_nvnCommandBufferDrawElementsInstanced);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferDrawArrays,          &g_real_nvnCommandBufferDrawArrays,          &hook_nvnCommandBufferDrawArrays);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferDrawArraysInstanced, &g_real_nvnCommandBufferDrawArraysInstanced, &hook_nvnCommandBufferDrawArraysInstanced);
    patch_v100_bss_slot(b, totk_v100::kBssNvnCommandBufferReportCounter,       &g_real_nvnCommandBufferReportCounter,       &hook_nvnCommandBufferReportCounter);
    patch_v100_bss_slot(b, totk_v100::kBssNvnTextureBuilderSetSize2D,          &g_real_nvnTextureBuilderSetSize2D,          &hook_nvnTextureBuilderSetSize2D);
    patch_v100_bss_slot(b, totk_v100::kBssNvnTextureBuilderSetSize3D,          &g_real_nvnTextureBuilderSetSize3D,          &hook_nvnTextureBuilderSetSize3D);
    patch_v100_bss_slot(b, totk_v100::kBssNvnTextureBuilderSetTarget,          &g_real_nvnTextureBuilderSetTarget,          &hook_nvnTextureBuilderSetTarget);
    patch_v100_bss_slot(b, totk_v100::kBssNvnTextureInitialize,                &g_real_nvnTextureInitialize,                &hook_nvnTextureInitialize);
    patch_v100_bss_slot(b, totk_v100::kBssNvnTextureGetStorageSize,            &g_real_nvnTextureGetStorageSize,            &hook_nvnTextureGetStorageSize);
    patch_v100_bss_slot(b, totk_v100::kBssNvnSamplerBuilderSetMaxAnisotropy,   &g_real_nvnSamplerBuilderSetMaxAnisotropy,   &hook_nvnSamplerBuilderSetMaxAnisotropy);
    patch_v100_bss_slot(b, totk_v100::kBssNvnSamplerBuilderSetLodBias,         &g_real_nvnSamplerBuilderSetLodBias,         &hook_nvnSamplerBuilderSetLodBias);
    patch_v100_bss_slot(b, totk_v100::kBssNvnWindowSetPresentInterval,         &g_real_nvnWindowSetPresentInterval,         &hook_nvnWindowSetPresentInterval);
    patch_v100_bss_slot(b, totk_v100::kBssNvnWindowBuilderSetTextures,         &g_real_nvnWindowBuilderSetTextures,         &hook_nvnWindowBuilderSetTextures);
    patch_v100_bss_slot(b, totk_v100::kBssNvnProgramSetShaders,                &g_real_nvnProgramSetShaders,                &hook_nvnProgramSetShaders);
    patch_v100_bss_slot(b, totk_v100::kBssNvnMemoryPoolInitialize,             &g_real_nvnMemoryPoolInitialize,             &hook_nvnMemoryPoolInitialize);

    const uint32_t flags = atomic_load(&g_totk_hook_shared.init_flags);
    atomic_store(&g_totk_hook_shared.init_flags, flags | TOTK_INIT_FLAG_NVN_PROCS_LOADED | TOTK_INIT_FLAG_BSS_FALLBACK);
}
