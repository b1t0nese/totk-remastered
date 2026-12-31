#pragma once

#include <stdint.h>
#include "nvn_types.h"

/* Switch kernel MemoryInfo layout (matches svcQueryMemory / libnx MemoryInfo) */
struct TotkMemoryInfo {
    uint64_t addr;
    uint64_t size;
    uint32_t type;
    uint32_t attr;
    uint32_t perm;
    uint32_t ipc_refcount;
    uint32_t device_refcount;
    uint32_t padding;
};

static_assert(sizeof(TotkMemoryInfo) == 0x28u, "TotkMemoryInfo must be 0x28 bytes");

struct DiscoveredModules {
    uint64_t self_base;
    uint64_t rtld_base;
    uint64_t main_base;
    uint64_t main_text_size;
    uint64_t sdk_base;
    PFNNVNBOOTSTRAPLOADERPROC          sdk_nvn_bootstrap_loader;
    PFNSETCPUBOOSTMODEPROC             sdk_set_cpu_boost_mode;
    PFNGETPERFORMANCEMODEPROC          sdk_get_performance_mode;
    PFNSETPERFORMANCECONFIGURATIONPROC sdk_set_performance_configuration;
    PFNGETDESIREDLANGUAGEPROC          sdk_get_desired_language;
    PFNNNFSMOUNTSAVEDATAPROC           sdk_fs_mount_save_data;
    PFNNNFSUNMOUNTPROC                 sdk_fs_unmount;
    PFNNNFSGETENTRYTYPEPROC            sdk_fs_get_entry_type;
    PFNNNFSCREATEFILEPROC              sdk_fs_create_file;
    PFNNNFSOPENFILEPROC                sdk_fs_open_file;
    PFNNNFSREADFILEPROC                sdk_fs_read_file;
    PFNNNFSWRITEFILEPROC               sdk_fs_write_file;
    PFNNNFSFLUSHFILEPROC               sdk_fs_flush_file;
    PFNNNFSCLOSEFILEPROC               sdk_fs_close_file;
    PFNNNFSCOMMITPROC                  sdk_fs_commit;
    PFNNNAUDIOSETFINALMIXVOLPROC       sdk_audio_set_final_mix_vol;
    PFNNNAUDIOSETSUBMIXVOLPROC         sdk_audio_set_sub_mix_vol;
    PFNNNAUDIOSETSUBMIXDESTSUBPROC     sdk_audio_set_sub_mix_dest_sub;
    PFNNNAUDIOSETSUBMIXDESTFINPROC     sdk_audio_set_sub_mix_dest_fin;
    PFNNNAUDIOREQUESTUPDATEPROC        sdk_audio_request_update;
    PFNALIGNEDALLOCPROC                main_aligned_alloc;
    uint32_t total_mod0_found;
    bool     v100_signature_ok;
    bool     v143_signature_ok;
    bool     dynfps_patch_detected;
};

extern "C" {
uint64_t totk_get_self_base(void);
uint32_t totk_svc_query_memory(TotkMemoryInfo *out_info, uint32_t *out_pageinfo, uint64_t addr);
uint64_t totk_get_system_tick(void);
void     totk_svc_sleep_thread(int64_t ns);
uint64_t totk_bench_cpu_chain_ticks(void);
}

/*
 * Scans mapped MemType_CodeStatic (3), Perm_RX (5) MOD0 modules via svcQueryMemory
 * (same traversal as Switch rtld), identifies main & sdk, and resolves:
 *   - sdk::nvnBootstrapLoader
 *   - sdk::_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE
 *   - main::aligned_alloc (HOS Heap allocator for 4 KiB NVN GPU timer MemoryPool)
 */
void totk_discover_modules(DiscoveredModules *out);
bool totk_is_writable_addr(uint64_t addr);
