#include "rtld_discovery.h"
#include "v100_offsets.h"

#include <stddef.h>

namespace {

constexpr uint32_t kMemTypeCodeStatic = 3u;
constexpr uint32_t kMemPermRX         = 5u;
constexpr uint32_t kMod0Magic         = 0x30444F4Du; /* "MOD0" */

/* ELF64 dynamic tags */
constexpr uint64_t kDtNull    = 0u;
constexpr uint64_t kDtHash    = 4u;
constexpr uint64_t kDtStrtab  = 5u;
constexpr uint64_t kDtSymtab  = 6u;
constexpr uint64_t kDtGnuHash = 0x6FFFFEF5ull; /* Required for Switch SDK 21.x / TotK v1.4.3 sdk! */

struct Elf64Dyn {
    uint64_t d_tag;
    uint64_t d_val;
};

struct Elf64Sym {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

static_assert(sizeof(Elf64Dyn) == 16u, "Elf64Dyn must be 16 bytes");
static_assert(sizeof(Elf64Sym) == 24u, "Elf64Sym must be 24 bytes");

/* Exact SysV ELF hash function matching Switch rtld+0x924 */
static uint32_t elf_sysv_hash(const char *name) {
    uint32_t h = 0u;
    while (*name != '\0') {
        h = (h << 4) + static_cast<uint8_t>(*name++);
        uint32_t g = h & 0xF0000000u;
        if (g != 0u) {
            h ^= (g >> 24);
        }
        h &= ~g;
    }
    return h;
}

/* Exact GNU ELF hash function (djb2) matching Switch SDK 21.4.1 / TotK v1.4.3 rtld & sdk */
static uint32_t elf_gnu_hash(const char *name) {
    uint32_t h = 5381u;
    while (*name != '\0') {
        h = (h << 5) + h + static_cast<uint8_t>(*name++);
    }
    return h;
}

static bool str_eq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return false;
        }
        ++a;
        ++b;
    }
    return (*a == '\0' && *b == '\0');
}

static bool is_readable_addr(uint64_t addr) {
    TotkMemoryInfo info{};
    uint32_t pageinfo = 0u;
    if (totk_svc_query_memory(&info, &pageinfo, addr) != 0u) {
        return false;
    }
    return (info.type != 0u && (info.perm & 1u) != 0u && addr >= info.addr && (addr - info.addr) + 8u <= info.size);
}

/*
 * Looks up a defined GLOBAL/WEAK symbol in a mapped Switch NSO module using
 * MOD0 -> .dynamic -> DT_HASH / DT_SYMTAB / DT_STRTAB.
 * Returns 0 if not found or invalid MOD0.
 */
static uint64_t lookup_defined_symbol_in_nso(uint64_t base, uint64_t text_size, const char *sym_name) {
    if (text_size < 0x20u) {
        return 0u;
    }

    const uint32_t mod0_off = *reinterpret_cast<const uint32_t *>(base + 4u);
    if (mod0_off == 0u || mod0_off > 0x08000000u || (mod0_off & 3u) != 0u) {
        return 0u;
    }

    const uint64_t mod0_addr = base + static_cast<uint64_t>(mod0_off);
    if (!is_readable_addr(mod0_addr) || !is_readable_addr(mod0_addr + 0x18u)) {
        return 0u;
    }
    const uint32_t magic = *reinterpret_cast<const uint32_t *>(mod0_addr);
    if (magic != kMod0Magic) {
        return 0u;
    }

    const int32_t dyn_rel = *reinterpret_cast<const int32_t *>(mod0_addr + 4u);
    const uint64_t dyn_addr = static_cast<uint64_t>(static_cast<int64_t>(mod0_addr) + static_cast<int64_t>(dyn_rel));
    if (dyn_addr < base || (dyn_addr & 7u) != 0u || !is_readable_addr(dyn_addr)) {
        return 0u;
    }

    uint64_t hash_va     = 0u;
    uint64_t gnu_hash_va = 0u;
    uint64_t symtab_va   = 0u;
    uint64_t strtab_va   = 0u;

    const auto *dyn = reinterpret_cast<const Elf64Dyn *>(dyn_addr);
    for (uint32_t i = 0u; i < 64u; ++i) {
        const uint64_t tag = dyn[i].d_tag;
        if (tag == kDtNull) {
            break;
        }
        if (tag == kDtHash) {
            hash_va = base + dyn[i].d_val;
        } else if (tag == kDtGnuHash) {
            gnu_hash_va = base + dyn[i].d_val;
        } else if (tag == kDtSymtab) {
            symtab_va = base + dyn[i].d_val;
        } else if (tag == kDtStrtab) {
            strtab_va = base + dyn[i].d_val;
        }
    }

    if ((hash_va == 0u && gnu_hash_va == 0u) || symtab_va == 0u || strtab_va == 0u) {
        return 0u;
    }

    const auto *syms = reinterpret_cast<const Elf64Sym *>(symtab_va);
    const char *strs = reinterpret_cast<const char *>(strtab_va);

    /* 1. Try DT_GNU_HASH first (mandatory for TotK v1.4.3 / SDK 21.4.1 sdk which has NO DT_HASH!) */
    if (gnu_hash_va != 0u && is_readable_addr(gnu_hash_va + 12u)) {
        const auto *ghdr        = reinterpret_cast<const uint32_t *>(gnu_hash_va);
        const uint32_t nbuckets = ghdr[0];
        const uint32_t symoff   = ghdr[1];
        const uint32_t bsize    = ghdr[2];
        const uint32_t bshift   = ghdr[3];
        if (nbuckets > 0u && nbuckets <= 0x100000u &&
            bsize > 0u && bsize <= 0x100000u && bshift < 64u)
        {
            const auto *bloom       = reinterpret_cast<const uint64_t *>(ghdr + 4u);
            const auto *buckets     = reinterpret_cast<const uint32_t *>(bloom + bsize);
            const uint32_t *chains  = buckets + nbuckets;
            const uint32_t h        = elf_gnu_hash(sym_name);
            const uint64_t bword    = bloom[(h / 64u) % bsize];
            const uint64_t bmask    = (1ull << (h & 63u)) | (1ull << ((h >> bshift) & 63u));
            if ((bword & bmask) == bmask) {
                uint32_t idx = buckets[h % nbuckets];
                if (idx >= symoff) {
                    const uint32_t h1 = h | 1u;
                    for (uint32_t steps = 0u; steps < 256u; ++steps) {
                        const uint32_t ch = chains[idx - symoff];
                        if ((ch | 1u) == h1) {
                            const Elf64Sym &sym = syms[idx];
                            const uint8_t bind = sym.st_info >> 4;
                            if (sym.st_shndx != 0u && sym.st_value != 0u && bind != 0u) {
                                const char *cand = strs + sym.st_name;
                                if (str_eq(cand, sym_name)) {
                                    return base + sym.st_value;
                                }
                            }
                        }
                        if ((ch & 1u) != 0u) {
                            break;
                        }
                        ++idx;
                    }
                }
            }
        }
    }

    /* 2. Fallback to classic SysV DT_HASH (TotK v1.0.0 sdk & main) */
    if (hash_va != 0u && is_readable_addr(hash_va + 8u)) {
        const auto *hash_hdr = reinterpret_cast<const uint32_t *>(hash_va);
        const uint32_t nbucket = hash_hdr[0];
        const uint32_t nchain  = hash_hdr[1];
        if (nbucket > 0u && nchain > 0u && nbucket <= 0x100000u && nchain <= 0x200000u) {
            const uint32_t *buckets = hash_hdr + 2u;
            const uint32_t *chains  = buckets + nbucket;

            const uint32_t h = elf_sysv_hash(sym_name);
            uint32_t idx = buckets[h % nbucket];
            uint32_t steps = 0u;

            while (idx != 0u && idx < nchain && steps < 256u) {
                const Elf64Sym &sym = syms[idx];
                const uint8_t bind = sym.st_info >> 4;
                if (sym.st_shndx != 0u && sym.st_value != 0u && bind != 0u) {
                    const char *cand = strs + sym.st_name;
                    if (str_eq(cand, sym_name)) {
                        return base + sym.st_value;
                    }
                }
                idx = chains[idx];
                ++steps;
            }
        }
    }
    return 0u;
}

static bool has_valid_mod0(uint64_t base, uint64_t text_size) {
    if (text_size < 0x20u) {
        return false;
    }
    const uint32_t mod0_off = *reinterpret_cast<const uint32_t *>(base + 4u);
    if (mod0_off == 0u || mod0_off > 0x08000000u || (mod0_off & 3u) != 0u) {
        return false;
    }
    const uint64_t mod0_addr = base + static_cast<uint64_t>(mod0_off);
    if (!is_readable_addr(mod0_addr)) {
        return false;
    }
    const uint32_t magic = *reinterpret_cast<const uint32_t *>(mod0_addr);
    return (magic == kMod0Magic);
}

} /* namespace */

void totk_discover_modules(DiscoveredModules *out) {
    out->self_base                = totk_get_self_base();
    out->rtld_base                = 0u;
    out->main_base                = 0u;
    out->main_text_size           = 0u;
    out->sdk_base                 = 0u;
    out->sdk_nvn_bootstrap_loader          = nullptr;
    out->sdk_set_cpu_boost_mode            = nullptr;
    out->sdk_get_performance_mode          = nullptr;
    out->sdk_set_performance_configuration = nullptr;
    out->sdk_fs_mount_save_data            = nullptr;
    out->sdk_fs_unmount                    = nullptr;
    out->sdk_fs_get_entry_type             = nullptr;
    out->sdk_fs_create_file                = nullptr;
    out->sdk_fs_open_file                  = nullptr;
    out->sdk_fs_read_file                  = nullptr;
    out->sdk_fs_write_file                 = nullptr;
    out->sdk_fs_flush_file                 = nullptr;
    out->sdk_fs_close_file                 = nullptr;
    out->sdk_fs_commit                     = nullptr;
    out->main_aligned_alloc                = nullptr;
    out->total_mod0_found         = 0u;
    out->v100_signature_ok        = false;
    out->v143_signature_ok        = false;
    out->dynfps_patch_detected    = false;

    uint64_t cur_addr = 0u;
    uint32_t mod_idx  = 0u;

    for (uint32_t iter = 0u; iter < 4096u; ++iter) {
        TotkMemoryInfo info{};
        uint32_t pageinfo = 0u;
        const uint32_t rc = totk_svc_query_memory(&info, &pageinfo, cur_addr);
        if (rc != 0u) {
            break;
        }

        if (info.type == kMemTypeCodeStatic && info.perm == kMemPermRX && info.size >= 0x1000u) {
            if (has_valid_mod0(info.addr, info.size)) {
                ++out->total_mod0_found;

                if (mod_idx == 0u && info.addr != out->self_base) {
                    out->rtld_base = info.addr;
                } else if (info.addr != out->self_base) {
                    if (out->main_base == 0u && info.size >= 0x01000000u) {
                        out->main_base      = info.addr;
                        out->main_text_size = info.size;

                        /* Resolve main::aligned_alloc (HOS Heap allocator for NVN timer pool) */
                        const uint64_t aa_va = lookup_defined_symbol_in_nso(
                            info.addr, info.size, "aligned_alloc");
                        if (aa_va != 0u) {
                            out->main_aligned_alloc = reinterpret_cast<PFNALIGNEDALLOCPROC>(aa_va);
                        }
                    }

                    /* Find sdk by looking up the defined nvnBootstrapLoader symbol */
                    if (out->sdk_nvn_bootstrap_loader == nullptr) {
                        const uint64_t fn_va = lookup_defined_symbol_in_nso(
                            info.addr, info.size, "nvnBootstrapLoader");
                        if (fn_va != 0u) {
                            out->sdk_base = info.addr;
                            out->sdk_nvn_bootstrap_loader =
                                reinterpret_cast<PFNNVNBOOTSTRAPLOADERPROC>(fn_va);

                            /* Resolve sdk::nn::oe::SetCpuBoostMode */
                            const uint64_t boost_va = lookup_defined_symbol_in_nso(
                                info.addr, info.size,
                                "_ZN2nn2oe15SetCpuBoostModeENS0_12CpuBoostModeE");
                            if (boost_va != 0u) {
                                out->sdk_set_cpu_boost_mode =
                                    reinterpret_cast<PFNSETCPUBOOSTMODEPROC>(boost_va);
                            }

                            /* Resolve sdk::nn::oe::GetPerformanceMode() (0=Handheld, 1=Docked) */
                            const uint64_t perf_va = lookup_defined_symbol_in_nso(
                                info.addr, info.size,
                                "_ZN2nn2oe18GetPerformanceModeEv");
                            if (perf_va != 0u) {
                                out->sdk_get_performance_mode =
                                    reinterpret_cast<PFNGETPERFORMANCEMODEPROC>(perf_va);
                            }

                            /* Resolve sdk::nn::oe::SetPerformanceConfiguration(PerformanceMode, int) */
                            const uint64_t perf_cfg_va = lookup_defined_symbol_in_nso(
                                info.addr, info.size,
                                "_ZN2nn2oe27SetPerformanceConfigurationENS0_15PerformanceModeEi");
                            if (perf_cfg_va != 0u) {
                                out->sdk_set_performance_configuration =
                                    reinterpret_cast<PFNSETPERFORMANCECONFIGURATIONPROC>(perf_cfg_va);
                            }

                            /* Resolve sdk::nn::oe::GetDesiredLanguage() (for RU/EN native Options UI) */
                            const uint64_t lang_va = lookup_defined_symbol_in_nso(
                                info.addr, info.size,
                                "_ZN2nn2oe18GetDesiredLanguageEv");
                            if (lang_va != 0u) {
                                out->sdk_get_desired_language =
                                    reinterpret_cast<PFNGETDESIREDLANGUAGEPROC>(lang_va);
                            }

                            /* Resolve sdk::nn::fs save-safe persistence symbols (v1.0.0 & v1.4.3 exact ABI) */
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs13MountSaveDataEPKcRKNS_7account3UidE")) {
                                out->sdk_fs_mount_save_data = reinterpret_cast<PFNNNFSMOUNTSAVEDATAPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs7UnmountEPKc")) {
                                out->sdk_fs_unmount = reinterpret_cast<PFNNNFSUNMOUNTPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs12GetEntryTypeEPNS0_18DirectoryEntryTypeEPKc")) {
                                out->sdk_fs_get_entry_type = reinterpret_cast<PFNNNFSGETENTRYTYPEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs10CreateFileEPKcl")) {
                                out->sdk_fs_create_file = reinterpret_cast<PFNNNFSCREATEFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs8OpenFileEPNS0_10FileHandleEPKci")) {
                                out->sdk_fs_open_file = reinterpret_cast<PFNNNFSOPENFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs8ReadFileEPmNS0_10FileHandleElPvm")) {
                                out->sdk_fs_read_file = reinterpret_cast<PFNNNFSREADFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs9WriteFileENS0_10FileHandleElPKvmRKNS0_11WriteOptionE")) {
                                out->sdk_fs_write_file = reinterpret_cast<PFNNNFSWRITEFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs9FlushFileENS0_10FileHandleE")) {
                                out->sdk_fs_flush_file = reinterpret_cast<PFNNNFSFLUSHFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs9CloseFileENS0_10FileHandleE")) {
                                out->sdk_fs_close_file = reinterpret_cast<PFNNNFSCLOSEFILEPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn2fs6CommitEPKc")) {
                                out->sdk_fs_commit = reinterpret_cast<PFNNNFSCOMMITPROC>(va);
                            }

                            /* Resolve sdk::nn::audio live multi-channel mixer symbols */
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn5audio17SetFinalMixVolumeEPNS0_12FinalMixTypeEf")) {
                                out->sdk_audio_set_final_mix_vol = reinterpret_cast<PFNNNAUDIOSETFINALMIXVOLPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn5audio15SetSubMixVolumeEPNS0_10SubMixTypeEf")) {
                                out->sdk_audio_set_sub_mix_vol = reinterpret_cast<PFNNNAUDIOSETSUBMIXVOLPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeES4_")) {
                                out->sdk_audio_set_sub_mix_dest_sub = reinterpret_cast<PFNNNAUDIOSETSUBMIXDESTSUBPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn5audio20SetSubMixDestinationEPNS0_19AudioRendererConfigEPNS0_10SubMixTypeEPNS0_12FinalMixTypeE")) {
                                out->sdk_audio_set_sub_mix_dest_fin = reinterpret_cast<PFNNNAUDIOSETSUBMIXDESTFINPROC>(va);
                            }
                            if (const uint64_t va = lookup_defined_symbol_in_nso(
                                    info.addr, info.size, "_ZN2nn5audio26RequestUpdateAudioRendererENS0_19AudioRendererHandleEPKNS0_19AudioRendererConfigE")) {
                                out->sdk_audio_request_update = reinterpret_cast<PFNNNAUDIOREQUESTUPDATEPROC>(va);
                            }
                        }
                    }
                }
                ++mod_idx;
            }
        }

        const uint64_t next_addr = info.addr + info.size;
        if (next_addr <= cur_addr) {
            break;
        }
        cur_addr = next_addr;
    }

    /* Check if discovered main matches TotK v1.0.0 or v1.4.3 signature instructions */
    uint64_t vfr_update_off = 0ull;
    if (out->main_base != 0u && out->main_text_size > (totk_v100::kSigCheckAddr + 4u) &&
        is_readable_addr(out->main_base + totk_v100::kSigCheckAddr))
    {
        const uint32_t insn = *reinterpret_cast<const uint32_t *>(
            out->main_base + totk_v100::kSigCheckAddr);
        if (insn == totk_v100::kSigCheckInsn) {
            out->v100_signature_ok = true;
            vfr_update_off = totk_v100::kFnVfrUpdateV100;
            /* Fallback: if DT_HASH lookup missed aligned_alloc, use verified v1.0.0 offset */
            if (out->main_aligned_alloc == nullptr) {
                out->main_aligned_alloc = reinterpret_cast<PFNALIGNEDALLOCPROC>(
                    out->main_base + totk_v100::kFnAlignedAlloc);
            }
        }
    }

    if (!out->v100_signature_ok && out->main_base != 0u &&
        out->main_text_size > (totk_v100::kV143SigAddr1 + 4u) &&
        is_readable_addr(out->main_base + totk_v100::kV143SigAddr0))
    {
        const uint32_t w0 = *reinterpret_cast<const uint32_t *>(out->main_base + totk_v100::kV143SigAddr0);
        const uint32_t w1 = *reinterpret_cast<const uint32_t *>(out->main_base + totk_v100::kV143SigAddr1);
        if (w0 == totk_v100::kV143SigInsn0 && w1 == totk_v100::kV143SigInsn1) {
            out->v143_signature_ok = true;
            vfr_update_off = totk_v100::kFnVfrUpdateV143;
            /* Fallback: if DT_HASH/DT_GNU_HASH lookup missed aligned_alloc, use verified v1.4.3 offset */
            if (out->main_aligned_alloc == nullptr) {
                out->main_aligned_alloc = reinterpret_cast<PFNALIGNEDALLOCPROC>(
                    out->main_base + totk_v100::kFnAlignedAllocV143);
            }
        }
    }

    /*
     * Auto-detect our Dynamic-60FPS-SyncSafe ExeFS patch cleanly by checking the exact
     * 4-word patched prologue at VFRMgr::update (0x008F6BEC v1.0.0 / 0x002DB174 v1.4.3).
     * Non-dynamic Stock builds have orig 0xD10183FF -> NEVER auto-enables PI=1!
     */
    if (vfr_update_off != 0ull && out->main_text_size > (vfr_update_off + 16u) &&
        is_readable_addr(out->main_base + vfr_update_off) &&
        is_readable_addr(out->main_base + vfr_update_off + 12u))
    {
        const auto *p = reinterpret_cast<const uint32_t *>(out->main_base + vfr_update_off);
        if (p[0] == totk_v100::kDynFpsWord0 &&
            p[1] == totk_v100::kDynFpsWord1 &&
            p[2] == totk_v100::kDynFpsWord2 &&
            p[3] == totk_v100::kDynFpsWord3)
        {
            out->dynfps_patch_detected = true;
        }
    }
}

bool totk_is_writable_addr(uint64_t addr) {
    TotkMemoryInfo info{};
    uint32_t pageinfo = 0u;
    if (totk_svc_query_memory(&info, &pageinfo, addr) != 0u) {
        return false;
    }
    return (info.type != 0u) && ((info.perm & 3u) == 3u);
}
