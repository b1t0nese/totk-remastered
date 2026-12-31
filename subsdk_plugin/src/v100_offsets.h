#pragma once

#include <stdint.h>

/*
 * 100% Capstone-verified virtual offsets in TotK v1.0.0 main NSO
 *   BuildID (short): 082CE09B06E33A123CB1E2770F5F9147709033DB
 *   .text   : 0x00000000 .. 0x02aa6a10
 *   .rodata : 0x02aa7000 .. 0x040df7a4
 *   .data   : 0x040e0000 .. 0x04597990
 *   .bss    : 0x04597990 .. 0x04666000 (size 0x000ce670)
 *
 * All 534 NVN function pointers live contiguously in writable .bss:
 *   0x04597d98 .. 0x04598e40 (span 0x10b0 bytes)
 * populated by nvnLoadCProcs @ 0x02146180 (called from GameFrameworkNvn @ 0x00e9d578 & 0x00e9d5dc).
 */

namespace totk_v100 {

/* Signature anchor instruction at main+0x00e9d530: bl #0x2aa51e0 (PLT:nvnBootstrapLoader) */
static constexpr uint64_t kSigCheckAddr = 0x00e9d530ull;
static constexpr uint32_t kSigCheckInsn = 0x94701f2cu; /* bl #0x2aa51e0 */

/* Verified TotK v1.4.3 signature anchor (VFRMgr::update sole caller at 0x002daa48..0x002daa50) */
static constexpr uint64_t kV143SigAddr0 = 0x002daa48ull;
static constexpr uint32_t kV143SigInsn0 = 0x91080260u; /* add x0, x19, #0x200 */
static constexpr uint64_t kV143SigAddr1 = 0x002daa50ull;
static constexpr uint32_t kV143SigInsn1 = 0x940001c9u; /* bl #0x2db174 (VFRMgr::update) */

/* Verified VFRMgr::update entrypoints & Dynamic-60FPS-SyncSafe 4-word prologue fingerprint */
static constexpr uint64_t kFnVfrUpdateV100 = 0x008f6becull; /* orig: 0xD10183FF */
static constexpr uint64_t kFnVfrUpdateV143 = 0x002db174ull; /* orig: 0xD10183FF */
static constexpr uint32_t kDynFpsWord0     = 0xa9be7bfdu;   /* stp x29, x30, [sp, #-0x20]! */
static constexpr uint32_t kDynFpsWord1     = 0x910003fdu;   /* mov x29, sp */
static constexpr uint32_t kDynFpsWord2     = 0xa90153f3u;   /* stp x19, x20, [sp, #0x10] */
static constexpr uint32_t kDynFpsWord3     = 0xaa0003f4u;   /* mov x20, x0 */

/* GameFrameworkNvn::initializeGraphicsSystem NVN bootstrap & nvnLoadCProcs */
static constexpr uint64_t kFnGameFrameworkInitGfx     = 0x00e9d404ull;
static constexpr uint64_t kCallBootstrapDevInit       = 0x00e9d530ull;
static constexpr uint64_t kCallBootstrapGetProcAddr   = 0x00e9d540ull;
static constexpr uint64_t kCallNvnLoadCProcsPreDev    = 0x00e9d578ull;
static constexpr uint64_t kCallNvnLoadCProcsPostDev   = 0x00e9d5dcull;
static constexpr uint64_t kFnNvnLoadCProcs            = 0x02146180ull;
static constexpr uint64_t kPltNvnBootstrapLoader      = 0x02aa51e0ull;
static constexpr uint64_t kPltStrcmp                  = 0x02aa4340ull;
static constexpr uint64_t kPltStrncmp                 = 0x02aa43c0ull;
static constexpr uint64_t kPltSetCpuBoostMode         = 0x02aa4a70ull;
static constexpr uint64_t kFnAlignedAlloc             = 0x006fead0ull;
static constexpr uint64_t kFnAlignedAllocV143         = 0x00001510ull; /* Verified in v1.4.3 main (277178B7...) */

/* Verified NVN .bss function pointer table range */
static constexpr uint64_t kNvnBssTableStart           = 0x04597d98ull;
static constexpr uint64_t kNvnBssTableEnd             = 0x04598e48ull;

/* Verified v1.0.0 main .bss NVN function pointer slots */
static constexpr uint64_t kBssNvnDeviceInitialize                 = 0x04597db0ull;
static constexpr uint64_t kBssNvnDeviceGetProcAddress             = 0x04597dc8ull;
static constexpr uint64_t kBssNvnDeviceGetTimestampInNs           = 0x04597e50ull;
static constexpr uint64_t kBssNvnQueueSubmitCommands              = 0x04597f58ull;
static constexpr uint64_t kBssNvnQueuePresentTexture              = 0x04597f70ull;
static constexpr uint64_t kBssNvnWindowBuilderSetTextures         = 0x04597f90ull;
static constexpr uint64_t kBssNvnWindowSetPresentInterval         = 0x04598008ull;
static constexpr uint64_t kBssNvnProgramSetShaders                = 0x04598050ull;
static constexpr uint64_t kBssNvnMemoryPoolBuilderSetDevice       = 0x04598070ull;
static constexpr uint64_t kBssNvnMemoryPoolBuilderSetDefaults     = 0x04598078ull;
static constexpr uint64_t kBssNvnMemoryPoolBuilderSetStorage      = 0x04598080ull;
static constexpr uint64_t kBssNvnMemoryPoolBuilderSetFlags        = 0x04598088ull;
static constexpr uint64_t kBssNvnMemoryPoolInitialize             = 0x045980b0ull;
static constexpr uint64_t kBssNvnMemoryPoolMap                    = 0x045980c8ull;
static constexpr uint64_t kBssNvnMemoryPoolGetBufferAddress       = 0x045980e0ull;
static constexpr uint64_t kBssNvnMemoryPoolGetSize                = 0x045980f0ull;
static constexpr uint64_t kBssNvnTextureBuilderSetTarget          = 0x04598228ull;
static constexpr uint64_t kBssNvnTextureBuilderSetWidth           = 0x04598230ull;
static constexpr uint64_t kBssNvnTextureBuilderSetHeight          = 0x04598238ull;
static constexpr uint64_t kBssNvnTextureBuilderSetDepth           = 0x04598240ull;
static constexpr uint64_t kBssNvnTextureBuilderSetSize2D          = 0x04598250ull;
static constexpr uint64_t kBssNvnTextureBuilderSetSize3D          = 0x04598258ull;
static constexpr uint64_t kBssNvnTextureBuilderGetStorageSize     = 0x04598288ull;
static constexpr uint64_t kBssNvnTextureViewGetLayers             = 0x045983b0ull;
static constexpr uint64_t kBssNvnTextureInitialize                = 0x045983e0ull;
static constexpr uint64_t kBssNvnTextureGetTarget                 = 0x04598418ull;
static constexpr uint64_t kBssNvnTextureGetWidth                  = 0x04598420ull;
static constexpr uint64_t kBssNvnTextureGetHeight                 = 0x04598428ull;
static constexpr uint64_t kBssNvnTextureGetDepth                  = 0x04598430ull;
static constexpr uint64_t kBssNvnTextureGetLevels                 = 0x04598438ull;
static constexpr uint64_t kBssNvnTextureGetFormat                 = 0x04598440ull;
static constexpr uint64_t kBssNvnTextureGetStorageSize            = 0x045984b8ull;
static constexpr uint64_t kBssNvnSamplerBuilderSetLodBias         = 0x04598500ull;
static constexpr uint64_t kBssNvnSamplerBuilderSetMaxAnisotropy   = 0x04598528ull;
static constexpr uint64_t kBssNvnSamplerBuilderGetMinMagFilter    = 0x04598548ull;
static constexpr uint64_t kBssNvnSamplerBuilderGetWrapMode        = 0x04598550ull;
static constexpr uint64_t kBssNvnSamplerBuilderGetLodClamp        = 0x04598558ull;
static constexpr uint64_t kBssNvnCommandBufferBeginRecording      = 0x04598910ull;
static constexpr uint64_t kBssNvnCommandBufferEndRecording        = 0x04598918ull;
static constexpr uint64_t kBssNvnCommandBufferDrawArrays          = 0x04598a40ull;
static constexpr uint64_t kBssNvnCommandBufferDrawElements        = 0x04598a48ull;
static constexpr uint64_t kBssNvnCommandBufferDrawElementsBaseVtx = 0x04598a50ull;
static constexpr uint64_t kBssNvnCommandBufferDrawArraysInstanced = 0x04598a58ull;
static constexpr uint64_t kBssNvnCommandBufferDrawElementsInst    = 0x04598a60ull;
static constexpr uint64_t kBssNvnCommandBufferClearDepthStencil   = 0x04598aa0ull;
static constexpr uint64_t kBssNvnCommandBufferSetScissor          = 0x04598ad0ull;
static constexpr uint64_t kBssNvnCommandBufferReportCounter       = 0x04598bf0ull;
static constexpr uint64_t kBssNvnCommandBufferSetRenderTargets    = 0x04598c18ull;
static constexpr uint64_t kBssNvnSyncInitialize                   = 0x04598d40ull;
static constexpr uint64_t kBssNvnSyncFinalize                     = 0x04598d48ull;
static constexpr uint64_t kBssNvnQueueFenceSync                   = 0x04598d58ull;
static constexpr uint64_t kBssNvnSyncWait                         = 0x04598d60ull;

/* Verified v1.0.0 GPU MemoryPool & HeapSizeDB sizing sites (for reference & shadow pool analysis) */
static constexpr uint64_t kFnHeapSizeDbGetSize                    = 0x01123b70ull;
static constexpr uint64_t kSiteNvInitGfxDefault16MiB              = 0x00e996f8ull; /* mov w9, #0x1000000 */
static constexpr uint64_t kSiteTextureHeapDefault256MiB           = 0x00ec1480ull; /* mov w8, #0x10000000 */
static constexpr uint64_t kSiteTextureCompactionDefault32MiB      = 0x00ec1474ull; /* mov w9, #0x2000000 */
static constexpr uint64_t kSiteDynTexAllocMemDefault96MiB         = 0x010fe99cull; /* mov w8, #0x6000000 */
static constexpr uint64_t kSiteAglWorkDefault5MiB                 = 0x010fe978ull; /* mov w8, #0x500000 */
static constexpr uint64_t kSiteMaxDisplayListDefault4MiB          = 0x010fe9e8ull; /* mov w9, #0x400000 */
static constexpr uint64_t kFnDynamicTextureAllocatorInit          = 0x008e1f10ull;
static constexpr uint64_t kFnDynamicTextureAllocatorAlloc         = 0x00a32bb0ull;
static constexpr uint64_t kFnTextureDataMgrInit                   = 0x00ec62c8ull;
static constexpr uint64_t kFnGpuMemBlockInitNvnPool               = 0x00ec6ca0ull;

/* Verified TotK v1.0.0 UISystemOptionScreen / SelectOptionButton ABI (verified_option_hook_abi_v100.json) */
static constexpr uint64_t kBssOptionHookTablePtr                  = 0x04665fd0ull; /* 48 B free .bss tail (0 xrefs) */
static constexpr uint64_t kBssDrsForce100Flag                     = 0x04665fd8ull; /* v2.5 live per-profile DRS flag */
static constexpr uint64_t kFnSetTextPane                          = 0x00b90810ull; /* setTextPane(layout, pane, &span, 1, nullptr) */
static constexpr uint64_t kFnArrowPlayPressAnim                   = 0x01a861f8ull; /* arrow_play_press_anim(arrow) */
static constexpr uint64_t kFnArrowSetDisabled                     = 0x01a85d64ull; /* arrow_set_disabled(arrow, bool) */

} /* namespace totk_v100 */

/*
 * 100% Capstone- & Unicorn-verified TotK v1.4.3 UISystemOptionScreen / SelectOptionButton ABI
 *   BuildID (short): 277178B7DBA1B6D4949A84778D4ABC58B31B34F5
 *   Contract: totk-switch/re/verified_option_hook_abi_v143.json
 */
namespace totk_v143 {

static constexpr uint64_t kBssOptionHookTablePtr = 0x03adefd0ull; /* 48 B free .bss tail (0 xrefs) */
static constexpr uint64_t kBssDrsForce100Flag    = 0x03adefd8ull; /* v2.5 live per-profile DRS flag */
static constexpr uint64_t kOptionHookMagicVer    = 0x544f4b3100000001ull; /* "TOK1" | ver 1 */
static constexpr uint32_t kCustomOptionType      = 99u;

static constexpr uint64_t kFnSetTextPane         = 0x00ba1730ull; /* setTextPane(layout, pane, &span, 1, nullptr) */
static constexpr uint64_t kFnArrowPlayPressAnim  = 0x021071e8ull; /* arrow_play_press_anim(arrow) */
static constexpr uint64_t kFnArrowSetDisabled    = 0x021071fcull; /* arrow_set_disabled(arrow, bool) */

/* Verified TotK v1.4.3 aal Audio BusGraph / SubMix singletons */
static constexpr uint64_t kBssAalSystemPtr       = 0x03ace3d8ull; /* aal::System* -> +0x50 = BusMgr* (+0x180 cnt, +0x188 arr) */
static constexpr uint64_t kBssAalAudioRendPtr    = 0x03ace3e8ull; /* aal::AudioRendererMgr* -> +0x190 = MixMgr* (+0x30 submixes stride 0xE8, +0xD0 SubMixType) */

} /* namespace totk_v143 */
