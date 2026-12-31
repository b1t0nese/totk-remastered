#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint8_t  NVNboolean;
typedef uint64_t NVNbufferAddress;
typedef int32_t  NVNenum;

/* Opaque NVN object types */
typedef struct NVNdevice        NVNdevice;
typedef struct NVNdeviceBuilder NVNdeviceBuilder;
typedef struct NVNqueue         NVNqueue;
typedef struct NVNwindow        NVNwindow;
typedef struct NVNwindowBuilder NVNwindowBuilder;
typedef struct NVNcommandBuffer NVNcommandBuffer;
typedef struct NVNtexture       NVNtexture;
typedef struct NVNtextureBuilder NVNtextureBuilder;
typedef struct NVNtextureView   NVNtextureView;
typedef struct NVNsamplerBuilder NVNsamplerBuilder;
typedef struct NVNprogram       NVNprogram;
typedef struct NVNshaderData    NVNshaderData;
typedef struct NVNmemoryPool    NVNmemoryPool;
typedef struct NVNmemoryPoolBuilder NVNmemoryPoolBuilder;
typedef struct NVNsync          NVNsync; /* sizeof(NVNsync) == 0x40, verified v100 0x00e9dc14 */

/* Verified against TotK v1.0.0 main @ 0x029b5dcc (stride 0x10 = 16 bytes) */
typedef struct NVNcounterData {
    uint64_t counter;
    uint64_t timestamp;
} NVNcounterData;

#ifdef __cplusplus
static_assert(sizeof(NVNcounterData) == 16u, "NVNcounterData must be 16 bytes");
#endif

typedef void (*PFNNVNGENERICFUNCPTRPROC)(void);

/* Verified against TotK v1.0.0 main LUT at 0x03766a58 */
enum NVNtextureTarget {
    NVN_TEXTURE_TARGET_1D                     = 0,
    NVN_TEXTURE_TARGET_2D                     = 1,
    NVN_TEXTURE_TARGET_3D                     = 2,
    NVN_TEXTURE_TARGET_1D_ARRAY               = 3,
    NVN_TEXTURE_TARGET_2D_ARRAY               = 4,
    NVN_TEXTURE_TARGET_2D_MULTISAMPLE         = 5,
    NVN_TEXTURE_TARGET_2D_MULTISAMPLE_ARRAY   = 6,
    NVN_TEXTURE_TARGET_RECTANGLE              = 7,
    NVN_TEXTURE_TARGET_CUBEMAP                = 8,
    NVN_TEXTURE_TARGET_CUBEMAP_ARRAY          = 9,
    NVN_TEXTURE_TARGET_BUFFER                 = 10,
};

/* Verified against TotK v1.0.0 main nvnCommandBufferReportCounter callsites */
enum NVNcounterType {
    NVN_COUNTER_TYPE_TIMESTAMP                = 0x00, /* Bottom-of-pipe GPU completion timestamp */
    NVN_COUNTER_TYPE_SAMPLES_PASSED           = 0x01,
    NVN_COUNTER_TYPE_TIMESTAMP_TOP            = 0x10, /* Top-of-pipe GPU timestamp */
};

/* Verified against TotK v1.0.0 main nvnMemoryPoolBuilderSetFlags callsites (0x12, 0x22, 0x62) */
enum NVNmemoryPoolFlags {
    NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS       = 0x01,
    NVN_MEMORY_POOL_FLAGS_CPU_UNCACHED        = 0x02,
    NVN_MEMORY_POOL_FLAGS_CPU_CACHED          = 0x04,
    NVN_MEMORY_POOL_FLAGS_GPU_NO_ACCESS       = 0x08,
    NVN_MEMORY_POOL_FLAGS_GPU_UNCACHED        = 0x10,
    NVN_MEMORY_POOL_FLAGS_GPU_CACHED          = 0x20,
    NVN_MEMORY_POOL_FLAGS_SHADER_CODE         = 0x40,
    NVN_MEMORY_POOL_FLAGS_COMPRESSIBLE        = 0x80,
};

/* Verified against TotK v1.0.0 main LUT at 0x03766ba0 & 0x00030b78..0x00030bf4 */
enum NVNminFilter {
    NVN_MIN_FILTER_NEAREST                 = 0,
    NVN_MIN_FILTER_LINEAR                  = 1,
    NVN_MIN_FILTER_NEAREST_MIPMAP_NEAREST  = 2,
    NVN_MIN_FILTER_LINEAR_MIPMAP_NEAREST   = 3,
    NVN_MIN_FILTER_NEAREST_MIPMAP_LINEAR   = 4,
    NVN_MIN_FILTER_LINEAR_MIPMAP_LINEAR    = 5,
};

enum NVNmagFilter {
    NVN_MAG_FILTER_NEAREST                 = 0,
    NVN_MAG_FILTER_LINEAR                  = 1,
};

enum NVNwrapMode {
    NVN_WRAP_MODE_CLAMP                    = 0,
    NVN_WRAP_MODE_REPEAT                   = 1,
    NVN_WRAP_MODE_CLAMP_TO_EDGE            = 2,
    NVN_WRAP_MODE_CLAMP_TO_BORDER          = 3,
    NVN_WRAP_MODE_MIRROR_CLAMP             = 4,
    NVN_WRAP_MODE_MIRROR_CLAMP_TO_EDGE     = 5,
    NVN_WRAP_MODE_MIRRORED_REPEAT          = 6,
    NVN_WRAP_MODE_MIRROR_CLAMP_TO_BORDER   = 7,
};

/* Verified Switch NVN C API sync enums (NVNsyncCondition, NVNsyncFlagBits, NVNsyncWaitResult) */
enum NVNsyncCondition {
    NVN_SYNC_CONDITION_ALL_GPU_COMMANDS_COMPLETE    = 0,
    NVN_SYNC_CONDITION_GRAPHICS_WORLD_SPACE_COMPLETE = 1,
};

enum NVNsyncFlagBits {
    NVN_SYNC_FLAG_FLUSH_FOR_CPU_BIT                 = 0x00000001,
};

enum NVNsyncWaitResult {
    NVN_SYNC_WAIT_RESULT_ALREADY_SIGNALED           = 0,
    NVN_SYNC_WAIT_RESULT_CONDITION_SATISFIED        = 1,
    NVN_SYNC_WAIT_RESULT_TIMEOUT_EXPIRED            = 2,
    NVN_SYNC_WAIT_RESULT_FAILED                     = 3,
};

/* Verified NVN C ABI function pointer typedefs */
typedef PFNNVNGENERICFUNCPTRPROC (*PFNNVNBOOTSTRAPLOADERPROC)(const char *name);
typedef PFNNVNGENERICFUNCPTRPROC (*PFNNVNDEVICEGETPROCADDRESSPROC)(const NVNdevice *device, const char *name);
typedef NVNboolean (*PFNNVNDEVICEINITIALIZEPROC)(NVNdevice *device, const NVNdeviceBuilder *builder);
typedef uint64_t (*PFNNVNDEVICEGETTIMESTAMPINNANOSECONDSPROC)(const NVNdevice *device, const NVNcounterData *counterData);

typedef void (*PFNNVNQUEUEPRESENTTEXTUREPROC)(NVNqueue *queue, NVNwindow *window, int textureIndex);

typedef void (*PFNNVNCOMMANDBUFFERBEGINRECORDINGPROC)(NVNcommandBuffer *cmdBuf);
typedef uint64_t (*PFNNVNCOMMANDBUFFERENDRECORDINGPROC)(NVNcommandBuffer *cmdBuf);
typedef void (*PFNNVNCOMMANDBUFFERSETRENDERTARGETSPROC)(
    NVNcommandBuffer *cmdBuf,
    int numColors,
    const NVNtexture * const *colors,
    const NVNtextureView * const *colorViews,
    const NVNtexture *depthStencil,
    const NVNtextureView *depthStencilView);
typedef void (*PFNNVNCOMMANDBUFFERCLEARDEPTHSTENCILPROC)(
    NVNcommandBuffer *cmdBuf,
    float depthValue,
    NVNboolean depthMask,
    int stencilValue,
    int stencilMask);
typedef void (*PFNNVNCOMMANDBUFFERSETSCISSORPROC)(
    NVNcommandBuffer *cmdBuf,
    int x,
    int y,
    int width,
    int height);
typedef void (*PFNNVNCOMMANDBUFFERDRAWELEMENTSPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum mode,
    NVNenum type,
    int count,
    NVNbufferAddress indexBuffer);
typedef void (*PFNNVNCOMMANDBUFFERDRAWELEMENTSBASEVERTEXPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum mode,
    NVNenum type,
    int count,
    NVNbufferAddress indexBuffer,
    int baseVertex);
typedef void (*PFNNVNCOMMANDBUFFERDRAWELEMENTSINSTANCEDPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum mode,
    NVNenum type,
    int count,
    NVNbufferAddress indexBuffer,
    int baseVertex,
    int baseInstance,
    int instanceCount);
typedef void (*PFNNVNCOMMANDBUFFERDRAWARRAYSPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum mode,
    int first,
    int count);
typedef void (*PFNNVNCOMMANDBUFFERDRAWARRAYSINSTANCEDPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum mode,
    int first,
    int count,
    int baseInstance,
    int instanceCount);
typedef void (*PFNNVNCOMMANDBUFFERREPORTCOUNTERPROC)(
    NVNcommandBuffer *cmdBuf,
    NVNenum counter,
    NVNbufferAddress buffer);

typedef void (*PFNNVNTEXTUREBUILDERSETSIZE2DPROC)(NVNtextureBuilder *builder, int width, int height);
typedef void (*PFNNVNTEXTUREBUILDERSETSIZE3DPROC)(NVNtextureBuilder *builder, int width, int height, int depth);
typedef void (*PFNNVNTEXTUREBUILDERSETTARGETPROC)(NVNtextureBuilder *builder, NVNenum target);
typedef NVNboolean (*PFNNVNTEXTUREINITIALIZEPROC)(NVNtexture *texture, const NVNtextureBuilder *builder);
typedef size_t (*PFNNVNTEXTUREGETSTORAGESIZEPROC)(const NVNtexture *texture);
typedef int (*PFNNVNTEXTUREGETWIDTHPROC)(const NVNtexture *texture);
typedef int (*PFNNVNTEXTUREGETHEIGHTPROC)(const NVNtexture *texture);
typedef int (*PFNNVNTEXTUREGETDEPTHPROC)(const NVNtexture *texture);
typedef int (*PFNNVNTEXTUREGETLEVELSPROC)(const NVNtexture *texture);
typedef NVNenum (*PFNNVNTEXTUREGETFORMATPROC)(const NVNtexture *texture);
typedef NVNenum (*PFNNVNTEXTUREGETTARGETPROC)(const NVNtexture *texture);
typedef NVNboolean (*PFNNVNTEXTUREVIEWGETLAYERSPROC)(const NVNtextureView *view, int *minLayer, int *numLayers);

typedef void (*PFNNVNSAMPLERBUILDERSETMAXANISOTROPYPROC)(NVNsamplerBuilder *builder, float maxAniso);
typedef void (*PFNNVNSAMPLERBUILDERSETLODBIASPROC)(NVNsamplerBuilder *builder, float bias);
typedef void (*PFNNVNSAMPLERBUILDERGETMINMAGFILTERPROC)(const NVNsamplerBuilder *builder, NVNenum *min, NVNenum *mag);
typedef void (*PFNNVNSAMPLERBUILDERGETWRAPMODEPROC)(const NVNsamplerBuilder *builder, NVNenum *s, NVNenum *t, NVNenum *r);
typedef void (*PFNNVNSAMPLERBUILDERGETLODCLAMPPROC)(const NVNsamplerBuilder *builder, float *minLod, float *maxLod);

typedef void (*PFNNVNWINDOWSETPRESENTINTERVALPROC)(NVNwindow *window, int presentInterval);
typedef void (*PFNNVNWINDOWBUILDERSETTEXTURESPROC)(NVNwindowBuilder *builder, int numTextures, NVNtexture * const *textures);

typedef NVNboolean (*PFNNVNPROGRAMSETSHADERSPROC)(NVNprogram *program, int count, const NVNshaderData *stageData);

typedef void (*PFNNVNMEMORYPOOLBUILDERSETDEFAULTSPROC)(NVNmemoryPoolBuilder *builder);
typedef void (*PFNNVNMEMORYPOOLBUILDERSETDEVICEPROC)(NVNmemoryPoolBuilder *builder, NVNdevice *device);
typedef void (*PFNNVNMEMORYPOOLBUILDERSETFLAGSPROC)(NVNmemoryPoolBuilder *builder, int flags);
typedef void (*PFNNVNMEMORYPOOLBUILDERSETSTORAGEPROC)(NVNmemoryPoolBuilder *builder, void *memory, size_t size);
typedef NVNboolean (*PFNNVNMEMORYPOOLINITIALIZEPROC)(NVNmemoryPool *pool, const NVNmemoryPoolBuilder *builder);
typedef void *(*PFNNVNMEMORYPOOLMAPPROC)(const NVNmemoryPool *pool);
typedef NVNbufferAddress (*PFNNVNMEMORYPOOLGETBUFFERADDRESSPROC)(const NVNmemoryPool *pool);
typedef size_t (*PFNNVNMEMORYPOOLGETSIZEPROC)(const NVNmemoryPool *pool);

typedef NVNboolean (*PFNNVNSYNCINITIALIZEPROC)(NVNsync *sync, NVNdevice *device);
typedef void (*PFNNVNSYNCFINALIZEPROC)(NVNsync *sync);
typedef void (*PFNNVNQUEUEFENCESYNCPROC)(NVNqueue *queue, NVNsync *sync, NVNenum condition, int flags);
typedef NVNenum (*PFNNVNSYNCWAITPROC)(const NVNsync *sync, uint64_t timeoutNs);

/* Nintendo SDK / main C ABI helpers resolved dynamically via DT_HASH / DT_GNU_HASH */
typedef void *(*PFNALIGNEDALLOCPROC)(size_t alignment, size_t size);
typedef void (*PFNSETCPUBOOSTMODEPROC)(int mode);
typedef int  (*PFNGETPERFORMANCEMODEPROC)(void);
typedef void (*PFNSETPERFORMANCECONFIGURATIONPROC)(int perfMode, int perfConfig);
typedef uint64_t (*PFNGETDESIREDLANGUAGEPROC)(void);

/* Nintendo SDK nn::audio C ABI hooks (resolved from sdk NSO for live multi-channel mixer) */
typedef void (*PFNNNAUDIOSETFINALMIXVOLPROC)(void *finalMix, float volume);
typedef void (*PFNNNAUDIOSETSUBMIXVOLPROC)(void *subMix, float volume);
typedef void (*PFNNNAUDIOSETSUBMIXDESTSUBPROC)(void *config, void *srcSubMix, void *dstSubMix);
typedef void (*PFNNNAUDIOSETSUBMIXDESTFINPROC)(void *config, void *srcSubMix, void *dstFinalMix);
typedef uint32_t (*PFNNNAUDIOREQUESTUPDATEPROC)(uint64_t handle, const void *config);

/* Verified TotK v1.4.3 UISystemOptionScreen & SelectOptionButton ABI (verified_option_hook_abi_v143.json) */
typedef struct TotkUiTextSpan {
    const uint16_t *utf16_ptr;   /* +0x00: NUL-terminated UTF-16LE */
    uint32_t        char_len;    /* +0x08: UTF-16 code units INCLUDING NUL (wcslen + 1) */
    uint32_t        _pad;        /* +0x0C: 0 */
    int64_t         unk_minus1;  /* +0x10: -1LL (0xFFFFFFFFFFFFFFFFULL) */
} TotkUiTextSpan;

typedef struct TotkOptionSetEntry {
    uint32_t        option_type;        /* +0x00: 99 */
    uint32_t        button_type;        /* +0x04: 1 (Selection) */
    uint32_t        sub_id;             /* +0x08: 0 */
    uint32_t        _pad;               /* +0x0C: 0 */
    uint32_t        choice_count;       /* +0x10: 4 */
    uint32_t        _pad2;              /* +0x14: 0 */
    const uint32_t *choice_array;       /* +0x18: {0, 1, 2, 3} */
    uint32_t        game_data_hash;     /* +0x20: 0 */
    uint32_t        check_display_hash; /* +0x24: 0 (always visible) */
} TotkOptionSetEntry;

typedef struct TotkOptionHookTable {
    uint64_t magic_ver;                                   /* +0x00: 0x544F4B3100000001ULL */
    int   (*cb_get_visible_count)(int orig_count);        /* +0x08 */
    void *(*cb_get_visible_entry)(void *tbl, int vis_idx);/* +0x10 */
    void *(*cb_find_by_opt_type)(void *tbl, uint32_t opt);/* +0x18 */
    void  (*cb_select_btn_setup)(void *btn, void *entry); /* +0x20 */
    void  (*cb_select_btn_step)(void *btn, int dir_or_a); /* +0x28 */
    void  (*cb_update_caption)(void *scr, uint32_t opt);  /* +0x30 */
    uint64_t reserved;                                    /* +0x38: 0 */
} TotkOptionHookTable;

#ifdef __cplusplus
static_assert(sizeof(TotkUiTextSpan) == 24u, "TotkUiTextSpan must be 24 bytes");
static_assert(offsetof(TotkUiTextSpan, char_len) == 0x08u, "char_len off");
static_assert(offsetof(TotkUiTextSpan, unk_minus1) == 0x10u, "unk_minus1 off");
static_assert(sizeof(TotkOptionSetEntry) == 40u, "TotkOptionSetEntry must be 40 bytes");
static_assert(offsetof(TotkOptionSetEntry, choice_count) == 0x10u, "choice_count off");
static_assert(offsetof(TotkOptionSetEntry, choice_array) == 0x18u, "choice_array off");
static_assert(offsetof(TotkOptionSetEntry, game_data_hash) == 0x20u, "game_data_hash off");
static_assert(offsetof(TotkOptionSetEntry, check_display_hash) == 0x24u, "check_display_hash off");
static_assert(sizeof(TotkOptionHookTable) == 64u, "TotkOptionHookTable must be 64 bytes");
static_assert(offsetof(TotkOptionHookTable, cb_get_visible_count) == 0x08u, "cb_get_visible_count off");
static_assert(offsetof(TotkOptionHookTable, cb_get_visible_entry) == 0x10u, "cb_get_visible_entry off");
static_assert(offsetof(TotkOptionHookTable, cb_find_by_opt_type) == 0x18u, "cb_find_by_opt_type off");
static_assert(offsetof(TotkOptionHookTable, cb_select_btn_setup) == 0x20u, "cb_select_btn_setup off");
static_assert(offsetof(TotkOptionHookTable, cb_select_btn_step) == 0x28u, "cb_select_btn_step off");
static_assert(offsetof(TotkOptionHookTable, cb_update_caption) == 0x30u, "cb_update_caption off");
static_assert(offsetof(TotkOptionHookTable, reserved) == 0x38u, "reserved off");
#endif

typedef uint8_t (*PFNTOTKSETTEXTPANEPROC)(void *layout, const char *paneName, const TotkUiTextSpan *span, uint8_t updateLayout, void *ext);
typedef void    (*PFNTOTKARROWPLAYANIMPROC)(void *arrow);
typedef void    (*PFNTOTKARROWSETDISABLEDPROC)(void *arrow, uint8_t disabled);
typedef void    (*PFNTOTKDECIDEANIMPROC)(void *decideAnim, float speed);

/* Verified Nintendo SDK nn::fs C ABI (identical in v1.0.0 & v1.4.3 sdk) */
typedef struct NnFsFileHandle {
    uint64_t handle;
} NnFsFileHandle;

typedef struct NnFsWriteOption {
    int32_t flags; /* bit 0 = Flush (1) */
} NnFsWriteOption;

enum NnFsOpenMode {
    NN_FS_OPEN_MODE_READ         = 1,
    NN_FS_OPEN_MODE_WRITE        = 2,
    NN_FS_OPEN_MODE_ALLOW_APPEND = 4,
};

typedef uint32_t (*PFNNNFSMOUNTSAVEDATAPROC)(const char *name, const void *uid);
typedef void     (*PFNNNFSUNMOUNTPROC)(const char *name);
typedef uint32_t (*PFNNNFSGETENTRYTYPEPROC)(int32_t *outType, const char *path);
typedef uint32_t (*PFNNNFSCREATEFILEPROC)(const char *path, int64_t size);
typedef uint32_t (*PFNNNFSOPENFILEPROC)(NnFsFileHandle *outHandle, const char *path, int mode);
typedef uint32_t (*PFNNNFSREADFILEPROC)(size_t *outSize, NnFsFileHandle handle, int64_t offset, void *buf, size_t size);
typedef uint32_t (*PFNNNFSWRITEFILEPROC)(NnFsFileHandle handle, int64_t offset, const void *buf, size_t size, const NnFsWriteOption *opt);
typedef uint32_t (*PFNNNFSFLUSHFILEPROC)(NnFsFileHandle handle);
typedef void     (*PFNNNFSCLOSEFILEPROC)(NnFsFileHandle handle);
typedef uint32_t (*PFNNNFSCOMMITPROC)(const char *name);

#ifdef __cplusplus
}
#endif
