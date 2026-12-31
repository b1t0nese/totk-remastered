/*
 * Nintendo Switch subsdk1 crt0 + MOD0 header + minimal SVC wrappers.
 *
 * Verified directly against BOTH TotK v1.0.0 rtld (7501ABFE...) AND v1.4.3 rtld (263C3426..., SDK 21.4.1.0):
 *   - offset 0x00: 0x00000000 (exact Nintendo subsdk NSO standard; required by SDK 18+/21.4.1.0 rtld
 *                  at 0x1118 `cbz w8, #0x112c` so rtld does NOT misinterpret [base+0x08] "MOD0" as an
 *                  SDK-version pointer! Identical to Nintendo's own v1.0.0 main/subsdk0/sdk headers.)
 *   - offset 0x04: 32-bit unsigned offset to MOD0 header (0x08)
 *   - offset 0x08: MOD0 magic + 6 32-bit offsets relative to _mod0_start:
 *       +0x04: _DYNAMIC - _mod0_start
 *       +0x08: __bss_start__ - _mod0_start
 *       +0x0C: __bss_end__ - _mod0_start
 *       +0x10: __eh_frame_hdr_start - _mod0_start
 *       +0x14: __eh_frame_hdr_end - _mod0_start
 *       +0x18: __rtld_module_object - _mod0_start (rtld writes 0xD0 bytes here)
 *   - rtld executes DT_INIT (_totk_subsdk_init) after zeroing .bss, relocating
 *     DT_RELACOUNT R_AARCH64_RELATIVE entries, and resolving symbols — BEFORE nnMain.
 */

.section ".crt0", "ax", %progbits
.align 2
.global _start
.hidden _start
_start:
    .word   0x00000000
    .word   _mod0_start - _start

.global _mod0_start
.hidden _mod0_start
_mod0_start:
    .ascii  "MOD0"
    .word   _DYNAMIC             - _mod0_start
    .word   __bss_start__        - _mod0_start
    .word   __bss_end__          - _mod0_start
    .word   __eh_frame_hdr_start - _mod0_start
    .word   __eh_frame_hdr_end   - _mod0_start
    .word   __rtld_module_object - _mod0_start

/* Module name embedded at start of .rodata for NSO0 header metadata */
.section ".nx-module-name", "a", %progbits
.align 2
    .word   0
    .word   .Lmod_name_end - .Lmod_name_start
.Lmod_name_start:
    .ascii  "totk-engine-hook.nss"
.Lmod_name_end:
    .byte   0
.align 2

/* Reserve 256 bytes (0x100 > 0xD0 required by rtld::ModuleObject) at .bss start */
.section ".rtld_module_object", "aw", %nobits
.align 4
    .space  0x100

.section ".text", "ax", %progbits
.align 2

/*
 * DT_INIT entrypoint invoked automatically by Switch rtld (CallInit @ rtld+0x860).
 * Runs any .init_array constructors, then invokes totk_hook_init().
 */
.global _totk_subsdk_init
.hidden _totk_subsdk_init
.type _totk_subsdk_init, %function
_totk_subsdk_init:
    stp     x29, x30, [sp, #-0x20]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]

    /* Walk __init_array_start .. __init_array_end */
    adrp    x19, __init_array_start
    add     x19, x19, :lo12:__init_array_start
    adrp    x20, __init_array_end
    add     x20, x20, :lo12:__init_array_end
.Linit_loop:
    cmp     x19, x20
    b.hs    .Linit_done
    ldr     x8, [x19], #8
    cbz     x8, .Linit_loop
    blr     x8
    b       .Linit_loop
.Linit_done:
    bl      totk_hook_init

    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x20
    ret
.size _totk_subsdk_init, . - _totk_subsdk_init

/*
 * DT_FINI entrypoint invoked by Switch rtld on clean exit.
 */
.global _totk_subsdk_fini
.hidden _totk_subsdk_fini
.type _totk_subsdk_fini, %function
_totk_subsdk_fini:
    stp     x29, x30, [sp, #-0x20]!
    mov     x29, sp
    stp     x19, x20, [sp, #0x10]

    bl      totk_hook_fini

    /* Walk __fini_array_end .. __fini_array_start in reverse */
    adrp    x19, __fini_array_start
    add     x19, x19, :lo12:__fini_array_start
    adrp    x20, __fini_array_end
    add     x20, x20, :lo12:__fini_array_end
.Lfini_loop:
    cmp     x20, x19
    b.ls    .Lfini_done
    ldr     x8, [x20, #-8]!
    cbz     x8, .Lfini_loop
    blr     x8
    b       .Lfini_loop
.Lfini_done:
    ldp     x19, x20, [sp, #0x10]
    ldp     x29, x30, [sp], #0x20
    ret
.size _totk_subsdk_fini, . - _totk_subsdk_fini

/*
 * uint64_t totk_get_self_base(void)
 * Returns the runtime load address of this subsdk1 NSO (_start).
 */
.global totk_get_self_base
.hidden totk_get_self_base
.type totk_get_self_base, %function
totk_get_self_base:
    adrp    x0, _start
    add     x0, x0, :lo12:_start
    ret
.size totk_get_self_base, . - totk_get_self_base

/*
 * uint32_t totk_svc_query_memory(TotkMemoryInfo *out_info, uint32_t *out_pageinfo, uint64_t addr)
 * Identical to Switch rtld+0x14b4 (svc #0x06, whitelisted in TotK main.npdm).
 */
.global totk_svc_query_memory
.hidden totk_svc_query_memory
.type totk_svc_query_memory, %function
totk_svc_query_memory:
    str     x1, [sp, #-0x10]!
    svc     #0x06
    ldr     x2, [sp]
    str     w1, [x2]
    add     sp, sp, #0x10
    ret
.size totk_svc_query_memory, . - totk_svc_query_memory

/*
 * uint64_t totk_get_system_tick(void)
 * Identical to sdk nn::os::GetSystemTick() (19.2 MHz CNTPCT_EL0).
 */
.global totk_get_system_tick
.hidden totk_get_system_tick
.type totk_get_system_tick, %function
totk_get_system_tick:
    mrs     x0, cntpct_el0
    ret
.size totk_get_system_tick, . - totk_get_system_tick

/*
 * void totk_svc_sleep_thread(int64_t ns)
 * Identical to sdk svcSleepThread (sdk+0x15835c: svc #0x0b; ret; whitelisted in main.npdm).
 */
.global totk_svc_sleep_thread
.hidden totk_svc_sleep_thread
.type totk_svc_sleep_thread, %function
totk_svc_sleep_thread:
    svc     #0x0b
    ret
.size totk_svc_sleep_thread, . - totk_svc_sleep_thread

/*
 * uint64_t totk_bench_cpu_chain_ticks(void)
 * Pure-ARM64 32,768-cycle dependent-ADD micro-benchmark (~32 us at 1020 MHz, ~18 us at 1785 MHz).
 * 16 dependent `add x0, x0, #1` per iteration x 2048 iterations = 32,768 sequential ALU cycles
 * (loop subs/b.ne overlaps on Cortex-A57 second ALU port -> 0 loop overhead).
 * Returns exact 19.2 MHz CNTPCT_EL0 delta: CPU_MHz = 629146 / min_ticks.
 */
.align 4
.global totk_bench_cpu_chain_ticks
.hidden totk_bench_cpu_chain_ticks
.type totk_bench_cpu_chain_ticks, %function
totk_bench_cpu_chain_ticks:
    mov     x0, xzr
    mov     x1, #2048
    isb
    mrs     x2, cntpct_el0
    isb
.Lcpu_bench_loop:
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    add     x0, x0, #1
    subs    x1, x1, #1
    b.ne    .Lcpu_bench_loop
    /* Force serialization dependent on x0 before reading end CNTPCT_EL0 */
    cbz     x0, .Lcpu_bench_done
.Lcpu_bench_done:
    isb
    mrs     x3, cntpct_el0
    sub     x0, x3, x2
    ret
.size totk_bench_cpu_chain_ticks, . - totk_bench_cpu_chain_ticks
