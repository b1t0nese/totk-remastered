/*
 * Ultra-fast, 100% 4 KiB page-boundary-safe ARM64 NEON SIMD strcmp & strncmp
 * for Nintendo Switch TotK (Cortex-A57).
 *
 * Why this wins over Nintendo sdk libc strcmp (sdk+0x5b8400):
 *   Nintendo's sdk strcmp falls back to 1-byte-at-a-time scalar whenever
 *   ((s1 ^ s2) & 7) != 0 (87.5% of arbitrary string pairs) and uses 8-byte
 *   scalar when aligned. This NEON implementation compares 16 bytes/iteration
 *   REGARDLESS of relative alignment!
 *
 * Page-boundary safety proof:
 *   Every 16-byte vector load (`ldr q0, [x0]` / `ldr q1, [x1]`) is guarded by:
 *     (x0 & 0xFFF) <= 0xFF0 && (x1 & 0xFFF) <= 0xFF0
 *   Thus [x0 .. x0+15] and [x1 .. x1+15] stay strictly inside the SAME 4 KiB
 *   page as *x0 and *x1 — mathematically incapable of DataAbort on a guard page!
 *   Within 15 bytes of any page end, it steps 1 byte at a time until crossing
 *   into the next page, then immediately resumes 16-byte NEON vector loads.
 *
 * Zero-contention telemetry:
 *   Uses 4 separate 64-byte cache-line-aligned counters in .bss indexed by
 *   (tpidrro_el0 >> 9) & 3 (EL0 ThreadLocalRegion), avoiding cross-core MESI
 *   cache-line bouncing across Switch cores 0/1/2. Pure leaf function — safe
 *   even if called during sdk::_init before subsdk1::_init runs!
 */

.section ".bss", "aw", %nobits
.align 6
.global g_neon_strcmp_slots
.hidden g_neon_strcmp_slots
g_neon_strcmp_slots:
    .space  256     /* 4 slots x 64 bytes (cache line per slot: [0]=strcmp, [8]=strncmp) */

.section ".text", "ax", %progbits
.align 4

/* =========================================================================
 * int strcmp(const char *s1, const char *s2)
 * ========================================================================= */
.global strcmp
.type strcmp, %function
strcmp:
    /* Increment per-thread cache-line counter (zero cross-core atomic stall) */
    mrs     x9, tpidrro_el0
    ubfx    x9, x9, #9, #2          /* slot in 0..3 */
    adrp    x10, g_neon_strcmp_slots
    add     x10, x10, :lo12:g_neon_strcmp_slots
    add     x10, x10, x9, lsl #6    /* slot * 64 */
    ldr     x11, [x10]
    add     x11, x11, #1
    str     x11, [x10]

    /* Fast equality shortcut (common for interned resource/BGYML keys) */
    cmp     x0, x1
    b.eq    .Lstrcmp_ret_zero

    b       .Lstrcmp_check_page

.align 4
.Lstrcmp_vec_loop:
    ldr     q0, [x0]
    ldr     q1, [x1]
    cmeq    v2.16b, v0.16b, v1.16b  /* 0xFF where a[i] == b[i] */
    cmtst   v3.16b, v0.16b, v0.16b  /* 0xFF where a[i] != 0    */
    and     v2.16b, v2.16b, v3.16b  /* 0xFF iff equal AND non-NUL */
    uminv   b4, v2.16b
    umov    w4, v4.b[0]
    cbz     w4, .Lstrcmp_vec_diff
    add     x0, x0, #16
    add     x1, x1, #16

.Lstrcmp_check_page:
    and     x2, x0, #0xfff
    and     x3, x1, #0xfff
    cmp     x2, #0xff0
    b.hi    .Lstrcmp_scalar_step
    cmp     x3, #0xff0
    b.ls    .Lstrcmp_vec_loop

.Lstrcmp_scalar_step:
    ldrb    w4, [x0], #1
    ldrb    w5, [x1], #1
    cmp     w4, w5
    b.ne    .Lstrcmp_scalar_diff
    cbz     w4, .Lstrcmp_ret_zero
    /* Re-enter NEON loop as soon as both pointers are safe from page end */
    and     x2, x0, #0xfff
    and     x3, x1, #0xfff
    cmp     x2, #0xff0
    b.hi    .Lstrcmp_scalar_step
    cmp     x3, #0xff0
    b.hi    .Lstrcmp_scalar_step
    b       .Lstrcmp_vec_loop

.Lstrcmp_vec_diff:
    mvn     v2.16b, v2.16b          /* 0xFF at first diff or NUL lane */
    shrn    v2.8b, v2.8h, #4        /* 4 bits per byte lane in d2     */
    fmov    x4, d2
    rbit    x4, x4
    clz     x4, x4
    lsr     x4, x4, #2              /* exact first lane index 0..15   */
    ldrb    w0, [x0, x4]
    ldrb    w1, [x1, x4]
    sub     w0, w0, w1
    ret

.Lstrcmp_scalar_diff:
    sub     w0, w4, w5
    ret

.Lstrcmp_ret_zero:
    mov     w0, wzr
    ret
.size strcmp, . - strcmp

/* =========================================================================
 * int strncmp(const char *s1, const char *s2, size_t n)
 * ========================================================================= */
.align 4
.global strncmp
.type strncmp, %function
strncmp:
    /* Increment per-thread cache-line strncmp counter ([slot*64 + 8]) */
    mrs     x9, tpidrro_el0
    ubfx    x9, x9, #9, #2
    adrp    x10, g_neon_strcmp_slots
    add     x10, x10, :lo12:g_neon_strcmp_slots
    add     x10, x10, x9, lsl #6
    ldr     x11, [x10, #8]
    add     x11, x11, #1
    str     x11, [x10, #8]

    cbz     x2, .Lstrncmp_ret_zero
    cmp     x0, x1
    b.eq    .Lstrncmp_ret_zero

    b       .Lstrncmp_check

.align 4
.Lstrncmp_vec_loop:
    ldr     q0, [x0]
    ldr     q1, [x1]
    cmeq    v2.16b, v0.16b, v1.16b
    cmtst   v3.16b, v0.16b, v0.16b
    and     v2.16b, v2.16b, v3.16b
    uminv   b4, v2.16b
    umov    w4, v4.b[0]
    cbz     w4, .Lstrncmp_vec_diff
    add     x0, x0, #16
    add     x1, x1, #16
    subs    x2, x2, #16
    b.eq    .Lstrncmp_ret_zero

.Lstrncmp_check:
    cmp     x2, #16
    b.lo    .Lstrncmp_scalar_tail
    and     x3, x0, #0xfff
    and     x4, x1, #0xfff
    cmp     x3, #0xff0
    b.hi    .Lstrncmp_scalar_step
    cmp     x4, #0xff0
    b.ls    .Lstrncmp_vec_loop

.Lstrncmp_scalar_step:
    ldrb    w4, [x0], #1
    ldrb    w5, [x1], #1
    cmp     w4, w5
    b.ne    .Lstrncmp_scalar_diff
    cbz     w4, .Lstrncmp_ret_zero
    subs    x2, x2, #1
    b.eq    .Lstrncmp_ret_zero
    cmp     x2, #16
    b.lo    .Lstrncmp_scalar_tail
    and     x3, x0, #0xfff
    and     x4, x1, #0xfff
    cmp     x3, #0xff0
    b.hi    .Lstrncmp_scalar_step
    cmp     x4, #0xff0
    b.hi    .Lstrncmp_scalar_step
    b       .Lstrncmp_vec_loop

.Lstrncmp_scalar_tail:
    ldrb    w4, [x0], #1
    ldrb    w5, [x1], #1
    cmp     w4, w5
    b.ne    .Lstrncmp_scalar_diff
    cbz     w4, .Lstrncmp_ret_zero
    subs    x2, x2, #1
    b.ne    .Lstrncmp_scalar_tail
    mov     w0, wzr
    ret

.Lstrncmp_vec_diff:
    mvn     v2.16b, v2.16b
    shrn    v2.8b, v2.8h, #4
    fmov    x4, d2
    rbit    x4, x4
    clz     x4, x4
    lsr     x4, x4, #2
    ldrb    w0, [x0, x4]
    ldrb    w1, [x1, x4]
    sub     w0, w0, w1
    ret

.Lstrncmp_scalar_diff:
    sub     w0, w4, w5
    ret

.Lstrncmp_ret_zero:
    mov     w0, wzr
    ret
.size strncmp, . - strncmp
