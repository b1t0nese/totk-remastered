OUTPUT_ARCH(aarch64)
ENTRY(_start)

PHDRS
{
    code   PT_LOAD FLAGS(5) /* Read | Execute */;
    rodata PT_LOAD FLAGS(4) /* Read */;
    data   PT_LOAD FLAGS(6) /* Read | Write */;
    dyn    PT_DYNAMIC;
}

SECTIONS
{
    PROVIDE_HIDDEN(__start__ = 0x0);

    /* =========== CODE segment (R-X) =========== */
    . = __start__;
    PROVIDE_HIDDEN(__code_start = .);

    .text :
    {
        KEEP(*(.crt0))
        *(.text.unlikely .text.*_unlikely .text.unlikely.*)
        *(.text.exit .text.exit.*)
        *(.text.startup .text.startup.*)
        *(.text.hot .text.hot.*)
        *(.text .stub .text.* .gnu.linkonce.t.*)
        . = ALIGN(8);
    } :code

    .init :
    {
        KEEP(*(.init))
        . = ALIGN(8);
    } :code

    .plt :
    {
        *(.plt)
        *(.iplt)
        . = ALIGN(8);
    } :code

    .fini :
    {
        KEEP(*(.fini))
        . = ALIGN(8);
    } :code

    /* =========== RODATA segment (R--) =========== */
    . = ALIGN(0x1000);
    PROVIDE_HIDDEN(__rodata_start = .);

    .nx-module-name :
    {
        KEEP(*(.nx-module-name))
    } :rodata

    .rela.dyn :
    {
        *(.rela.*)
    } :rodata

    .hash :
    {
        *(.hash)
    } :rodata

    .dynsym :
    {
        *(.dynsym)
    } :rodata

    .dynstr :
    {
        *(.dynstr)
    } :rodata

    .rodata :
    {
        *(.rodata .rodata.* .gnu.linkonce.r.*)
        . = ALIGN(8);
    } :rodata

    .eh_frame_hdr :
    {
        *(.eh_frame_hdr)
        *(.eh_frame_entry .eh_frame_entry.*)
    } :rodata

    .eh_frame :
    {
        KEEP(*(.eh_frame))
        *(.eh_frame.*)
    } :rodata

    PROVIDE_HIDDEN(__eh_frame_hdr_start = ADDR(.eh_frame_hdr));
    PROVIDE_HIDDEN(__eh_frame_hdr_end   = ADDR(.eh_frame_hdr) + SIZEOF(.eh_frame_hdr));

    .gnu.version   : { *(.gnu.version) }   :rodata
    .gnu.version_d : { *(.gnu.version_d) } :rodata
    .gnu.version_r : { *(.gnu.version_r) } :rodata

    .note.gnu.build-id :
    {
        *(.note.gnu.build-id)
    } :rodata

    /* =========== DATA + BSS segment (RW-) =========== */
    . = ALIGN(0x1000);
    PROVIDE_HIDDEN(__data_start = .);

    /*
     * Pin TotkHookSharedBlock ("THOK" = 0x4B4F4854) at exact offset 0x0
     * of subsdk1's RW segment so totk-usb-agent can read/write it in ONE
     * 0.1ms CMD_MEM_PEEK / CMD_MEM_POKE right at subsdk1_rw_base + 0x0!
     */
    .totk_shared : ALIGN(64)
    {
        PROVIDE_HIDDEN(__totk_shared_start = .);
        KEEP(*(.totk_shared))
        . = ALIGN(64);
        PROVIDE_HIDDEN(__totk_shared_end = .);
    } :data

    .preinit_array :
    {
        PROVIDE_HIDDEN(__preinit_array_start = .);
        KEEP(*(.preinit_array))
        PROVIDE_HIDDEN(__preinit_array_end = .);
    } :data

    .init_array :
    {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*) SORT_BY_INIT_PRIORITY(.ctors.*)))
        KEEP(*(.init_array .ctors))
        PROVIDE_HIDDEN(__init_array_end = .);
    } :data

    .fini_array :
    {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*) SORT_BY_INIT_PRIORITY(.dtors.*)))
        KEEP(*(.fini_array .dtors))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } :data

    .data.rel.ro :
    {
        *(.data.rel.ro.local* .gnu.linkonce.d.rel.ro.local.*)
        *(.data.rel.ro .data.rel.ro.* .gnu.linkonce.d.rel.ro.*)
        . = ALIGN(8);
    } :data

    .dynamic :
    {
        PROVIDE_HIDDEN(_DYNAMIC = .);
        *(.dynamic)
    } :data :dyn

    .got :
    {
        *(.got)
        *(.igot)
    } :data

    .got.plt :
    {
        *(.got.plt)
        *(.igot.plt)
    } :data

    .data :
    {
        *(.data .data.* .gnu.linkonce.d.*)
        . = ALIGN(8);
    } :data

    /*
     * NOBITS (.bss) MUST come strictly at the end of :data so elf2nso computes
     * bss_size = p_memsz - p_filesz accurately.
     * The first 0x100 bytes are reserved exclusively for Switch rtld's
     * 0xD0-byte rtld::ModuleObject struct (pointed to by MOD0 + 0x18).
     */
    .bss (NOLOAD) : ALIGN(16)
    {
        PROVIDE_HIDDEN(__bss_start__ = .);
        PROVIDE_HIDDEN(__rtld_module_object = .);
        KEEP(*(.rtld_module_object))
        . = ALIGN(16);
        *(.dynbss)
        *(.bss .bss.* .gnu.linkonce.b.*)
        *(COMMON)
        . = ALIGN(16);
        PROVIDE_HIDDEN(__bss_end__ = .);
    } :data

    PROVIDE_HIDDEN(__end__ = .);

    /DISCARD/ :
    {
        *(.group .comment .note .ARM.* .gnu.hash .relr.dyn)
    }
}
