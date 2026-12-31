/* Peakarium converter fixture that uses x18 as a general register.
 * Two functions, four x18 uses in total: one x18 destination, one x18 source,
 * one x18 load and one x18 store. Built as a tiny AArch64 shared object with
 * .eh_frame unwind tables. Regenerate with tests/fixtures/make-fixtures.sh
 * (clang, ld.lld) or with GNU as/ld (the checked-in file was built with GNU
 * binutils 2.42 for aarch64-linux-gnu; GNU ld needs
 * -z max-page-size=0x4000 so the load segments separate on 16 KiB pages).
 */

    .text

    .align 2
    .globl pk_x18_add
    .type pk_x18_add, %function
pk_x18_add:
    .cfi_startproc
    add x18, x0, #1
    mov x0, x18
    ret
    .cfi_endproc
    .size pk_x18_add, .-pk_x18_add

    .align 2
    .globl pk_x18_mem
    .type pk_x18_mem, %function
pk_x18_mem:
    .cfi_startproc
    ldr x18, [x0]
    str x18, [x0, #8]
    ret
    .cfi_endproc
    .size pk_x18_mem, .-pk_x18_mem

    .section .note.GNU-stack,"",%progbits
