/* Peakarium converter fixture.
 * Built as a tiny AArch64 shared object that contains one TPIDR_EL0 read, one
 * TPIDR_EL0 write and one svc #0, with full .eh_frame unwind tables.
 * Regenerate with tests/fixtures/make-fixtures.sh (needs clang, ld.lld and
 * llvm-objcopy from the LLVM toolchain).
 */
typedef unsigned long u64;

__attribute__((noinline)) int pk_add(int a, int b) { return a + b; }

static volatile u64 pk_sink;

__attribute__((noinline)) u64 pk_tp_read(void) {
    u64 value;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(value));
    return value;
}

__attribute__((noinline)) void pk_tp_write(u64 value) {
    __asm__ volatile("msr tpidr_el0, %0" ::"r"(value) : "memory");
}

__attribute__((noinline)) long pk_syscall(long number, long arg0, long arg1) {
    register long x8 __asm__("x8") = number;
    register long x0 __asm__("x0") = arg0;
    register long x1 __asm__("x1") = arg1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}

__attribute__((noinline)) u64 pk_use(u64 value) {
    pk_sink = value;
    return pk_tp_read() ^ value;
}
