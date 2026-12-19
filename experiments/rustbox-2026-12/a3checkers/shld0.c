/* Does SHLD/SHRD with a masked count of zero write its destination?
   (1) 32-bit register destination in 64-bit mode: are bits 63:32 cleared?
   (2) memory destination on a read-only page: does it fault? */
#include <stdio.h>
#include <stdint.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define REG(name, insn) static uint64_t name(void) { uint64_t r; \
    __asm__ volatile("movabs $0xdeadbeef12345678, %%rsi\n\tmov $0x9abcdef0, %%ecx\n\t" insn "\n\tmov %%rsi, %0" \
    : "=r"(r) : : "rsi", "rcx", "cc"); return r; }
REG(shld_imm0, "shld $0, %%ecx, %%esi")
REG(shld_imm32, "shld $32, %%ecx, %%esi")
REG(shrd_imm0, "shrd $0, %%ecx, %%esi")
REG(shld_cl0, "push %%rcx\n\txor %%ecx, %%ecx\n\tshld %%cl, %%ecx, %%esi\n\tpop %%rcx")
REG(shl_imm0, "shl $0, %%esi")
REG(shl_cl0, "push %%rcx\n\txor %%ecx, %%ecx\n\tshl %%cl, %%esi\n\tpop %%rcx")
REG(shld_imm1, "shld $1, %%ecx, %%esi")

static int faults(int which, void *page) {
    pid_t pid = fork();
    if (pid == 0) {
        uint32_t *p = page;
        if (which == 0) __asm__ volatile("mov $1, %%ecx\n\tshldl $0, %%ecx, (%0)" : : "r"(p) : "rcx", "memory", "cc");
        if (which == 1) __asm__ volatile("mov $1, %%ecx\n\tshrdl $0, %%ecx, (%0)" : : "r"(p) : "rcx", "memory", "cc");
        if (which == 2) __asm__ volatile("mov $1, %%ecx\n\tshldl $1, %%ecx, (%0)" : : "r"(p) : "rcx", "memory", "cc");
        if (which == 3) __asm__ volatile("movl (%0), %%ecx" : : "r"(p) : "rcx", "memory");
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
    return WIFSIGNALED(status) ? WTERMSIG(status) : 0;
}

int main(void) {
    printf("before            0xdeadbeef12345678\n");
    printf("shld esi,ecx,0    0x%016llx\n", (unsigned long long)shld_imm0());
    printf("shld esi,ecx,32   0x%016llx\n", (unsigned long long)shld_imm32());
    printf("shrd esi,ecx,0    0x%016llx\n", (unsigned long long)shrd_imm0());
    printf("shld esi,ecx,cl=0 0x%016llx\n", (unsigned long long)shld_cl0());
    printf("shl esi,0         0x%016llx\n", (unsigned long long)shl_imm0());
    printf("shl esi,cl=0      0x%016llx\n", (unsigned long long)shl_cl0());
    printf("shld esi,ecx,1    0x%016llx\n", (unsigned long long)shld_imm1());
    void *page = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    *(uint32_t *)page = 0x11223344;
    mprotect(page, 4096, PROT_READ);
    printf("read-only page: shld [m],ecx,0 signal %d; shrd [m],ecx,0 signal %d; shld [m],ecx,1 signal %d; load signal %d\n",
           faults(0, page), faults(1, page), faults(2, page), faults(3, page));
    return 0;
}
