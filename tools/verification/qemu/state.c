/* Part of tools/verification/check_bitflow.py. Reads test cases from stdin, runs each one
   with its own registers and memory, and writes what is left of both to stdout.
   In:  number of words, offset of the memory, 64 words of code, registers, 2048 bytes.
   Out: 1 when the code stopped with a signal or else 0, registers, 2048 bytes.
   Build and run (Debian or Ubuntu: gcc-powerpc64-linux-gnu, qemu-user):
     powerpc64-linux-gnu-gcc -mcpu=970 -maltivec -O1 -fno-stack-protector -static \
         -o state state.c state.S
     qemu-ppc64 -cpu power7 ./state */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

#define MEMORY 2048
#define STATE 1088
#define BASE 0x20000000UL

extern int run_test(void *);
extern uint32_t codebuf[];
extern char save_state[], fault_state[];
static char block[4096] __attribute__((aligned(128)));
static char signal_stack[65536] __attribute__((aligned(16)));
static struct __attribute__((packed)) {
    uint32_t words, offset, code[64];
    uint8_t state[STATE], memory[MEMORY];
} in;
static struct __attribute__((packed)) {
    uint32_t stopped;
    uint8_t state[STATE], memory[MEMORY];
} out;

/* An illegal instruction or a bad address: go on at fault_state, with r13 back. */
static void stop(int number, siginfo_t *info, void *context) {
    ucontext_t *c = context;
    c->uc_mcontext.gp_regs[32] = (unsigned long)fault_state;
    c->uc_mcontext.gp_regs[13] = (unsigned long)block;
}

int main(void) {
    stack_t stack = {.ss_sp = signal_stack, .ss_size = sizeof signal_stack};
    struct sigaction action;
    int signals[] = {SIGILL, SIGSEGV, SIGBUS, SIGFPE, SIGTRAP};
    static char from[1 << 20], to[1 << 20];
    char *memory;

    sigaltstack(&stack, 0);
    memset(&action, 0, sizeof action);
    action.sa_sigaction = stop;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    for (int i = 0; i < 5; i++)
        sigaction(signals[i], &action, 0);
    memory = mmap((void *)BASE, 0x10000, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (memory == MAP_FAILED)
        return 2;
    mprotect((void *)((unsigned long)codebuf & ~0xffffUL), 0x20000,
             PROT_READ | PROT_WRITE | PROT_EXEC);
    setvbuf(stdin, from, _IOFBF, sizeof from);
    setvbuf(stdout, to, _IOFBF, sizeof to);
    while (fread(&in, sizeof in, 1, stdin) == 1) {
        long back = (long)save_state - (long)(codebuf + in.words);
        memcpy(memory + in.offset, in.memory, MEMORY);
        memcpy(block, in.state, STATE);
        memcpy(codebuf, in.code, 4 * in.words);
        codebuf[in.words] = 0x48000000 | (back & 0x3fffffc);
        for (uint32_t k = 0; k <= in.words; k++)
            __asm__ volatile("dcbst 0,%0; sync; icbi 0,%0; isync" ::"r"(codebuf + k));
        out.stopped = run_test(block);
        memcpy(out.state, block, STATE);
        memcpy(out.memory, memory + in.offset, MEMORY);
        fwrite(&out, sizeof out, 1, stdout);
    }
    return 0;
}
