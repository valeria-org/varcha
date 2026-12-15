/* Packed x86 records through the C ABI.
   Usage: c_bench STREAM.bin ROUNDS MIN_INSTRUCTIONS [MODE]
   Prints median ns per instruction for batch decoding alone and for decoding
   plus reading the header and all operands of every record. MODE is 16, 32
   or 64 (default): the profile's mode, with the stream starting at 0x1000,
   0x401000 or 0x140001000, the addresses of the packed-record benchmark. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 199309L /* clock_gettime */
#endif
#include <varcha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>

static double now_ns(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1e9 / (double)f.QuadPart;
}
#else
static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}
#endif

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static volatile uint64_t sink;

/* 0 keeps va_default's mode. */
static uint32_t mode_bits;

/* Decode the whole stream in batches of 64. Returns the instruction count. */
static size_t pass(const uint8_t *data, size_t len, int details) {
    va_profile p;
    va_default(VA_X86, &p);
    if (mode_bits) p.mode = mode_bits;
    va_x86_inst rows[64];
    va_cursor at = {0};
    at.ip = mode_bits == 16 ? 0x1000u : mode_bits == 32 ? 0x401000u : 0x140001000ull;
    size_t total = 0, written = 0, needed = 0;
    uint64_t acc = 0;
    while (at.position < len) {
        int32_t rc = va_x86_decode(p, data + at.position, len - at.position, 1, &at, rows,
                                   sizeof(rows[0]), 64, &written, &needed);
        if (rc != VA_OK) {
            fprintf(stderr, "decode failed %d at %zu\n", rc, at.position);
            exit(1);
        }
        for (size_t k = 0; k < written; ++k) {
            if (details) {
                va_x86_header h;
                va_operand ops[5];
                size_t n = 0;
                va_x86_inst_header(&rows[k], &h);
                va_x86_inst_operands(&rows[k], ops, 5, &n);
                acc += h.code ^ h.len ^ n ^ ops[0].value;
            } else {
                acc += rows[k].opaque[5];
            }
        }
        total += written;
    }
    sink += acc;
    return total;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    if (argc > 4) {
        mode_bits = (uint32_t)atoi(argv[4]);
        if (mode_bits != 16 && mode_bits != 32 && mode_bits != 64) return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    fseek(f, 0, SEEK_END);
    size_t len = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *data = malloc(len);
    if (fread(data, 1, len, f) != len) return 4;
    fclose(f);
    int rounds = atoi(argv[2]);
    size_t target = (size_t)atoll(argv[3]);
    if (va_version() != VA_ABI_VERSION) return 5;
    size_t n = pass(data, len, 0);
    size_t reps = (target + n - 1) / n;
    double samples[2][64];
    for (int r = 0; r < rounds && r < 64; ++r) {
        for (int d = 0; d < 2; ++d) {
            int mode = (r & 1) ? 1 - d : d;
            pass(data, len, mode);
            double t = now_ns();
            for (size_t k = 0; k < reps; ++k) pass(data, len, mode);
            samples[mode][r] = (now_ns() - t) / (double)(reps * n);
        }
    }
    for (int d = 0; d < 2; ++d) {
        qsort(samples[d], rounds, sizeof(double), cmp);
        printf("%s,%s,%.2f,%.2f,%.2f\n", argv[1], d ? "c-decode+fields" : "c-decode",
               samples[d][rounds / 2], samples[d][0], samples[d][rounds - 1]);
    }
    return 0;
}
