#ifndef VARCHA_EXAMPLES_PARITY_H
#define VARCHA_EXAMPLES_PARITY_H

/* The same fixture reader and comparisons exercise two independent clients.
   The C++ path owns its input, while the C path borrows this row's bytes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
#include <varcha.hpp>
typedef varcha::instruction parity_item;
#else
#include <varcha.h>
typedef va_instruction parity_item;
#endif

enum { PARITY_IP = 4096, PARITY_LINE = 4096 };

/* An immediate example for every public Wasm role. The independent WAT
   comparison uses its own operator and operand inventory. */
static void parity_wasm_args(const va_wasm_operator *op, va_operand *args) {
    static const uint8_t vector[16] = {1,2};
    static const uint8_t type[] = {127}, depths[] = {2,1}, catches[] = {2,1};
    for (size_t j=0; j<op->count; ++j) {
        va_operand *a = &args[j];
        switch (op->arguments[j]) {
        case VA_WASM_ARG_DEPTH: a->kind=VA_DEPTH; a->value=1; break;
        case VA_WASM_ARG_BLOCK: a->kind=VA_SIGNED; a->value=(uint64_t)-64; break;
        case VA_WASM_ARG_DEPTHS: a->kind=VA_BYTES; a->data=depths; a->len=2; break;
        case VA_WASM_ARG_CATCHES: a->kind=VA_BYTES; a->data=catches; a->len=2; break;
        case VA_WASM_ARG_VALUE_TYPE: a->kind=VA_BYTES; a->data=type; a->len=1; break;
        case VA_WASM_ARG_INTEGER: a->kind=VA_SIGNED; a->value=12; break;
        case VA_WASM_ARG_VECTOR: case VA_WASM_ARG_SHUFFLE:
            a->kind=VA_BYTES; a->data=vector; a->len=16; break;
        case VA_WASM_ARG_ALIGNMENT: a->kind=VA_IMM; a->value=(uint8_t)op->max_align; break;
        case VA_WASM_ARG_HEAP: a->kind=VA_IMM; a->value=VA_WASM_FUNCREF; break;
        case VA_WASM_ARG_OFFSET: case VA_WASM_ARG_COUNT: case VA_WASM_ARG_LANE:
        case VA_WASM_ARG_FLOAT_BITS: case VA_WASM_ARG_CAST_FLAGS:
            a->kind=VA_IMM; a->value=1; break;
        default: a->kind=VA_INDEX; a->value=2; break;
        }
    }
}

static int parity_profile(unsigned target, const char *name, va_profile *profile) {
#ifdef __cplusplus
    return varcha::named_profile(static_cast<va_target>(target), name, *profile);
#else
    va_name preset;
    for (size_t n = 0;; ++n) {
        int rc = va_preset_at((uint16_t)target, n, &preset, profile);
        if (rc != VA_OK) return rc;
        if (preset.len == strlen(name) && !memcmp(preset.data, name, preset.len)) return VA_OK;
    }
#endif
}

/* Representative exact CIL operand shapes, including absolute switch arms. */
static const uint32_t cil_modes[]={335,612,900,1000,200207,200403,200405,201806,201809};
static const size_t cil_private[]={0,31,34,35,7,12,15,31,30};
static size_t parity_cil_args(const va_cil_operator *op, va_operand *args) {
    static const uint32_t tags[]={0,2,6,4,0x70,0x11,2};
    switch (op->argument) {
    case VA_CIL_ARG_NONE: return 0;
    case VA_CIL_ARG_SIGNED: args[0].kind=VA_SIGNED; args[0].value=(uint64_t)-42; break;
    case VA_CIL_ARG_SWITCH:
        args[0].kind=args[1].kind=VA_TARGET;
        args[0].value=17;
        args[1].value=61;
        return 2;
    case VA_CIL_ARG_TARGET: args[0].kind=VA_TARGET; args[0].value=17; break;
    case VA_CIL_ARG_TOKEN:
        if (op->token==0 || op->token>6) return 0;
        args[0].kind=VA_INDEX;
        args[0].value=(tags[op->token]<<24)|7;
        break;
    case VA_CIL_ARG_VARIABLE: case VA_CIL_ARG_RUNTIME_INDEX:
        args[0].kind=VA_INDEX; args[0].value=2; break;
    default: args[0].kind=VA_IMM; args[0].value=4; break;
    }
    return 1;
}

static int parity_output(const parity_item *item, int text, uint8_t *out, size_t cap, size_t *n) {
#ifdef __cplusplus
    return text ? item->format(out, cap, *n) : item->encode(PARITY_IP, out, cap, *n);
#else
    return text ? va_format(item, VA_DEFAULT, out, cap, n) : va_encode(item, PARITY_IP, out, cap, n);
#endif
}

/* A failed write must give the exact size without changing the destination. */
static int parity_buffer(const parity_item *item, int text, const uint8_t *want, size_t len) {
    uint8_t out[PARITY_LINE + 1];
    size_t n = 0;
    if (!len || len >= sizeof(out)) return 0;
    memset(out, 0xa5, sizeof(out));
    if (parity_output(item, text, out, len - 1, &n) != VA_CAPACITY || n != len) return 0;
    for (size_t k = 0; k <= len; ++k)
        if (out[k] != 0xa5) return 0;
    n = 0;
    return parity_output(item, text, out, len, &n) == VA_OK &&
           n == len && !memcmp(out, want, len) && out[len] == 0xa5;
}

static int parity_tokens(const parity_item *item, const char *want) {
    size_t n = 0, pos = 0, mnemonics = 0;
    const va_token *parts = NULL;
#ifdef __cplusplus
    varcha::formatted formatted;
    if (item->render(formatted) || formatted.text != want) return 0;
    n = formatted.tokens.size();
    parts = formatted.tokens.data();
#else
    va_format_options options = {0};
    options.size = sizeof(options);
    va_render_counts counts = {0};
    va_token spans[256];
    uint8_t bytes[PARITY_LINE];
    if (va_render(item, &options, NULL, 0, NULL, 0, &counts) != VA_CAPACITY ||
        counts.bytes != strlen(want) || !counts.tokens || counts.tokens > 256) return 0;
    n = counts.tokens;
    spans[0].role = bytes[0] = 0xff;
    if (va_render(item, &options, bytes, counts.bytes, spans, n-1, &counts) != VA_CAPACITY ||
        spans[0].role != 0xff || bytes[0] != 0xff || counts.tokens != n) return 0;
    if (va_render(item, &options, bytes, counts.bytes-1, spans, n, &counts) != VA_CAPACITY ||
        spans[0].role != 0xff || bytes[0] != 0xff) return 0;
    if (va_render(item, &options, bytes, counts.bytes, spans, n, &counts) != VA_OK ||
        memcmp(bytes, want, counts.bytes)) return 0;
    parts = spans;
#endif
    for (size_t k = 0; k < n; ++k) {
        if (parts[k].offset != pos || !parts[k].len || parts[k].operand < -1 ||
            parts[k].operand >= 5 || parts[k].role > VA_T_OPERATOR) return 0;
        if (parts[k].role == VA_T_MNEMONIC) ++mnemonics;
        pos += parts[k].len;
    }
    return pos == strlen(want) && mnemonics == 1;
}

static const char parity_digits[] = "0123456789abcdef";

static size_t parity_hex(const char *s, uint8_t *out) {
    size_t n = strlen(s);
    if (n % 2 || n > PARITY_LINE) return 0;
    for (size_t k = 0; k < n; k += 2) {
        const char *hi = strchr(parity_digits, s[k]);
        const char *lo = strchr(parity_digits, s[k + 1]);
        if (!hi || !lo) return 0;
        out[k / 2] = (uint8_t)((hi - parity_digits) * 16 + (lo - parity_digits));
    }
    return n / 2;
}

static int parity_number(const char *want, uint64_t value) {
    char actual[32];
    snprintf(actual, sizeof(actual), "%llu", (unsigned long long)value);
    return !strcmp(want, actual);
}

static int parity_operands(const va_instruction *i, const char *want) {
    char actual[PARITY_LINE];
    size_t used = 0;
    for (size_t k = 0; k < 5; ++k) {
        const va_operand *op = &i->operands[k];
        if (op->kind == VA_NONE) continue;
        if (k && i->operands[k - 1].kind == VA_NONE) return 0;
        if (used) actual[used++] = ',';
        int n = snprintf(actual + used, sizeof(actual) - used, "%u:", (unsigned)op->kind);
        if (n < 0 || (size_t)n >= sizeof(actual) - used) return 0;
        used += (size_t)n;
        char *value = actual + used;
        size_t room = sizeof(actual) - used;
        if (op->kind == VA_BYTES) {
            if (op->len > (room - 1) / 2) return 0;
            for (size_t b = 0; b < op->len; ++b) {
                value[2 * b] = parity_digits[op->data[b] >> 4];
                value[2 * b + 1] = parity_digits[op->data[b] & 15];
            }
            n = (int)(op->len * 2);
            value[n] = 0;
        } else if (op->kind == VA_MEM) {
            char target[32] = "-";
            if (op->has_target)
                snprintf(target, sizeof(target), "%llu", (unsigned long long)op->value);
            n = snprintf(value, room, "%u:%u:%u:%lld:%u:%s", (unsigned)op->base,
                         (unsigned)op->index, (unsigned)op->scale, (long long)op->displacement,
                         (unsigned)op->width, target);
        } else if (op->kind == VA_SIGNED) {
            n = snprintf(value, room, "%lld", (long long)(int64_t)op->value);
        } else {
            n = snprintf(value, room, "%llu", (unsigned long long)op->value);
        }
        if (n < 0 || (size_t)n >= room) return 0;
        used += (size_t)n;
    }
    return !strcmp(want, used ? actual : "-");
}

static int parity_effects(const va_effects *e, const char *want) {
    char actual[160];
    snprintf(actual, sizeof(actual), "%u,%u,%u,%u,%u,%u,%u,%d,%d",
             (unsigned)e->read, (unsigned)e->written, (unsigned)e->cleared,
             (unsigned)e->set, (unsigned)e->undefined_flags, (unsigned)e->reads,
             (unsigned)e->writes, (int)e->pop, (int)e->push);
    return !strcmp(want, actual);
}

/* Split only the first eleven separators so the final text stays verbatim. */
static const char *parity_row(char *line) {
    char *fields[12];
    fields[0] = line;
    for (size_t k = 1; k < 12; ++k) {
        char *sep = strchr(fields[k - 1], '|');
        if (!sep) return "column count";
        *sep = 0;
        fields[k] = sep + 1;
    }
    char *end;
    unsigned long target = strtoul(fields[0], &end, 10);
    if (*end || target < VA_X86 || target > VA_CIL) return "target";
    va_profile p;
    if (parity_profile((unsigned)target, fields[1], &p) != VA_OK) return "preset";
    uint8_t input[PARITY_LINE / 2], canonical[PARITY_LINE / 2];
    size_t len = parity_hex(fields[2], input);
    int unavailable = !strcmp(fields[3], "-");
    int replay_only = !strcmp(fields[3], "context");
    size_t encoded = unavailable || replay_only ? 0 : parity_hex(fields[3], canonical);
    if (!len || (!unavailable && !replay_only && !encoded)) return "hex bytes";

#ifdef __cplusplus
    varcha::decoder decoder(p, varcha::bytes(input, input + len), PARITY_IP);
    parity_item item;
    if (decoder.next(item) != VA_OK) return "decoder::next";
    const va_instruction *i = &item.view();
    va_cursor cursor = decoder.cursor();
#else
    va_cursor cursor = {0};
    cursor.ip = PARITY_IP;
    parity_item item = {0};
    item.size = sizeof(item);
    size_t needed = 0;
    if (va_step(p, input, len, 1, &cursor, &item, &needed) != VA_OK) return "va_step";
    const va_instruction *i = &item;
#endif
    if (i->size != sizeof(*i) || i->profile.target != target ||
        i->profile.mode != p.mode || i->profile.options != p.options ||
        i->profile.extensions != p.extensions || i->profile.extensions_hi != p.extensions_hi)
        return "profile or size";
    if (i->len != len || memcmp(i->bytes, input, len)) return "input span";
    if (i->origin.ip != PARITY_IP || i->origin.position || i->origin.a || i->origin.b ||
        cursor.position != len || cursor.ip != PARITY_IP + i->advance) return "cursor";
    if (!parity_number(fields[4], i->code)) return "code";
    if (!parity_number(fields[5], i->advance)) return "advance";
    if (!parity_number(fields[6], i->flow)) return "flow";
    if (!parity_number(fields[7], i->available)) return "available";
    if (!parity_number(fields[8], i->modifiers)) return "modifiers";
    if (!parity_operands(i, fields[9])) return "operands";
    if (!parity_effects(&i->effects, fields[10])) return "effects";
    if (!parity_buffer(&item, 1, (const uint8_t *)fields[11], strlen(fields[11]))) return "format";
    if (!parity_tokens(&item, fields[11])) return "render";
    if (unavailable || replay_only) {
        size_t n = 0;
        uint8_t out[15];
        memset(out, 0xa5, sizeof(out));
        if (i->available != replay_only ||
            parity_output(&item, 0, out, sizeof(out), &n) != (replay_only ? VA_CONTEXT : VA_PROFILE))
            return "encode refusal";
        for (size_t j=0; j<sizeof(out); ++j)
            if (out[j] != 0xa5) return "partial encode";
    } else if (!parity_buffer(&item, 0, canonical, encoded)) return "encode";
    return NULL;
}

static int parity_check(const char *path) {
#ifdef _MSC_VER
    FILE *file = NULL;
    fopen_s(&file, path, "rb");
#else
    FILE *file = fopen(path, "rb");
#endif
    if (!file) {
        perror(path);
        return 1;
    }
    char line[PARITY_LINE];
    size_t row = 0;
    const char *error = NULL;
    while (fgets(line, sizeof(line), file)) {
        ++row;
        if (!strchr(line, '\n') && !feof(file)) {
            error = "line too long";
            break;
        }
        if (row == 1) continue;
        line[strcspn(line, "\r\n")] = 0;
        error = parity_row(line);
        if (error) break;
    }
    if (ferror(file)) error = "read failure";
    fclose(file);
    if (!error && row < 2) error = "no fixture rows";
    if (error) {
        fprintf(stderr, "%s:%zu: parity check failed at %s\n", path, row, error);
        return 1;
    }
    printf("Checked %zu parity rows\n", row - 1);
    return 0;
}

#endif
