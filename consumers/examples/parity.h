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

/* Every advertised preset must be usable by this build. Retired numeric
   target IDs stay reserved even when a caller supplies them directly. */
static int parity_active_profiles(void) {
    va_profile p;
    va_name name;
    uint64_t bit;
    unsigned modes = 0;
    unsigned arm_modes = 0;
    static const uint16_t active[] = {VA_X86, VA_ARM, VA_MIPS, VA_POWER, VA_EVM, VA_LUA, VA_CPYTHON, VA_WASM, VA_CIL, VA_RISCV};
    for (size_t idx = 0; idx < 10; ++idx) {
        uint16_t target = active[idx];
        size_t k = 0;
        for (;; ++k) {
            int rc = va_preset_at(target, k, &name, &p);
            if (rc == VA_END) break;
            if (rc != VA_OK || p.target != target || !name.len) return 0;
            if (target == VA_ARM) {
                if (p.mode == 16) arm_modes |= 1;
                else if (p.mode == 32) arm_modes |= 2;
                else if (p.mode == 64) arm_modes |= 4;
                else return 0;
            } else if (target == VA_X86) {
                if (p.mode == 16) modes |= 1;
                else if (p.mode == 32) modes |= 2;
                else if (p.mode == 64) modes |= 4;
                else return 0;
            }
        }
        if (!k) return 0;
    }
    if (modes != 7 || arm_modes != 7 || va_default(VA_ARM, &p) != VA_OK || p.mode != 64) return 0;
    for (uint16_t id = 0; id <= 11; id += 11) {
        if (va_default(id, &p) != VA_UNSUPPORTED ||
            va_preset_at(id, 0, &name, &p) != VA_UNSUPPORTED ||
            va_option_at(id, 0, &name, &bit) != VA_UNSUPPORTED ||
            va_extension_at(id, 0, &name, &bit) != VA_UNSUPPORTED ||
            va_extension_1_at(id, 0, &name, &bit) != VA_UNSUPPORTED ||
            va_extension_2_at(id, 0, &name, &bit) != VA_UNSUPPORTED ||
            p.target != VA_ARM || p.mode != 64) return 0;
    }
    const uint8_t bytes[] = {0x1f, 0x20, 3, 0xd5};
    for (uint32_t mode = 8; mode <= 24; mode += 16) {
        va_cursor at;
        va_instruction item;
        va_summary summary;
        size_t needed = 0, written = 0;
        memset(&at, 0, sizeof(at));
        memset(&item, 0, sizeof(item));
        item.size = sizeof(item);
        item.code = 99;
        p.mode = mode;
        if (va_step(p, bytes, sizeof(bytes), 1, &at, &item, &needed) != VA_PROFILE ||
            va_scan(p, bytes, sizeof(bytes), 1, &at, &summary, sizeof(summary), 1,
                    &written, &needed) != VA_PROFILE ||
            item.code != 99 || at.position || written) return 0;
    }
    return 1;
}

static int parity_same_profile(const va_profile *a, const va_profile *b) {
    return a->target == b->target && !a->reserved && !b->reserved &&
           a->mode == b->mode && a->options == b->options && a->extensions == b->extensions &&
           a->extensions_1 == b->extensions_1 && a->extensions_2 == b->extensions_2;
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

static int parity_x86_fields(const va_instruction *i) {
    va_x86_field_summary row;
    va_x86_detail d;
#ifdef __cplusplus
    varcha::decoder decoder(i->profile, varcha::bytes(i->bytes, i->bytes+i->len), i->origin.ip);
    std::vector<varcha::x86_field_summary> rows;
    if (decoder.scan_x86_fields(rows,1) || rows.size()!=1) return 0;
    row=rows[0];
#else
    va_cursor at=i->origin;
    size_t written=0, needed=0;
    if (va_x86_scan_fields(i->profile,i->bytes,i->len,1,&at,&row,sizeof(row),1,
                           &written,&needed) || written!=1 || needed) return 0;
#endif
    if (va_x86_details(i,VA_ARCHITECTURAL,-1,&d)) return 0;
    return row.size==sizeof(row) && row.code==i->code && row.position==i->origin.position &&
           row.ip==i->origin.ip && row.len==i->len && row.advance==i->advance &&
           row.flow==i->flow && row.available==i->available && row.modifiers==i->modifiers &&
           row.prefix_len==d.prefix_len && row.opcode_offset==d.opcode_offset &&
           row.opcode_len==d.opcode_len && row.modrm==d.modrm && row.sib==d.sib &&
           row.displacement==d.displacement && row.displacement_len==d.displacement_len &&
           row.immediate==d.immediate && row.immediate_len==d.immediate_len &&
           row.immediate2==d.immediate2 && row.immediate2_len==d.immediate2_len;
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
    if (*end || (target != VA_X86 && target != VA_ARM && target != VA_MIPS && target != VA_POWER && target != VA_EVM && target != VA_LUA && target != VA_CPYTHON && target != VA_WASM && target != VA_CIL && target != VA_RISCV)) return "target";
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
    if (i->size != sizeof(*i) || p.target != target || !parity_same_profile(&i->profile, &p))
        return "profile or size";
    if (i->len != len || memcmp(i->bytes, input, len)) return "input span";
    if (i->origin.ip != PARITY_IP || i->origin.position || i->origin.a || i->origin.b ||
        cursor.position != len || cursor.ip != PARITY_IP + i->advance) return "cursor";
    if (!parity_number(fields[4], i->code)) return "code";
    if (!parity_number(fields[5], i->advance)) return "advance";
    if (!parity_number(fields[6], i->flow)) return "flow";
    if (!parity_number(fields[7], i->available)) return "available";
    if (!parity_number(fields[8], i->modifiers)) return "modifiers";
    if (target==VA_X86 && !parity_x86_fields(i)) return "x86 fields";
    if (!parity_operands(i, fields[9])) return "operands";
    if (!parity_effects(&i->effects, fields[10])) return "effects";
    if (!parity_buffer(&item, 1, (const uint8_t *)fields[11], strlen(fields[11]))) return "format";
    if (!parity_tokens(&item, fields[11])) return "render";
    if (!replay_only) {
#ifdef __cplusplus
        parity_item copy;
        int rc = item.exact(copy);
        const va_instruction *d = &copy.view();
#else
        parity_item copy = {0};
        copy.size = sizeof(copy);
        int rc = va_exact(&item, &copy);
        const va_instruction *d = &copy;
#endif
        int redundant_zero = target == VA_ARM && p.mode != 64 &&
            ((len == 4 && !memcmp(input, "\x30\xec\x00\x1e", 4)) ||
             (len == 4 && !memcmp(input, "\x00\xff\x2c\xe3", 4)) ||
             (len == 4 && !memcmp(input, "\x25\xed\x00\x5e", 4)));
        if (unavailable) {
            if (rc != VA_PROFILE) return "inactive exact";
        } else if (rc != VA_OK || !parity_same_profile(&d->profile, &p) ||
                   d->bytes || d->len || !d->available ||
                   d->origin.ip != (target == VA_X86 ? 0 : PARITY_IP) ||
                   d->code != i->code || d->modifiers != i->modifiers || d->flow != i->flow ||
                   strcmp(d->mnemonic, i->mnemonic) || !parity_operands(d, fields[9]) ||
                   !parity_effects(&d->effects, fields[10]) ||
                   (!redundant_zero && !parity_buffer(&copy, 0, canonical, encoded))) return "detached exact";
        if (!unavailable && target != VA_X86 && !redundant_zero &&
            (!parity_buffer(&copy, 1, (const uint8_t *)fields[11], strlen(fields[11])) ||
             !parity_tokens(&copy, fields[11]))) return "detached rendering";
    }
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

static FILE *parity_open(const char *path) {
#ifdef _MSC_VER
    FILE *file = NULL;
    fopen_s(&file, path, "rb");
#else
    FILE *file = fopen(path, "rb");
#endif
    if (!file) perror(path);
    return file;
}

/* Enumeration order is private. Compare names and masks in each target-local word. */
static int parity_feature(size_t column, uint64_t bit, const char *want) {
    typedef int32_t (*query)(uint16_t, size_t, va_name *, uint64_t *);
    static const query read_bit[] = {
        va_option_at, va_extension_at, va_extension_1_at, va_extension_2_at
    };
    static const enum va_target targets[] = {VA_X86, VA_ARM, VA_MIPS, VA_POWER, VA_CIL, VA_EVM, VA_LUA, VA_CPYTHON, VA_WASM, VA_RISCV};
    const enum va_target target = targets[column / 4];
    const size_t word = column % 4;
    int assigned = strcmp(want, "-") != 0, found = 0;
    for (size_t n = 0;; ++n) {
        va_name name;
        uint64_t value;
        int rc = read_bit[word]((uint16_t)target, n, &name, &value);
        if (rc == VA_END) break;
        if (rc || n >= 64 || !name.data || !name.len || !value || (value & (value - 1))) return 0;
        int same = name.len == strlen(want) && !memcmp(name.data, want, name.len);
        if (same != (value == bit) || (same && found)) return 0;
        found |= same;
    }
    if (assigned != found) return 0;
    if (!assigned) {
        va_profile p;
        if (va_default((uint16_t)target, &p)) return 0;
        uint64_t *words[] = {&p.options, &p.extensions, &p.extensions_1, &p.extensions_2};
        *words[word] |= bit;
        if (va_check_profile(p) != VA_PROFILE) return 0;
    }
#ifdef __cplusplus
    static const decltype(&varcha::option_bit) lookup[] = {
        varcha::option_bit, varcha::extension_bit, varcha::extension_1_bit, varcha::extension_2_bit
    };
    uint64_t value = UINT64_MAX;
    auto rc = lookup[word](target, want, value);
    return assigned ? (rc == VA_OK && value == bit) : (rc == VA_PROFILE && value == UINT64_MAX);
#else
    return 1;
#endif
}

static int parity_bits(const char *path) {
    FILE *file = parity_open(path);
    if (!file) return 1;
    char line[PARITY_LINE];
    size_t row = 0, column = 0;
    int valid = 1;
    while (valid && fgets(line, sizeof(line), file)) {
        line[strcspn(line, "\r\n")] = 0;
        column = 0;
        if (++row == 1) {
            valid = !strcmp(line, "bit,x86.options,x86.extensions,x86.extensions_1,x86.extensions_2,"
                                  "arm.options,arm.extensions,arm.extensions_1,arm.extensions_2,"
                                  "mips.options,mips.extensions,mips.extensions_1,mips.extensions_2,"
                                  "power.options,power.extensions,power.extensions_1,power.extensions_2,"
                                  "cil.options,cil.extensions,cil.extensions_1,cil.extensions_2,"
                                  "evm.options,evm.extensions,evm.extensions_1,evm.extensions_2,"
                                  "lua.options,lua.extensions,lua.extensions_1,lua.extensions_2,"
                                  "cpython.options,cpython.extensions,cpython.extensions_1,cpython.extensions_2,"
                                  "wasm.options,wasm.extensions,wasm.extensions_1,wasm.extensions_2,"
                                  "riscv.options,riscv.extensions,riscv.extensions_1,riscv.extensions_2");
            continue;
        }
        char *sep = strchr(line, ',');
        if (row > 65 || !sep) { valid = 0; break; }
        *sep = 0;
        valid = parity_number(line, row - 2);
        while (valid && column < 40) {
            char *cell = sep + 1;
            sep = strchr(cell, ',');
            if (sep) *sep = 0;
            ++column;
            valid = (column < 40) == (sep != NULL) &&
                    parity_feature(column - 1, UINT64_C(1) << (row - 2), cell);
        }
    }
    valid = valid && row == 65 && !ferror(file);
    fclose(file);
    if (!valid) {
        fprintf(stderr, "%s:%zu: feature identity mismatch at column %zu\n", path, row, column + 1);
        return 1;
    }
    printf("Checked 2560 profile bit positions\n");
    return 0;
}

static int parity_check(const char *path) {
    FILE *file = parity_open(path);
    if (!file) return 1;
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
