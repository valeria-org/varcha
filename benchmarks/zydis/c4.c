/* Non-shipping Zydis formatting and encoding rows for gate C4, built with
 * clang and no LTO. Each stream is decoded once, untimed, into Zydis's own
 * records. The timed loops never receive bytes, decode or call Rust. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <Zydis/Zydis.h>

#define CHECK(call) do { if (!ZYAN_SUCCESS(call)) return __LINE__; } while (0)
#define REQUIRE(cond) do { if (!(cond)) return __LINE__; } while (0)
#define EXPOSE(object) __asm__ volatile ("" : : "m" (object) : "memory")

enum Operation { FORMAT_INTEL, FORMAT_ATT, ENCODE, ENCODE_DECODED, OPERATIONS };
enum Kind { IDENTICAL, EQUIVALENT, DIFFERENT };

typedef struct {
    const uint8_t *bytes;
    size_t len, count;
    uint64_t ip;
    ZydisDecoder decoder;
    ZydisFormatter formatter[2];
    ZydisDecodedInstruction *instructions;
    /* The visible operands of every instruction, in stream order. */
    ZydisDecodedOperand *operands;
    ZydisEncoderRequest *requests;
} Stream;

/* One instruction of the untimed gate. */
typedef struct {
    uint32_t chars[2];
    uint8_t length, visible, encoded_length, kind, reason;
    uint8_t encoded[16];
    /* Intel and AT&T text of the original, Intel text of the re-decoded bytes. */
    char text[3][128];
} Check;

int c4_sizes(size_t out[6]) {
    REQUIRE(ZydisGetVersion() == ZYDIS_VERSION);
    out[0] = sizeof(Check);
    out[1] = sizeof(ZydisDecoder);
    out[2] = sizeof(ZydisDecodedInstruction);
    out[3] = sizeof(ZydisDecodedOperand);
    out[4] = sizeof(ZydisEncoderRequest);
    out[5] = sizeof(ZydisFormatter);
    return 0;
}

void c4_close(Stream *s) {
    if (!s) return;
    free(s->instructions);
    free(s->operands);
    free(s->requests);
    free(s);
}

static int open_stream(Stream *s, const uint8_t *widths) {
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    size_t pos = 0, used = 0;
    CHECK(ZydisDecoderInit(&s->decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64));
    CHECK(ZydisFormatterInit(&s->formatter[0], ZYDIS_FORMATTER_STYLE_INTEL));
    CHECK(ZydisFormatterInit(&s->formatter[1], ZYDIS_FORMATTER_STYLE_ATT));
    s->instructions = malloc(s->count * sizeof(*s->instructions));
    s->operands = malloc(s->count * ZYDIS_MAX_OPERAND_COUNT_VISIBLE * sizeof(*s->operands));
    s->requests = malloc(s->count * sizeof(*s->requests));
    REQUIRE(s->instructions && s->operands && s->requests);
    for (size_t k = 0; k < s->count; ++k) {
        ZydisDecodedInstruction *i = &s->instructions[k];
        REQUIRE(pos < s->len);
        CHECK(ZydisDecoderDecodeFull(&s->decoder, s->bytes + pos, s->len - pos, i, ops));
        /* Every saved boundary must be Zydis's boundary. */
        REQUIRE(i->length == widths[k]);
        REQUIRE(i->operand_count_visible <= ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
        memcpy(&s->operands[used], ops, i->operand_count_visible * sizeof(ops[0]));
        CHECK(ZydisEncoderDecodedInstructionToEncoderRequest(i, ops, i->operand_count_visible,
                                                             &s->requests[k]));
        used += i->operand_count_visible;
        pos += i->length;
    }
    REQUIRE(pos == s->len);
    ZydisDecodedOperand *dense = realloc(s->operands, (used ? used : 1) * sizeof(*s->operands));
    REQUIRE(dense);
    s->operands = dense;
    return 0;
}

/* Decode the whole stream once and convert every instruction to an encoder
 * request. The stream bytes must outlive the returned handle. */
int c4_open(const uint8_t *bytes, size_t len, const uint8_t *widths, size_t count, uint64_t ip,
            Stream **out) {
    Stream *s = calloc(1, sizeof(*s));
    REQUIRE(s);
    s->bytes = bytes;
    s->len = len;
    s->count = count;
    s->ip = ip;
    const int status = open_stream(s, widths);
    if (status) {
        c4_close(s);
        return status;
    }
    *out = s;
    return 0;
}

static int same_targets(const ZydisDecodedInstruction *a, const ZydisDecodedOperand *ao,
                        const ZydisDecodedInstruction *b, const ZydisDecodedOperand *bo,
                        uint64_t ip) {
    for (unsigned j = 0; j < a->operand_count_visible; ++j) {
        const int relative = (ao[j].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ao[j].imm.is_relative) ||
                             (ao[j].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                              (ao[j].mem.base == ZYDIS_REGISTER_RIP || ao[j].mem.base == ZYDIS_REGISTER_EIP));
        if (!relative) continue;
        uint64_t x, y;
        if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(a, &ao[j], ip, &x)) ||
            !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(b, &bo[j], ip, &y)) || x != y) {
            return 0;
        }
    }
    return 1;
}

/* Gate one instruction outside all timed passes: format it in both styles,
 * encode its request and decode the encoding back. The caller visits the
 * instructions in order, summing their lengths into the byte offset and
 * their visible operand counts into the index of the first operand. */
int c4_check(const Stream *s, size_t index, size_t offset, size_t first, Check *out) {
    REQUIRE(index < s->count && offset < s->len);
    const ZydisDecodedInstruction *i = &s->instructions[index];
    const uint64_t ip = s->ip + offset;
    const ZydisDecodedOperand *ops = &s->operands[first];
    memset(out, 0, sizeof(*out));
    out->length = i->length;
    out->visible = i->operand_count_visible;
    for (unsigned style = 0; style < 2; ++style) {
        CHECK(ZydisFormatterFormatInstruction(&s->formatter[style], i, ops, i->operand_count_visible,
                                              out->text[style], sizeof(out->text[0]), ip, NULL));
        out->chars[style] = (uint32_t)strlen(out->text[style]);
        REQUIRE(out->chars[style]);
    }

    ZyanUSize length = ZYDIS_MAX_INSTRUCTION_LENGTH;
    CHECK(ZydisEncoderEncodeInstruction(&s->requests[index], out->encoded, &length));
    REQUIRE(length >= 1 && length <= ZYDIS_MAX_INSTRUCTION_LENGTH);
    out->encoded_length = (uint8_t)length;
    if (length == i->length && !memcmp(out->encoded, s->bytes + offset, length)) {
        out->kind = IDENTICAL;
        return 0;
    }
    /* Different bytes. They must decode back, at the same address, to the
     * same request, text and absolute targets. */
    out->kind = DIFFERENT;
    ZydisDecodedInstruction back;
    ZydisDecodedOperand back_ops[ZYDIS_MAX_OPERAND_COUNT];
    ZydisEncoderRequest again;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s->decoder, out->encoded, length, &back, back_ops))) {
        out->reason = 1;
        return 0;
    }
    if (back.length != length) {
        out->reason = 2;
        return 0;
    }
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&s->formatter[0], &back, back_ops,
                                                      back.operand_count_visible, out->text[2],
                                                      sizeof(out->text[2]), ip, NULL))) {
        out->reason = 3;
        return 0;
    }
    if (!ZYAN_SUCCESS(ZydisEncoderDecodedInstructionToEncoderRequest(
            &back, back_ops, back.operand_count_visible, &again))) {
        out->reason = 4;
        return 0;
    }
    /* The conversion zeroes each request before filling it, padding included. */
    if (memcmp(&again, &s->requests[index], sizeof(again))) {
        /* The encoder ignores the operand-size hint of a NOP without operands:
         * the two-byte 66 90 comes back as 90. Accept only that difference. */
        ZydisEncoderRequest hinted;
        memcpy(&hinted, &again, sizeof(hinted));
        hinted.operand_size_hint = s->requests[index].operand_size_hint;
        if (i->mnemonic != ZYDIS_MNEMONIC_NOP || i->operand_count_visible ||
            memcmp(&hinted, &s->requests[index], sizeof(hinted))) {
            out->reason = 5;
            return 0;
        }
        out->reason = 8;
    }
    if (strcmp(out->text[0], out->text[2])) {
        out->reason = 6;
        return 0;
    }
    if (!same_targets(i, ops, &back, back_ops, ip)) {
        out->reason = 7;
        return 0;
    }
    out->kind = EQUIVALENT;
    return 0;
}

/* The checksum reads the first byte of each text, which the formatter
 * writes through an opaque call. The gate compares whole lengths. */
__attribute__((always_inline)) static inline int format(const Stream *s, unsigned style,
                                                         uint64_t out[2]) {
    const ZydisFormatter *formatter = &s->formatter[style];
    const ZydisDecodedOperand *ops = s->operands;
    uint64_t ip = s->ip, sum = 0;
    char text[256];
    for (size_t k = 0; k < s->count; ++k) {
        const ZydisDecodedInstruction *i = &s->instructions[k];
        CHECK(ZydisFormatterFormatInstruction(formatter, i, ops, i->operand_count_visible, text,
                                              sizeof(text), ip, NULL));
        EXPOSE(text);
        sum += (uint8_t)text[0];
        ops += i->operand_count_visible;
        ip += i->length;
    }
    out[0] = s->count;
    out[1] = sum;
    return 0;
}

__attribute__((always_inline)) static inline int encode(const Stream *s, int decoded,
                                                         uint64_t out[2]) {
    const ZydisDecodedOperand *ops = s->operands;
    uint64_t sum = 0;
    uint8_t bytes[ZYDIS_MAX_INSTRUCTION_LENGTH];
    for (size_t k = 0; k < s->count; ++k) {
        ZyanUSize length = sizeof(bytes);
        if (decoded) {
            const ZydisDecodedInstruction *i = &s->instructions[k];
            ZydisEncoderRequest request;
            CHECK(ZydisEncoderDecodedInstructionToEncoderRequest(i, ops, i->operand_count_visible,
                                                                 &request));
            ops += i->operand_count_visible;
            CHECK(ZydisEncoderEncodeInstruction(&request, bytes, &length));
        } else {
            CHECK(ZydisEncoderEncodeInstruction(&s->requests[k], bytes, &length));
        }
        EXPOSE(bytes);
        sum += length;
    }
    out[0] = s->count;
    out[1] = sum;
    return 0;
}

/* One whole pass over the stream's records per call. */
int c4_pass(const Stream *s, unsigned operation, uint64_t out[2]) {
    switch (operation) {
    case FORMAT_INTEL: return format(s, 0, out);
    case FORMAT_ATT: return format(s, 1, out);
    case ENCODE: return encode(s, 0, out);
    case ENCODE_DECODED: return encode(s, 1, out);
    default: return __LINE__;
    }
}
