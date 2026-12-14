// Matched Windows x64 shared-library paths for the fixed-width A64 corpus.
// The compiler streams are input data. No input or relocated word is executed.
#include <algorithm>
#include <array>
#include <capstone/capstone.h>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <llvm-c/Core.h>
#include <llvm-c/Disassembler.h>
#include <llvm-c/Target.h>
#include <stdexcept>
#include <string>
#include <varcha.h>
#include <vector>

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;
using std::string;

static void check(bool ok, const char *message) {
  if (!ok)
    throw std::runtime_error(message);
}

static uint64_t mix(uint64_t hash, uint64_t value) {
  return (hash ^ value) * 0x100000001b3ULL;
}
constexpr uint64_t seed = 0xcbf29ce484222325ULL;

struct Capstone {
  csh handle{};
  cs_insn *insn{};
  explicit Capstone(bool detail) {
    check(cs_open(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, &handle) == CS_ERR_OK &&
              cs_option(handle, CS_OPT_DETAIL,
                        detail ? CS_OPT_ON : CS_OPT_OFF) == CS_ERR_OK &&
              cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_OFF) == CS_ERR_OK,
          "Capstone setup");
    insn = cs_malloc(handle);
    check(insn && (!detail || insn->detail), "Capstone record");
  }
  ~Capstone() {
    cs_free(insn, 1);
    cs_close(&handle);
  }
};

enum Job {
  VaText,
  CsText,
  LlvmText,
  VaRecord,
  CsRecord,
  VaBatch,
  VaScan,
  Count
};
static constexpr const char *names[] = {
    "varcha_text",     "capstone_text",  "llvm_text",    "varcha_record",
    "capstone_record", "varcha_batch64", "varcha_scan64"};
static uint64_t token(const char *first, size_t n, const char *second = "",
                      size_t m = 0) {
  check(n && n + m < 1023, "missing or truncated text");
  const auto last = m ? second[m - 1] : first[n - 1];
  return ((n + m + (m != 0)) << 16) | (uint8_t(first[0]) << 8) | uint8_t(last);
}

struct Engines {
  va_profile va{};
  Capstone brief{false}, detail{true};
  LLVMDisasmContextRef ctx{};
  char text[1024]{};
  va_instruction record{};
  std::array<va_instruction, 64> batch{};
  std::array<va_summary, 64> scan{};

  Engines() {
    check(va_version() == VA_ABI_VERSION &&
              va_instruction_size() == sizeof(record) &&
              va_default(VA_ARM, &va) == VA_OK && va.mode == 64,
          "Varcha ABI or profile");
    record.size = sizeof(record);
    LLVMInitializeAArch64TargetInfo();
    LLVMInitializeAArch64Target();
    LLVMInitializeAArch64TargetMC();
    LLVMInitializeAArch64Disassembler();
    LLVMInitializeAArch64AsmPrinter();
    ctx =
        LLVMCreateDisasm("aarch64-unknown-none", nullptr, 0, nullptr, nullptr);
    check(ctx, "LLVM AArch64 setup");
  }
  void describe() const {
    unsigned major, minor, patch;
    LLVMGetVersion(&major, &minor, &patch);
    int cma, cmi;
    cs_version(&cma, &cmi);
    check(cma == CS_API_MAJOR && cmi == CS_API_MINOR &&
              !cs_support(CS_SUPPORT_DIET),
          "Capstone ABI");
    std::cerr << "LLVM " << major << "." << minor << "." << patch
              << " Capstone ABI " << cma << "." << cmi << " Varcha ABI "
              << va_version() << " records " << sizeof(record) << "B summary "
              << sizeof(scan[0]) << "B\n";
  }
  ~Engines() { LLVMDisasmDispose(ctx); }

  // Each run consumes one complete stream and all returned instruction IDs or
  // listings.
  template <Job job> uint64_t run(const Bytes &data) {
    va_cursor cursor{};
    uint64_t h = seed, pc = 0;
    size_t needed = 0;
    while (pc < data.size()) {
      auto ptr = data.data() + pc;
      size_t left = data.size() - pc;
      if constexpr (job == VaBatch || job == VaScan) {
        size_t written = 0;
        int status;
        if constexpr (job == VaBatch)
          status = va_batch(va, ptr, left, 1, &cursor, batch.data(),
                            sizeof(batch[0]), batch.size(), &written, &needed);
        else
          status = va_scan(va, ptr, left, 1, &cursor, scan.data(),
                           sizeof(scan[0]), scan.size(), &written, &needed);
        check(status == VA_OK && written == std::min<size_t>(left / 4, 64),
              "partial Varcha batch");
        for (size_t j = 0; j < written; ++j) {
          if constexpr (job == VaBatch) {
            auto &i = batch[j];
            check(i.available && i.len == 4 && i.origin.ip == pc &&
                      i.origin.position == pc,
                  "Varcha batch boundary");
            h = mix(h, i.code);
          } else {
            auto &i = scan[j];
            check(i.available && i.len == 4 && i.ip == pc && i.position == pc,
                  "Varcha scan boundary");
            h = mix(h, i.code);
          }
          pc += 4;
        }
        check(cursor.ip == pc && cursor.position == pc, "batch cursor");
      } else if constexpr (job == CsText || job == CsRecord) {
        auto &engine = job == CsText ? brief : detail;
        auto i = engine.insn;
        uint64_t next = pc;
        check(cs_disasm_iter(engine.handle, &ptr, &left, &next, i) && i->id &&
                  i->size == 4 && i->address == pc && next == pc + 4 &&
                  ptr == data.data() + next && left == data.size() - next,
              "Capstone boundary");
        if constexpr (job == CsText)
          h = mix(h, token(i->mnemonic, strlen(i->mnemonic), i->op_str,
                           strlen(i->op_str)));
        else {
          check(i->detail, "Capstone detail");
          h = mix(h, i->id);
        }
        pc = next;
      } else if constexpr (job == LlvmText) {
        check(LLVMDisasmInstruction(ctx, const_cast<uint8_t *>(ptr), left, pc,
                                    text, sizeof(text)) == 4,
              "LLVM boundary");
        h = mix(h, token(text, strlen(text)));
        pc += 4;
      } else {
        check(va_step(va, ptr, left, 1, &cursor, &record, &needed) == VA_OK &&
                  record.available && record.len == 4 &&
                  record.origin.ip == pc && record.origin.position == pc &&
                  cursor.position == pc + 4 && cursor.ip == pc + 4,
              "Varcha boundary");
        if constexpr (job == VaText) {
          check(va_format(&record, VA_DEFAULT,
                          reinterpret_cast<uint8_t *>(text), sizeof(text),
                          &needed) == VA_OK,
                "Varcha format");
          h = mix(h, token(text, needed));
        } else
          h = mix(h, record.code);
        pc += 4;
      }
    }
    check(pc == data.size(), "partial stream");
    return h;
  }
};

// Four blocks at distinct IPs. Each contains ADD, CBZ to a different block,
// NOP, and a direct B to the preceding block. Distances change independently.
struct Layout {
  static constexpr size_t n = 4, count = n * 4;
  using Addresses = std::array<uint64_t, n>;
  using Code = std::array<uint8_t, count * 4>;
  Addresses old = {0x1000, 0x2000, 0x3000, 0x4000};
  Addresses now = {0x8000, 0x6000, 0xe000, 0x9000};
  Code input{}, output{}, expected{};
  va_profile va;
  std::array<va_instruction, count> records{};
  std::array<va_item, count> items{};
  std::array<va_mapping, count> map{};
  std::array<va_block, n> blocks{};
  static void put(Code &code, size_t index, uint32_t word) {
    for (unsigned j = 0; j < 4; ++j)
      code[4 * index + j] = uint8_t(word >> (8 * j));
  }
  static void generate(Code &code, const Addresses &bases) {
    for (size_t j = 0; j < n; ++j) {
      uint32_t forward =
          uint32_t((bases[(j + 1) % n] + 8 - (bases[j] + 4)) / 4);
      uint32_t back = uint32_t((bases[(j + n - 1) % n] - (bases[j] + 12)) / 4);
      put(code, j * 4, 0x91000420);
      put(code, j * 4 + 1, 0xb4000000 | ((forward & 0x7ffff) << 5));
      put(code, j * 4 + 2, 0xd503201f);
      put(code, j * 4 + 3, 0x14000000 | (back & 0x3ffffff));
    }
  }
  void decode() {
    for (size_t j = 0; j < n; ++j) {
      va_cursor cursor{old[j], 0, 0, 0};
      size_t written = 0, needed = 0;
      check(va_batch(va, input.data() + 16 * j, 16, 1, &cursor,
                     records.data() + 4 * j, sizeof(records[0]), 4, &written,
                     &needed) == VA_OK &&
                written == 4 && cursor.position == 16,
            "layout input decode");
    }
  }
  uint64_t move(bool from_bytes) {
    if (from_bytes)
      decode();
    va_result result{};
    check(va_layout(blocks.data(), blocks.size(), map.data(), map.size(),
                    output.data(), output.size(), &result) == VA_OK &&
              result.mappings == count && result.size == output.size(),
          "layout failure");
    check(output == expected, "incorrect target bytes");
    uint64_t h = seed;
    for (auto byte : output)
      h = mix(h, byte);
    return h;
  }
  explicit Layout(Engines &e) : va(e.va) {
    generate(input, old);
    generate(expected, now);
    for (size_t j = 0; j < n; ++j)
      blocks[j] = {now[j], items.data() + 4 * j, 4};
    for (size_t i = 0; i < count; ++i) {
      items[i].kind = VA_INSTRUCTION;
      items[i].instruction = &records[i];
    }
    move(true);
    for (size_t i = 0; i < count; ++i) {
      const size_t j = i / 4, slot = i % 4;
      auto &m = map[i];
      check(m.ip == now[j] + slot * 4 && m.source_ip == old[j] + slot * 4 &&
                m.offset == i * 4 && m.block == j && m.index == slot &&
                m.len == 4 && m.source_len == 4 && !m.widened,
            "incorrect source map");
      for (bool changed : {false, true}) {
        auto &addresses = changed ? now : old;
        auto &bytes = changed ? output : input;
        const uint8_t *ptr = bytes.data() + i * 4;
        size_t size = 4;
        uint64_t address = addresses[j] + slot * 4;
        auto *inst = e.detail.insn;
        check(
            LLVMDisasmInstruction(e.ctx, const_cast<uint8_t *>(ptr), 4, address,
                                  e.text, sizeof(e.text)) == 4 &&
                cs_disasm_iter(e.detail.handle, &ptr, &size, &address, inst) &&
                !size && inst->size == 4 && inst->detail,
            "reference layout boundaries");
        if (slot == 1 || slot == 3) {
          const auto &arm = inst->detail->arm64;
          const size_t op = slot == 1 ? 1 : 0;
          const uint64_t target = slot == 1 ? addresses[(j + 1) % n] + 8
                                            : addresses[(j + n - 1) % n];
          check(inst->id == (slot == 1 ? ARM64_INS_CBZ : ARM64_INS_B) &&
                    arm.op_count == op + 1 &&
                    arm.operands[op].type == ARM64_OP_IMM &&
                    uint64_t(arm.operands[op].imm) == target,
                "incorrect branch destination");
        }
      }
    }
  }
};

template <class Runner>
static void measure(const string &stream, const char *name, int round,
                    size_t words, size_t passes, uint64_t reference,
                    Runner run) {
  auto begin = Clock::now();
  uint64_t total = seed;
  for (size_t i = 0; i < passes; ++i) {
    auto result = run();
    check(result == reference, "output changed");
    total = mix(total, result);
  }
  auto elapsed =
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin)
          .count();
  std::cout << stream << ',' << name << ',' << round << ',' << words << ','
            << passes << ',' << reference << ',' << total << ',' << elapsed
            << '\n';
}

int main(int argc, char **argv) try {
  check(argc == 6, "expected rounds and four paths");
  const int rounds = std::stoi(argv[1]);
  check(rounds == 1 || rounds == 14, "expected 1 or 14 rounds");
  const auto start = Clock::now();
  Engines engines;
  const auto init =
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start)
          .count();
  engines.describe();
  std::cerr << "Combined setup ns " << init << '\n';
  std::cout << "stream,job,round,instructions,passes,checksum,aggregate,ns\n";
  const char *labels[] = {"backend", "mixed", "simd", "isolated"};
  using Run = uint64_t (Engines::*)(const Bytes &);
  const Run functions[Count] = {
      &Engines::run<VaText>,   &Engines::run<CsText>,   &Engines::run<LlvmText>,
      &Engines::run<VaRecord>, &Engines::run<CsRecord>, &Engines::run<VaBatch>,
      &Engines::run<VaScan>};
  for (size_t k = 0; k < 4; ++k) {
    std::ifstream file(argv[k + 2], std::ios::binary);
    check(bool(file), "unreadable stream");
    Bytes data((std::istreambuf_iterator<char>(file)), {});
    check(!data.empty() && data.size() % 4 == 0, "bad length");
    const size_t words = data.size() / 4;
    const size_t passes = rounds == 1 ? 1 : (90000 + words - 1) / words;
    uint64_t sums[Count]{};
    for (int j = 0; j < Count; ++j)
      sums[j] = (engines.*functions[j])(data);
    check(sums[VaRecord] == sums[VaBatch] && sums[VaRecord] == sums[VaScan],
          "Varcha form mismatch");
    for (int r = 0; r < rounds; ++r) {
      for (int j = 0; j < Count; ++j) {
        int job = (r + (r < Count ? j : Count - 1 - j)) % Count;
        measure(labels[k], names[job], r, words, passes, sums[job],
                [&] { return (engines.*functions[job])(data); });
      }
    }
  }
  Layout test(engines);
  auto hash = test.move(false);
  for (int r = 0; r < rounds; ++r) {
    for (int j = 0; j < 2; ++j) {
      bool decode = (j + r) % 2 != 0;
      measure("four_blocks", decode ? "varcha_relocate" : "varcha_layout", r,
              Layout::count, rounds == 1 ? 1 : 512, hash,
              [&] { return test.move(decode); });
    }
  }
} catch (const std::exception &e) {
  std::cerr << e.what() << '\n';
  return 1;
}
