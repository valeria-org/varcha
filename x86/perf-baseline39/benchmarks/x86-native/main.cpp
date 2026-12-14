// Optional x64 benchmark. Only public, dynamic C interfaces cross this boundary.
#include <Zydis/Zydis.h>
#include <array>
#include <capstone/capstone.h>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <llvm-c/Core.h>
#include <llvm-c/Disassembler.h>
#include <llvm-c/Target.h>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <varcha.h>
#include <vector>

using Bytes = std::vector<uint8_t>;
using std::string;

static void require(bool ok, const string &what) {
    if (!ok)
        throw std::runtime_error(what);
}

static Bytes unhex(const string &s) {
    Bytes out;
    require(!(s.size() % 2), "odd hex length");
    for (size_t i = 0; i < s.size(); i += 2)
        out.push_back(uint8_t(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

static string hash(const Bytes &v) {
    uint64_t f = 0xcbf29ce484222325ULL;
    for (auto b : v)
        f = (f ^ b) * 0x100000001b3ULL;
    std::ostringstream s;
    s << std::hex << std::setw(16) << std::setfill('0') << f;
    return s.str();
}

struct Capstone {
    csh handle{};
    cs_insn *insn{};
    explicit Capstone(bool detail) {
        require(cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK &&
                    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL) == CS_ERR_OK &&
                    cs_option(handle, CS_OPT_DETAIL, detail ? CS_OPT_ON : CS_OPT_OFF) ==
                        CS_ERR_OK &&
                    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_OFF) == CS_ERR_OK,
                "Capstone init");
        insn = cs_malloc(handle);
        require(insn && (!detail || insn->detail), "Capstone allocation");
    }
    ~Capstone() {
        cs_free(insn, 1);
        cs_close(&handle);
    }
};

enum Path { VaText, ZyText, CsText, LlvmText, VaRecord, ZyRecord, CsDetail, Count };
static const char *name[] = {"varcha", "zydis", "capstone", "llvm", "varcha", "zydis", "capstone"};
static const char *task(Path p) { return p <= LlvmText ? "intel" : "record"; }
enum Status { Ok, Rejected, Unavailable, BadFormat, Split };
static const char *reason[] = {"accepted", "rejected", "unavailable", "format", "other_length"};
struct Result {
    size_t length;
    uint64_t token;
    Status status;
    Status check(size_t expected) const {
        return status == Ok && length != expected ? Split : status;
    }
};

// The C APIs have already materialized the listing. Consume its length and
// edge characters, with no parsing, string concatenation or console I/O.
static Result output(size_t length, const char *s, size_t n) {
    if (!n || n >= 1023)
        return {length, 0, BadFormat};
    return {length, (n << 16) | (uint8_t(s[0]) << 8) | uint8_t(s[n - 1]), Ok};
}

struct Engines {
    va_profile va{};
    va_instruction vi{};
    ZydisDecoder zd{};
    ZydisFormatter zf{};
    ZydisDecodedInstruction zi{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    Capstone brief{false}, detail{true};
    LLVMDisasmContextRef ctx{};
    char text[1024]{};

    explicit Engines(std::ostream &o) {
        require(va_version() == VA_ABI_VERSION && va_instruction_size() == sizeof(vi) &&
                    va_default(VA_X86, &va) == VA_OK && va.mode == 64,
                "Varcha ABI/profile");
        vi.size = sizeof(vi);
        require(
            ZYAN_SUCCESS(ZydisDecoderInit(&zd, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)) &&
                ZYAN_SUCCESS(ZydisFormatterInit(&zf, ZYDIS_FORMATTER_STYLE_INTEL)),
            "Zydis init");
        LLVMInitializeX86TargetInfo();
        LLVMInitializeX86Target();
        LLVMInitializeX86TargetMC();
        LLVMInitializeX86Disassembler();
        LLVMInitializeX86AsmPrinter();
        ctx = LLVMCreateDisasm("x86_64-pc-windows-msvc", nullptr, 0, nullptr, nullptr);
        require(ctx && LLVMSetDisasmOptions(ctx, LLVMDisassembler_Option_AsmPrinterVariant),
                "LLVM x86 Intel syntax unavailable");
        unsigned ma, mi, patch;
        LLVMGetVersion(&ma, &mi, &patch);
        int cma, cmi;
        cs_version(&cma, &cmi);
        auto z = ZydisGetVersion();
        require(z == ZYDIS_VERSION && ma == 21 && mi == 1 && patch == 0 && cma == CS_API_MAJOR &&
                    cmi == CS_API_MINOR,
                "runtime version mismatch");
        o << "engine,version,options\n"
          << "varcha,ABI" << va_version()
          << ",x86_64 DEFAULT VA_INTEL final=1 options=" << va.options << " ext=" << va.extensions
          << " hi=" << va.extensions_hi << " ext2=" << va.extensions_2 << "\n"
          << "zydis," << ZYDIS_VERSION_MAJOR(z) << '.' << ZYDIS_VERSION_MINOR(z) << '.'
          << ZYDIS_VERSION_PATCH(z) << '.' << ZYDIS_VERSION_BUILD(z)
          << ",LONG_64 STACK_WIDTH_64 DecodeFull INTEL decoder defaults\n"
          << "capstone," << cma << '.' << cmi
          << ",X86 MODE_64 INTEL SKIPDATA_OFF DETAIL_OFF(intel) DETAIL_ON(record)\n"
          << "llvm," << ma << '.' << mi << '.' << patch
          << ",x86_64-pc-windows-msvc default CPU/features AsmPrinterVariant\n";
    }
    ~Engines() { LLVMDisasmDispose(ctx); }

    Result decode(Path p, uint8_t *b, size_t n, size_t ip) {
        switch (p) {
        case VaText:
        case VaRecord: {
            va_cursor cursor{ip, 0, 0, ip};
            size_t needed = 0;
            if (va_step(va, b, n, 1, &cursor, &vi, &needed) != VA_OK)
                return {0, 0, Rejected};
            if (!vi.available)
                return {vi.len, 0, Unavailable};
            if (p == VaRecord)
                return {vi.len, vi.code, Ok};
            if (va_format(&vi, VA_INTEL, reinterpret_cast<uint8_t *>(text), sizeof(text),
                          &needed) != VA_OK)
                return {vi.len, 0, BadFormat};
            return output(vi.len, text, needed);
        }
        case ZyText:
        case ZyRecord:
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&zd, b, n, &zi, ops)))
                return {0, 0, Rejected};
            if (p == ZyRecord)
                return {zi.length, uint64_t(zi.mnemonic), Ok};
            if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                    &zf, &zi, ops, zi.operand_count_visible, text, sizeof(text), ip, nullptr)))
                return {zi.length, 0, BadFormat};
            return output(zi.length, text, std::strlen(text));
        case CsText:
        case CsDetail: {
            auto &cs = p == CsDetail ? detail : brief;
            const uint8_t *src = b;
            uint64_t address = ip;
            if (!cs_disasm_iter(cs.handle, &src, &n, &address, cs.insn))
                return {0, 0, Rejected};
            const auto &i = *cs.insn;
            if (p == CsDetail)
                return {i.size, i.id, Ok};
            auto m = std::strlen(i.mnemonic), a = std::strlen(i.op_str);
            if (!m || m == sizeof(i.mnemonic) - 1 || a == sizeof(i.op_str) - 1)
                return {i.size, 0, BadFormat};
            auto r = output(i.size, i.mnemonic, m);
            if (a)
                r.token = (r.token & ~255ULL) + ((a + 1) << 16) + uint8_t(i.op_str[a - 1]);
            return r;
        }
        case LlvmText: {
            auto length = LLVMDisasmInstruction(ctx, b, n, ip, text, sizeof(text));
            if (!length)
                return {0, 0, Rejected};
            return output(length, text, std::strlen(text));
        }
        default:
            throw std::runtime_error("unknown path");
        }
    }
};

// Check recovery policy and output dialect before accepting benchmark inputs.
static void controls(Engines &e) {
    uint8_t short_input[] = {0x0f};
    uint8_t pair[] = {0x90, 0x90};
    uint8_t mov[] = {0x48, 0x89, 0xe5};
    for (int j = 0; j < Count; ++j) {
        auto p = Path(j);
        require(e.decode(p, short_input, 1, 0).status == Rejected,
                "unexpected single-byte recovery");
        require(e.decode(p, pair, 2, 0).check(2) == Split, "boundary control failed");
        auto r = e.decode(p, mov, sizeof(mov), 0);
        require(r.check(3) == Ok, "MOV control failed");
        if (p > LlvmText)
            continue;
        string line = p == CsText ? string(e.brief.insn->mnemonic) + " " + e.brief.insn->op_str
                                  : string(e.text, size_t(r.token >> 16));
        require(line.find("mov") < line.find("rbp") && line.find("rbp") < line.find("rsp") &&
                    line.find("rsp") != string::npos && line.find('%') == string::npos,
                string(name[p]) + " unexpected syntax: " + line);
    }
}

struct Stream {
    string id, source;
    Bytes data, lengths;
    // Use this same contiguous walk for preflight, warmup and every sample.
    // Time only the public calls and streaming consumer, never the isolated cases.
    uint64_t walk(Engines &e, Path path, size_t passes, bool verify) {
        uint64_t sum = 0;
        for (size_t j = 0; j < passes; ++j) {
            size_t pos = 0;
            for (size_t k = 0; k < lengths.size(); ++k) {
                auto r = e.decode(path, data.data() + pos, data.size() - pos, pos);
                if (r.status != Ok || !r.length || r.length > data.size() - pos ||
                    (verify && r.length != lengths[k]))
                    throw std::runtime_error(id + " " + name[path] + " " + task(path) +
                                             " changed contiguous boundary at " +
                                             std::to_string(pos));
                sum += r.token + (r.length << 32);
                pos += r.length;
            }
            if (pos != data.size())
                throw std::runtime_error(id + " changed stream length");
        }
        return sum;
    }
};

struct Reports {
    std::ofstream versions{"versions.csv"}, coverage{"preflight.csv"},
        differences{"differences.csv"}, samples{"samples.csv"};
    Reports() {
        for (auto *file : {&versions, &coverage, &differences, &samples})
            file->exceptions(std::ios::badbit | std::ios::failbit);
        coverage
            << "stream,source_fnv64,source_instructions,source_bytes,boundary_fnv64,task,engine,"
               "accepted,rejected,unavailable,format,other_length,common_fnv64,common_boundaries,"
               "common_instructions,common_bytes\n";
        differences << "stream,index,offset,bytes,expected,task,engine,status,actual\n";
        samples << "stream,source_fnv64,common_fnv64,task,engine,sample,order,passes,"
                   "instructions,bytes,elapsed_ns,ns_per_instruction,checksum\n";
    }
};

static Stream census(const string &id, const string &src, const string &hex, const string &sizes,
                     size_t count, Engines &e, Reports &report) {
    auto bytes = unhex(hex);
    require(hash(bytes) == src, id + " incorrect input");
    Bytes widths;
    if (sizes == "-") {
        // The extracted mixed text is a raw byte stream without fixture
        // metadata. Refuse to let one engine alone choose its boundaries.
        require(id == "rust-x86-mixed", "missing reference lengths");
        for (size_t pos = 0; pos < bytes.size();) {
            size_t width = 0;
            for (int j = 0; j < Count; ++j) {
                auto r = e.decode(Path(j), bytes.data() + pos, bytes.size() - pos, pos);
                require(r.status == Ok && r.length && r.length <= 15 &&
                            r.length <= bytes.size() - pos && (!width || r.length == width),
                        id + " " + name[j] + " cannot establish boundary at " +
                            std::to_string(pos));
                width = r.length;
            }
            widths.push_back(uint8_t(width));
            pos += width;
        }
        require(hash(widths) == "591779f125e52ccc", "changed mixed boundaries");
    } else
        widths = unhex(sizes);
    require(widths.size() == count &&
                std::accumulate(widths.begin(), widths.end(), size_t(0)) == bytes.size(),
            id + " reference lengths");
    Stream common{id, src, {}, {}};
    size_t outcomes[Count][Split + 1]{};
    size_t pos = 0;
    for (size_t index = 0; index < widths.size(); ++index) {
        size_t n = widths[index];
        require(n >= 1 && n <= 15, id + " invalid reference width");
        bool keep = true;
        for (int j = 0; j < Count; ++j) {
            Path path = Path(j);
            auto r = e.decode(path, bytes.data() + pos, n, pos);
            auto status = r.check(n);
            ++outcomes[j][status];
            if (status == Ok)
                continue;
            keep = false;
            report.differences << id << ',' << index << ',' << pos << ','
                               << hex.substr(2 * pos, 2 * n) << ',' << n << ',' << task(path) << ','
                               << name[path] << ',' << reason[status] << ',' << r.length << '\n';
        }
        if (keep) {
            common.data.insert(common.data.end(), bytes.begin() + pos, bytes.begin() + pos + n);
            common.lengths.push_back(uint8_t(n));
        }
        pos += n;
    }
    for (int j = 0; j < Count; ++j) {
        report.coverage << id << ',' << src << ',' << count << ',' << bytes.size() << ','
                        << hash(widths) << ',' << task(Path(j)) << ',' << name[j];
        for (auto c : outcomes[j])
            report.coverage << ',' << c;
        report.coverage << ',' << hash(common.data) << ',' << hash(common.lengths) << ','
                        << common.lengths.size() << ',' << common.data.size() << '\n';
    }
    std::cout << id << " accepted";
    for (auto &row : outcomes)
        std::cout << " " << row[Ok];
    std::cout << " common " << common.lengths.size() << "/" << count << std::endl;
    for (int j = 0; j < Count; ++j)
        common.walk(e, Path(j), 1, true);
    return common;
}

static void measure(Stream &s, Engines &e, Reports &report, size_t rounds, size_t target) {
    if (s.lengths.empty())
        return;
    size_t passes = (target + s.lengths.size() - 1) / s.lengths.size();
    uint64_t baseline[Count];
    for (int j = 0; j < Count; ++j)
        baseline[j] = s.walk(e, Path(j), 1, true);
    auto h = hash(s.data);
    for (size_t round = 0; round < rounds; ++round) {
        for (size_t order = 0; order < Count; ++order) {
            Path p = Path((round + order) % Count);
            auto start = std::chrono::steady_clock::now();
            auto checksum = s.walk(e, p, passes, false);
            auto end = std::chrono::steady_clock::now();
            require(checksum == baseline[p] * passes, s.id + " checksum drift");
            auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
            auto total = passes * s.lengths.size();
            report.samples << s.id << ',' << s.source << ',' << h << ',' << task(p) << ','
                           << name[p] << ',' << round << ',' << order << ',' << passes << ','
                           << total << ',' << passes * s.data.size() << ',' << ns << ','
                           << std::setprecision(12) << double(ns) / total << ',' << checksum
                           << '\n';
        }
    }
}

int main(int argc, char **argv) try {
    require(argc == 2, "usage: compare check|smoke|time");
    string mode = argv[1];
    require(mode == "check" || mode == "smoke" || mode == "time", "unknown mode");
    Reports report;
    Engines engines(report.versions);
    controls(engines);
    std::ifstream input("inputs.txt");
    std::vector<Stream> streams;
    string id, src, hex, sizes;
    size_t count;
    std::cout << "Intel text: Varcha Zydis Capstone LLVM; record: Varcha Zydis Capstone"
              << std::endl;
    while (input >> id >> src >> count >> hex >> sizes)
        streams.push_back(census(id, src, hex, sizes, count, engines, report));
    require(input.eof() && streams.size() == 10, "incomplete input");
    report.coverage.close();
    report.differences.close();
    report.versions.close();
    if (mode != "check") {
        for (auto &s : streams)
            measure(s, engines, report, mode == "time" ? 14 : 1, mode == "time" ? 131072 : 1);
    }
    report.samples.close();
    return 0;
} catch (const std::exception &e) {
    std::cerr << "comparison failed: " << e.what() << '\n';
    return 1;
}
