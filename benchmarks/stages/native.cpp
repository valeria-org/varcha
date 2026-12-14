// Windows x64 hot C ABI calls over the same corpora as the Rust stages.
// Build against each engine's own header and DLL. All records own no memory.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <varcha.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;

static void check(bool ok) {
    if (!ok) throw std::runtime_error("native stage failed");
}

static Bytes read(const std::filesystem::path &path) {
    std::ifstream f(path, std::ios::binary);
    check(f.good());
    return {std::istreambuf_iterator<char>(f), {}};
}

static unsigned long long cycles() {
    ULONG64 t;
    check(QueryThreadCycleTime(GetCurrentThread(), &t) != 0);
    return t;
}

enum Stage { step, batch1, scan1, batch64, scan64, count };
static constexpr const char *names[] = {
    "va_step", "va_batch1", "va_scan1", "va_batch64", "va_scan64"
};

struct Stream {
    va_profile profile{};
    Bytes data, widths;
    std::array<va_instruction, 64> full;
    std::array<va_summary, 64> scan;
    std::vector<uint32_t> codes;

    explicit Stream(const std::filesystem::path &corpus, const std::string &name)
        : data(read(corpus / (name + ".bin"))), widths(read(corpus / (name + ".widths"))) {
        check(!widths.empty() && va_default(VA_X86, &profile) == VA_OK);
        full[0].size = sizeof(va_instruction);
    }

    template<bool verify>
    uint64_t pass(Stage stage) {
        const bool brief = stage == scan1 || stage == scan64;
        const size_t cap = stage == batch64 || stage == scan64 ? 64 : 1;
        size_t ordinal = 0;
        uint64_t sum = 0;
        va_cursor cursor{};
        while (cursor.position < data.size()) {
            size_t pos = cursor.position, written = 1, needed;
            const auto *in = data.data() + pos;
            const auto len = data.size() - pos;
            if (stage == step) {
                check(va_step(profile, in, len, 1, &cursor, full.data(), &needed) == VA_OK);
            } else if (brief) {
                check(va_scan(profile, in, len, 1, &cursor, scan.data(), sizeof(va_summary),
                              cap, &written, &needed) == VA_OK);
            } else {
                check(va_batch(profile, in, len, 1, &cursor, full.data(), sizeof(va_instruction),
                               cap, &written, &needed) == VA_OK);
            }
            check(written > 0 && written <= cap && cursor.position > pos);
            for (size_t j = 0; j < written; ++j) {
                const auto n = brief ? scan[j].len : full[j].len;
                const auto code = brief ? scan[j].code : full[j].code;
                const auto available = brief ? scan[j].available : full[j].available;
                if constexpr (verify) {
                    check((brief ? scan[j].position : full[j].origin.position) == pos);
                    check(available == 1 && widths.at(ordinal) == n);
                    if (stage == step) codes.push_back(code);
                    check(codes.at(ordinal++) == code);
                }
                pos += n;
                sum += (pos ^ code) + available;
            }
            if constexpr (verify) check(cursor.position == pos && cursor.ip == pos);
        }
        if constexpr (verify) check(ordinal == widths.size() && cursor.position == data.size());
        return sum;
    }

    void run(const char *stream, size_t rounds, size_t target) {
        auto expected = pass<true>(step);
        for (int i = 1; i < count; ++i) check(pass<true>(Stage(i)) == expected);
        uint64_t fingerprint = 0xcbf29ce484222325ULL;
        for (auto b : data) fingerprint = (fingerprint ^ b) * 0x100000001b3ULL;
        const auto n = widths.size();
        const auto passes = (target - 1) / n + 1;
        const auto total = n * passes;
        for (size_t r = 0; r < rounds; ++r) {
            for (size_t i = 0; i < count; ++i) {
                Stage stage = Stage((r / 2 + (r % 2 ? count - 1 - i : i)) % count);
                uint64_t sum = 0;
                const auto c = cycles();
                const auto start = Clock::now();
                for (size_t k = 0; k < passes; ++k) sum += pass<false>(stage);
                const auto elapsed = Clock::now() - start;
                const auto t = cycles() - c;
                check(sum == expected * passes);
                const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
                std::printf("%s,x86-64,%016llx,%zu,%zu,%zu,%s,%zu,%zu,%zu,%zu,%lld,%llu,%.6f,%016llx\n",
                            stream, fingerprint, data.size(), n, n, names[stage], r, i, passes,
                            total, ns, t, double(ns) / total, expected);
            }
        }
    }
};

int main(int argc, char **argv) {
    check(argc == 4 && va_version() == VA_ABI_VERSION && va_instruction_size() == sizeof(va_instruction));
    const auto rounds = std::stoull(argv[2]), target = std::stoull(argv[3]);
    check(target > 0);
    std::fprintf(stderr, "sizes va_instruction=%zu va_summary=%zu va_cursor=%zu va_profile=%zu\n",
                 sizeof(va_instruction), sizeof(va_summary), sizeof(va_cursor), sizeof(va_profile));
    std::puts("stream,profile,fnv64,bytes,units,available,stage,round,order,passes,total,elapsed_ns,thread_cycles,ns_per_unit,checksum");
    const std::filesystem::path corpus(argv[1]);
    for (auto name : {"mixed", "backend", "cpp"}) {
        if (std::string(name) == "cpp" && !std::filesystem::is_regular_file(corpus / "cpp.bin")) continue;
        Stream(corpus, name).run(name, rounds, target);
    }
}
