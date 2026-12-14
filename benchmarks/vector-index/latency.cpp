// Time direct C API calls from one fresh C++17 process per sample.
// Compile against a matching varcha.h and dynamic library.
#include <varcha.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void check(bool result) {
    if (!result) {
        std::fputs("incorrect vector selection\n", stderr);
        std::exit(1);
    }
}

using Clock = std::chrono::steady_clock;

template<class Call>
static void sample(Call call, unsigned rounds) {
    const auto start = Clock::now();
    const auto value = call();
    const auto cold = Clock::now();
    uint64_t sum = 0;
    const auto warm = Clock::now();
    for (unsigned n = 0; n < rounds; ++n)
        sum += call();
    const auto end = Clock::now();
    check(sum == uint64_t(value) * rounds);
    const auto ns = [](Clock::duration d) {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(d).count();
    };
    std::printf("%lld,%lld,%u\n", static_cast<long long>(ns(cold - start)),
                static_cast<long long>(ns(end - warm)), unsigned(value));
}

static va_name name(const char *text) {
    return {reinterpret_cast<const uint8_t *>(text), std::strlen(text)};
}

int main(int argc, char **argv) {
    check(argc == 3 && va_version() == VA_ABI_VERSION && va_instruction_size() == sizeof(va_instruction));
    const auto rounds = unsigned(std::strtoul(argv[2], nullptr, 10));
    check(rounds > 0);
    va_profile p{};
    check(va_default(VA_X86, &p) == VA_OK);
    va_instruction out{};
    out.size = sizeof(out);
    va_operand args[3]{};
    for (unsigned n = 0; n < 3; ++n) check(va_x86_ymm(n + 2, args + n) == VA_OK);

    if (std::strcmp(argv[1], "select") == 0) {
        const auto key = name("vaddps");
        sample([&] {
            check(va_x86_select_vector(p, key, args, 3, {}, &out) == VA_OK);
            return out.code;
        }, rounds);
        uint8_t bytes[15]{};
        size_t used = 0;
        check(va_encode(&out, 0, bytes, sizeof(bytes), &used) == VA_OK && used == 4 &&
              std::memcmp(bytes, "\xc5\xe4\x58\xd4", used) == 0);
    } else {
        const bool alias = std::strcmp(argv[1], "alias") == 0;
        const bool miss = std::strcmp(argv[1], "miss") == 0;
        check(alias || miss || std::strcmp(argv[1], "lookup") == 0);
        const auto key = name(alias ? "VCMPEQ_OSPS" : miss ? "vaddpsx" : "VaDdPs");
        va_x86_vector_candidate choices[12]{};
        size_t count = 0;
        uint16_t immediate = 0;
        sample([&] {
            const auto status = va_x86_vector_lookup(key, choices, 12, &count, &immediate);
            check(status == (miss ? VA_UNSUPPORTED : VA_OK));
            return miss ? uint32_t(status) : choices[0].code;
        }, rounds);
        if (!miss) {
            check(count > 0 && immediate == (alias ? 16 : VA_X86_NO_CONTROL));
            check(choices[0].name.len == 6);
            check(std::memcmp(choices[0].name.data, alias ? "vcmpps" : "vaddps", 6) == 0);
        }
    }
}
