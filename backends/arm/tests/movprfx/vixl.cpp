// Optional external test client. Build only against the pinned VIXL tree
// described in MOVPRFX.md. Each input line has a prefix and zeroing CPY word.
#include <cstdint>
#include <iostream>

#include "aarch64/instructions-aarch64.h"

int main() {
    using vixl::aarch64::Instruction;
    std::uint32_t pair[2]{};
    while (std::cin >> std::hex >> pair[0] >> pair[1]) {
        if (pair[1] & 0x4000u) return 1;
        const auto *prefix = Instruction::Cast(pair);
        const auto *cpy = Instruction::Cast(pair + 1);
        const bool zero = cpy->CanTakeSVEMovprfx("cpy_z_o_i", prefix);
        pair[1] |= 0x4000u;
        const bool merge = cpy->CanTakeSVEMovprfx("cpy_z_p_i", prefix);
        std::cout << zero << ' ' << merge << '\n';
    }
    return std::cin.eof() ? 0 : 1;
}
