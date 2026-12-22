#ifndef VARCHA_HPP
#define VARCHA_HPP
#include <varcha.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace varcha {
using bytes = std::vector<std::uint8_t>;
using status = std::int32_t;
using profile = va_profile;
using operand = va_operand;
using mapping = va_mapping;
using summary = va_summary;
using x86_field_summary = va_x86_field_summary;
// Packed x86 record. Copy and store freely. Read it with the x86:: helpers.
using x86_inst = va_x86_inst;
using x86_header = va_x86_header;
// Owned Arm record (A64, A32, T32 and Thumb-16). Read it with the arm:: helpers.
using arm_inst = va_arm_inst;
using arm_header = va_arm_header;
// Owned 32-byte CIL record. Read it with the cil:: helpers.
using cil_inst = va_cil_inst;
using cil_header = va_cil_header;

class mvex_memory_context {
    friend class instruction;
    std::uint32_t kind_;
    std::uint64_t value_;
    constexpr mvex_memory_context(std::uint32_t kind, std::uint64_t value) noexcept
        : kind_(kind), value_(value) {}
public:
    static constexpr mvex_memory_context stream_origin(std::uint64_t address) noexcept {
        return {VA_X86_MVEX_STREAM_ORIGIN, address};
    }
    static constexpr mvex_memory_context permute_indices(
        const std::array<std::uint32_t,16> &indices) noexcept {
        std::uint64_t value=0;
        for (std::size_t n=0; n<indices.size(); ++n)
            value |= (std::uint64_t(indices[n])&15) << (n*4);
        return {VA_X86_MVEX_PERMUTE_INDICES, value};
    }
    static constexpr mvex_memory_context remaining_mask(std::uint16_t observed) noexcept {
        return {VA_X86_MVEX_REMAINING_MASK, observed};
    }
};

// A successful link or load is a prerequisite. This probe cannot detect
// missing imports or distinguish previews with the same version and size.
struct abi_info {
    std::uint32_t version;
    std::size_t instruction_size; // zero when the version check failed
    constexpr bool compatible() const noexcept {
        return version == VA_ABI_VERSION && instruction_size == sizeof(va_instruction);
    }
};
[[nodiscard]] inline abi_info runtime_abi() noexcept {
    const auto version = va_version();
    return {version, version == VA_ABI_VERSION ? va_instruction_size() : 0};
}
inline bool compatible_abi() noexcept {
    return runtime_abi().compatible();
}

inline status check_profile(profile p) noexcept {
    return va_check_profile(p);
}

inline status defaults(va_target target, profile &out) noexcept {
    return va_default(static_cast<std::uint16_t>(target), &out);
}

inline status x86_virtual_address(const va_x86_use &entry,
                                  const std::vector<va_x86_address_value> &values,
                                  std::uint64_t &out, std::uint8_t element = 0) noexcept {
    return va_x86_virtual_address(&entry, element, values.data(), values.size(), &out);
}

inline status x86_processor(std::string_view key, va_x86_processor &out, std::uint32_t mode) noexcept {
    va_x86_processor found{};
    for (std::size_t n=0;; ++n) {
        auto rc = va_x86_processor_at_mode(n, mode, &found);
        if (rc != VA_OK) return rc == VA_END ? VA_PROFILE : rc;
        if (key == std::string_view(reinterpret_cast<const char *>(found.name.data), found.name.len)) {
            out = found;
            return VA_OK;
        }
    }
}

inline status x86_processor(std::string_view key, va_x86_processor &out) noexcept {
    return x86_processor(key, out, 64);
}
// A processor model before CPUID by name, with its profile at mode.
inline status x86_generation_model(std::string_view key, va_x86_generation_model &out,
                                   std::uint32_t mode = 16) noexcept {
    va_x86_generation_model found{};
    for (std::size_t n=0;; ++n) {
        auto rc = va_x86_generation_model_at(n, mode, &found);
        if (rc != VA_OK) return rc == VA_END ? VA_PROFILE : rc;
        if (key == std::string_view(reinterpret_cast<const char *>(found.name.data), found.name.len)) {
            out = found;
            return VA_OK;
        }
    }
}
inline status x86_generation_info(va_x86_generation generation, va_x86_generation_info &out) noexcept {
    return va_x86_generation_at(generation, &out);
}
inline status x86_form_generation(profile p, std::uint32_t code, va_x86_generation &out) noexcept {
    std::uint32_t g{};
    auto rc = va_x86_form_generation(p, code, &g);
    if (rc == VA_OK) out = static_cast<va_x86_generation>(g);
    return rc;
}
inline status x86_profile_generation(profile p, va_x86_generation &out) noexcept {
    std::uint32_t g{};
    auto rc = va_x86_profile_generation(p, &g);
    if (rc == VA_OK) out = static_cast<va_x86_generation>(g);
    return rc;
}

inline status named_profile(va_target target, std::string_view key, profile &out) noexcept {
    va_name name{};
    profile found{};
    for (std::size_t n=0;; ++n) {
        auto rc = va_preset_at(static_cast<std::uint16_t>(target), n, &name, &found);
        if (rc != VA_OK) return rc == VA_END ? VA_PROFILE : rc;
        if (key == std::string_view(reinterpret_cast<const char *>(name.data), name.len)) {
            out = found;
            return VA_OK;
        }
    }
}

namespace detail {
inline status feature_bit(decltype(&va_option_at) query, va_target target,
                          std::string_view key, std::uint64_t &out) noexcept {
    va_name name{};
    std::uint64_t found{};
    for (std::size_t n=0;; ++n) {
        auto rc = query(static_cast<std::uint16_t>(target), n, &name, &found);
        if (rc != VA_OK) return rc == VA_END ? VA_PROFILE : rc;
        if (key == std::string_view(reinterpret_cast<const char *>(name.data), name.len)) {
            out = found;
            return VA_OK;
        }
    }
}

} // namespace detail
inline status extension_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_extension_at, target, key, out);
}
inline status extension_1_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_extension_1_at, target, key, out);
}
inline status extension_2_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_extension_2_at, target, key, out);
}
inline status option_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_option_at, target, key, out);
}
inline status cil_parse_signature(const bytes &blob,va_cil_signature &out) noexcept {
    return va_cil_parse_signature({blob.data(),blob.size()},&out);
}


class decoder;
inline status arm_system_register(std::uint16_t id, bool read, va_arm_system &out) noexcept {
    return va_arm_system_register(id,read,&out);
}
inline status arm_system_pair_register(std::uint16_t id, va_arm_system &out) noexcept {
    return va_arm_system_pair_register(id,&out);
}
inline status arm_system_register_named(profile p, bool read, std::string_view name,
                                        va_arm_system &out) noexcept {
    return va_arm_system_register_named(p,read,
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},&out);
}
inline status arm_system_register_for(profile p, std::uint16_t id, bool read,
                                      va_arm_system &out) noexcept {
    return va_arm_system_register_for(p,id,read,&out);
}
inline status arm_system_id(std::uint8_t op0, std::uint8_t op1, std::uint8_t crn,
                            std::uint8_t crm, std::uint8_t op2, std::uint16_t &out) noexcept {
    return va_arm_system_id(op0,op1,crn,crm,op2,&out);
}
struct address_name {
    std::string name;
    std::int64_t addend{};
};
struct format_options {
    va_syntax syntax = VA_DEFAULT;
    va_radix radix = VA_NATIVE_RADIX;
    std::uint32_t flags{};
    std::map<std::uint64_t,address_name> names;
};
struct formatted {
    std::string text;
    std::vector<va_token> tokens;
    std::string_view spelling(const va_token &token) const {
        return std::string_view(text).substr(token.offset,token.len);
    }
};
class instruction {
    // Both the original span and any edited byte operands refer into this owner.
    std::shared_ptr<const bytes> owner_;
    va_instruction value_{};
    friend class decoder;
    friend struct cil;
    friend status arm_mops_decode_group(profile,const bytes &,std::array<instruction,3>&,
                                        std::uint64_t,bool,std::size_t *);
    template<class Build>
    static status cil_payload(const instruction *source, instruction &out, Build build) {
        instruction staged;
        std::size_t n{};
        auto rc=build(nullptr,0,&n,&staged.value_);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        if (n) {
            // Retain only this source instruction, not a chain of older
            // edit buffers. Allocate once so payload pointers stay stable.
            const auto original=source ? source->value_.len : 0;
            auto storage=std::make_shared<bytes>();
            if (n>storage->max_size() || original>storage->max_size()-n) return VA_OVERFLOW;
            storage->resize(n+original);
            rc=build(storage->data(),n,&n,&staged.value_);
            if (rc!=VA_OK) return rc;
            if (n!=storage->size()-original || original!=staged.value_.len) return VA_CONTEXT;
            if (original) {
                std::copy_n(staged.value_.bytes,original,storage->data()+n);
                staged.value_.bytes=storage->data()+n;
            }
            staged.owner_=std::move(storage);
        } else {
            if (rc!=VA_OK) return rc;
            if (source) staged.owner_=source->owner_;
        }
        out=std::move(staged);
        return VA_OK;
    }
    template<class T, class Read>
    status operand_list(std::vector<T> &out, Read read) const {
        std::size_t n{};
        auto rc=read(&value_,nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<T> staged(n);
        if (n) rc=read(&value_,staged.data(),n,&n);
        if (rc==VA_OK) out.swap(staged);
        return rc;
    }
    status render_impl(formatted &out, const format_options &options,
                       const va_x86_format_options *x86) const;
public:
    instruction() noexcept { value_.size = sizeof(value_); }
    instruction(profile p, std::uint32_t code) noexcept : instruction() {
        value_.profile = p;
        value_.code = code;
        value_.available = 1;
    }
    const va_instruction &view() const noexcept { return value_; }
    va_instruction &edit() noexcept { return value_; }
    // A staged copy also permits i.exact(i) without aliasing the C records.
    status exact(instruction &out) const noexcept {
        instruction staged;
        auto rc = va_exact(&value_, &staged.edit());
        if (rc == VA_OK) {
            if (value_.profile.target == VA_CIL) staged.owner_ = owner_;
            out = std::move(staged);
        }
        return rc;
    }
    // Rebuild edited fields at ip and decode one complete instruction into
    // owned storage. The new span replaces the source mapping on success.
    status normalized(instruction &out, std::uint64_t ip) const {
        std::size_t n{};
        auto rc = encode(ip, nullptr, 0, n);
        if (rc != VA_CAPACITY && rc != VA_OK) return rc;
        if (!n) return VA_INVALID;
        auto buf = std::make_shared<bytes>(n);
        rc = encode(ip, buf->data(), buf->size(), n);
        if (rc != VA_OK) return rc;
        if (n != buf->size()) return VA_INVALID;
        instruction staged;
        staged.owner_ = std::move(buf);
        auto at = value_.origin;
        at.ip = ip;
        std::size_t needed{};
        rc = va_step(value_.profile, staged.owner_->data(), n, 1, &at, &staged.value_, &needed);
        if (rc != VA_OK) return rc;
        if (staged.value_.len != n) return VA_INVALID;
        out = std::move(staged);
        return VA_OK;
    }
    status normalized(instruction &out) const { return normalized(out, value_.origin.ip); }
    status x86_conditional(std::uint32_t rflags, va_x86_condition &out) const noexcept {
        return va_x86_conditional(&value_, rflags, &out);
    }
    status x86_conditional_move(std::uint32_t rflags, va_effects &out) const noexcept {
        return va_x86_conditional_move(&value_,rflags,&out);
    }
    status x87_condition(va_x87_condition_info &out) const noexcept {
        return va_x87_condition(&value_, &out);
    }
    status x87_stack(va_x87_stack_effect &out) const noexcept {
        std::uint32_t effect{};
        auto rc = va_x87_stack(&value_, &effect);
        if (rc == VA_OK) out = static_cast<va_x87_stack_effect>(effect);
        return rc;
    }
    status arm_vector_effects(va_arm_vector &out) const noexcept {
        return va_arm_vector_effects(&value_, &out);
    }
    status arm_fp_info(va_arm_fp_info &out,
                       std::optional<std::uint32_t> nzcv = std::nullopt) const noexcept {
        if (nzcv && *nzcv > 15) return VA_RANGE;
        return va_arm_fp_query(&value_, nzcv ? static_cast<std::int32_t>(*nzcv)
                                             : VA_ARM_NZCV_UNKNOWN, &out);
    }
    status arm_fp_controls(va_arm_fp_controls &out,
                           std::optional<std::uint32_t> nzcv = std::nullopt) const noexcept {
        if (nzcv && *nzcv > 15) return VA_RANGE;
        return va_arm_fp_controls_query(&value_, nzcv ? static_cast<std::int32_t>(*nzcv)
                                                      : VA_ARM_NZCV_UNKNOWN, &out);
    }
    status arm_hint(va_arm_hint &out) const noexcept {
        return va_arm_hint_query(&value_, &out);
    }
    status arm_amx_operation(va_arm_amx_op &out) const noexcept {
        std::uint32_t op{};
        auto rc = va_arm_amx_query(&value_, &op);
        if (rc == VA_OK) out = static_cast<va_arm_amx_op>(op);
        return rc;
    }
    // Condition field 0..15 of a conditional A64 instruction.
    status arm_condition(std::uint32_t &out) const noexcept {
        return va_arm_condition(&value_, &out);
    }
    status arm_sve_fp_controls(va_arm_fp_controls &out) const noexcept {
        return va_arm_sve_fp_controls_query(&value_, &out);
    }
    status arm_sme_fp_controls(va_arm_fp_controls &out) const noexcept {
        return va_arm_sme_fp_controls_query(&value_, &out);
    }
    status arm_streaming(va_arm_streaming &out) const noexcept {
        std::uint32_t legality{};
        auto rc = va_arm_streaming_query(&value_, &legality);
        if (rc == VA_OK) out = static_cast<va_arm_streaming>(legality);
        return rc;
    }
    // Which query reports each effect category of the form, or why it is unknown.
    status arm_audit(va_arm_effect_audit &out) const noexcept {
        return va_arm_audit(&value_, &out);
    }
    status cil_tokens(std::vector<va_cil_token> &out) const {
        std::size_t n{};
        auto rc=va_cil_tokens(&value_,nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_cil_token> staged(n);
        if (n) rc=va_cil_tokens(&value_,staged.data(),n,&n);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    status cil_token_sites(std::vector<va_cil_token_site> &out) const {
        return operand_list(out,va_cil_token_sites);
    }
    status with_cil_tokens(const std::vector<std::uint32_t> &values, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_cil_with_tokens(&value_,values.data(),values.size(),storage,cap,n,result);
        });
    }
    status cil_effects(va_effects &out, const va_cil_signature *callee=nullptr,
                       const va_cil_signature *owner=nullptr, std::int32_t height=-1) const noexcept {
        return va_cil_effects(&value_,callee,owner,height,&out);
    }
    status cil_switch_targets(std::vector<std::uint64_t> &out) const {
        return operand_list(out,va_cil_switch_targets);
    }
    status cil_prefixes(std::vector<va_cil_prefix> &out) const {
        return operand_list(out,va_cil_prefixes);
    }
    status with_cil_switch_targets(const std::vector<std::uint64_t> &targets, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_cil_with_switch_targets(&value_,targets.data(),targets.size(),storage,cap,n,result);
        });
    }
    status with_cil_prefixes(const std::vector<va_cil_prefix> &prefixes, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_cil_with_prefixes(&value_,prefixes.data(),prefixes.size(),storage,cap,n,result);
        });
    }
    status arm_vfp_info(va_arm_vfp_info &out) const noexcept {
        return va_arm_vfp_query(&value_,&out);
    }
    status arm_neon_info(va_arm_neon_info &out) const noexcept {
        return va_arm_neon_query(&value_,&out);
    }
    status arm_structure_info(va_arm_structure_info &out) const noexcept {
        return va_arm_structure_query(&value_,&out);
    }
    status arm_r_barrier(std::uint8_t el, std::uint8_t hcr_bsu, bool implemented,
                         va_arm_r_barrier &out) const noexcept {
        return va_arm_r_barrier_query(&value_,el,hcr_bsu,implemented,&out);
    }
    status arm_control32_form(va_arm_control32_form &out) const noexcept {
        return va_arm_control32_query(&value_,&out);
    }
    status arm_thumb_mem_info(va_arm_thumb_mem_info &out) const noexcept {
        return va_arm_thumb_mem_query(&value_,&out);
    }
    status arm_prefetch_info(va_arm_prefetch_info &out) const noexcept {
        return va_arm_prefetch_query(&value_,&out);
    }
    status arm_status_info(va_arm_status_form &out) const noexcept {
        return va_arm_status_query(&value_,&out);
    }
    status arm_mstate_info(va_arm_mstate_info &out) const noexcept {
        return va_arm_mstate_query(&value_,&out);
    }
    status arm_predicate(va_arm_predicate_info &out) const noexcept {
        return va_arm_predicate_query(&value_,&out);
    }
    status with_arm_predicate(std::uint64_t it, std::uint64_t vpt, instruction &out) const noexcept {
        instruction staged=*this;
        auto rc=va_arm_predicate_with_state(&value_,it,vpt,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    status arm_mve_info(va_arm_mve_info &out) const noexcept {
        return va_arm_mve_query(&value_,&out);
    }
    status arm_loop_info(va_arm_loop_info &out) const noexcept {
        return va_arm_loop_query(&value_,&out);
    }
    status arm_cde_info(va_arm_cde_info &out) const noexcept {
        return va_arm_cde_query(&value_,&out);
    }
    status arm_mcp_info(va_arm_mcp_info &out) const noexcept {
        return va_arm_mcp_query(&value_,&out);
    }
    status arm_transfer_info(va_arm_transfer_info &out) const noexcept {
        return va_arm_transfer_query(&value_, &out);
    }
    status arm_table_target(std::uint16_t entry, std::uint32_t &out) const noexcept {
        return va_arm_table_target(&value_, entry, &out);
    }
    // x86 per-form effects coverage, MXCSR uses and x87 state uses.
    status x86_audit(va_x86_effect_audit &out) const noexcept {
        return va_x86_audit(&value_, &out);
    }
    status x86_mxcsr(va_x86_mxcsr &out) const noexcept {
        return va_x86_mxcsr_query(&value_, &out);
    }
    status x87_state(va_x87_state &out) const noexcept {
        return va_x87_state_query(&value_, &out);
    }
    // Far pointers, loaded segments, AMX pairs, conditions and widths.
    status x86_traits(va_x86_traits &out) const noexcept {
        return va_x86_traits_query(&value_, &out);
    }
    // The processor generation that introduced the form and its prefixes.
    status x86_generation(va_x86_generation &out) const noexcept {
        std::uint32_t g{};
        auto rc = va_x86_generation_query(&value_, &g);
        if (rc == VA_OK) out = static_cast<va_x86_generation>(g);
        return rc;
    }
    // The operation name in one classifier family, VA_UNSUPPORTED outside it.
    status x86_operation(va_x86_operation_family family, std::string_view &name) const noexcept {
        va_name n{};
        auto rc = va_x86_operation(&value_, family, &n);
        if (rc == VA_OK) name = {reinterpret_cast<const char *>(n.data), n.len};
        return rc;
    }
    status x86_relative_target_bits(std::uint8_t field_bytes, std::uint8_t &bits) const noexcept {
        return va_x86_relative_target_bits(&value_, field_bytes, &bits);
    }
    // Encode at ip and describe the new physical fields.
    status x86_encode_fields(std::uint64_t ip, bytes &out, x86_field_summary &fields) const {
        std::uint8_t wire[15];
        std::size_t n{};
        x86_field_summary staged{};
        auto rc = va_x86_encode_fields(&value_, ip, wire, sizeof(wire), &n, &staged);
        if (rc != VA_OK) return rc;
        out.assign(wire, wire + n);
        fields = staged;
        return rc;
    }
    // The element arrangement of an SVE or SME form, for arm::select_arranged.
    status arm_arrangement(va_arm_arrangement &out) const noexcept {
        return va_arm_arrangement_query(&value_, &out);
    }
    status arm_sme_accepts_length(std::uint16_t bits, bool &accepted) const noexcept {
        std::uint8_t flag{};
        auto rc = va_arm_sme_accepts_length(&value_, bits, &flag);
        if (rc == VA_OK) accepted = flag != 0;
        return rc;
    }
    status arm_fp_status(va_arm_fp_status &out,
                         std::optional<std::uint32_t> nzcv = std::nullopt) const noexcept {
        if (nzcv && *nzcv > 15) return VA_RANGE;
        return va_arm_fp_status_query(&value_, nzcv ? static_cast<std::int32_t>(*nzcv)
                                                    : VA_ARM_NZCV_UNKNOWN, &out);
    }
    status arm_saturation(va_arm_saturation &out) const noexcept {
        return va_arm_saturation_query(&value_,&out);
    }
    status arm_fp_bf16(va_arm_fp_bf16 &out) const noexcept {
        return va_arm_fp_bf16_query(&value_,&out);
    }
    status arm_fp_complex(va_arm_fp_complex &out) const noexcept {
        return va_arm_fp_complex_query(&value_,&out);
    }
    status arm_fp_arithmetic(va_arm_fp_arithmetic &out) const noexcept {
        return va_arm_fp_arithmetic_query(&value_,&out);
    }
    status arm_fp_conversion(va_arm_fp_conversion &out) const noexcept {
        return va_arm_fp_conversion_query(&value_,&out);
    }
    status arm_mixed_form(va_arm_mixed_form &out) const noexcept {
        return va_arm_mixed_query(&value_,&out);
    }
    status arm_system_op(va_arm_system_op &out) const noexcept {
        return va_arm_system_op_query(&value_,&out);
    }
    status arm_mops_info(va_arm_mops_info &out) const noexcept {
        return va_arm_mops_query(&value_,&out);
    }
    status arm_mte_info(va_arm_mte_info &out) const noexcept {
        return va_arm_mte_query(&value_,&out);
    }
    status arm_mte_address(va_arm_mte_resolved_address &out, std::uint64_t base,
                           std::optional<std::uint8_t> bs = std::nullopt) const noexcept {
        return va_arm_mte_resolve(&value_,base,bs ? &*bs : nullptr,&out);
    }
    status arm_ordered_info(va_arm_ordered_info &out) const noexcept {
        return va_arm_ordered_query(&value_,&out);
    }
    status arm_lsui_info(va_arm_lsui_info &out) const noexcept {
        return va_arm_lsui_query(&value_,&out);
    }
    status arm_rcw_info(va_arm_rcw_info &out) const noexcept {
        return va_arm_rcw_query(&value_,&out);
    }
    status arm_fpatomic_info(va_arm_fpatomic_info &out) const noexcept {
        return va_arm_fpatomic_query(&value_,&out);
    }
    status arm_load_info(va_arm_load_info &out) const noexcept {
        return va_arm_load_query(&value_,&out);
    }
    status arm_load_address(va_arm_resolved_address &out,
                            std::optional<std::uint64_t> base = std::nullopt,
                            std::optional<std::uint64_t> index = std::nullopt) const noexcept {
        return va_arm_load_address(&value_,base ? &*base : nullptr,index ? &*index : nullptr,&out);
    }
    status arm_pauth_info(va_arm_pauth_info &out) const noexcept {
        return va_arm_pauth_query(&value_,&out);
    }
    status arm_sme_info(va_arm_sme_info &out, std::uint16_t svl_bits = 0) const noexcept {
        return va_arm_sme_query(&value_, svl_bits, &out);
    }
    status arm_sme_info_ex(va_arm_sme_info_ex &out, std::uint16_t svl_bits = 0) const noexcept {
        return va_arm_sme_query_ex(&value_, svl_bits, &out);
    }
    status arm_sme_minimum_svl(std::uint16_t &out) const noexcept {
        return va_arm_sme_minimum_svl(&value_,&out);
    }
    status arm_sme_array_form(va_arm_sme_array_form &out) const noexcept {
        return va_arm_sme_array_query(&value_,&out);
    }
    status arm_sme_transfer_form(va_arm_sme_transfer_form &out) const noexcept {
        return va_arm_sme_transfer_query(&value_,&out);
    }
    status arm_sme_tile_form(va_arm_sme_tile_form &out) const noexcept {
        return va_arm_sme_tile_query(&value_,&out);
    }
    status arm_sme_outer_form(va_arm_sme_outer_form &out) const noexcept {
        return va_arm_sme_outer_query(&value_,&out);
    }
    status arm_sme_transition(std::uint8_t incoming, va_arm_sme_change &out) const noexcept {
        return va_arm_sme_transition(&value_, incoming, &out);
    }
    status arm_sve_info(va_arm_sve_info &out, std::uint16_t vl_bits = 0) const noexcept {
        return va_arm_sve_query(&value_, vl_bits, &out);
    }
    status arm_sve_info_ex(va_arm_sve_info_ex &out, std::uint16_t vl_bits = 0) const noexcept {
        return va_arm_sve_query_ex(&value_, vl_bits, &out);
    }
    status arm_sve_fp_form(va_arm_sve_fp_form &out) const noexcept {
        return va_arm_sve_fp_query(&value_,&out);
    }
    status arm_scalar64_info(va_arm_scalar64_info &out,
                             std::optional<std::uint32_t> nzcv = std::nullopt) const noexcept {
        if (nzcv && *nzcv > 15) return VA_RANGE;
        return va_arm_scalar64_query(&value_, nzcv ? static_cast<std::int32_t>(*nzcv)
                                                   : VA_ARM_NZCV_UNKNOWN, &out);
    }
    status arm_atomic_info(va_arm_atomic_info &out) const noexcept {
        return va_arm_atomic_query(&value_, &out);
    }
    status arm_amx_effects(va_arm_amx &out) const noexcept {
        return va_arm_amx_effects(&value_, &out);
    }
    status arm_amx_transfer(std::uint64_t xt_value, va_arm_amx_memory &out) const noexcept {
        return va_arm_amx_transfer(&value_, xt_value, &out);
    }
    status x86_masked_memory_use(std::uint64_t mask, va_x86_use &memory, std::uint8_t &element_bits,
                                 std::uint64_t &active) const noexcept {
        return va_x86_masked_memory_use(&value_, mask, &memory, &element_bits, &active);
    }
    status x86_masked_memory_use(std::uint64_t mask, mvex_memory_context context,
                                 va_x86_use &memory, std::uint8_t &element_bits,
                                 std::uint64_t &active) const noexcept {
        return va_x86_mvex_masked_memory_use(&value_, mask, context.kind_, context.value_,
                                              &memory, &element_bits, &active);
    }
    status x86_bit_string_use(std::uint64_t index, va_x86_use &memory, std::uint8_t &bit) const noexcept {
        return va_x86_bit_string_use(&value_, index, &memory, &bit);
    }
    status x86_usage(va_x86_usage_info &info, std::vector<va_x86_use> &out) const {
        return operand_list(out, [&info](const va_instruction *view, va_x86_use *dst,
                                       std::size_t capacity, std::size_t *needed) {
            return va_x86_usage(view, &info, dst, capacity, needed);
        });
    }
    status x86_usage(va_x86_usage_info &info, std::vector<va_x86_use> &out,
                     std::uint32_t stack_bits) const {
        return operand_list(out, [&info, stack_bits](const va_instruction *view, va_x86_use *dst,
                                                    std::size_t capacity, std::size_t *needed) {
            return va_x86_usage_with_stack(view, stack_bits, &info, dst, capacity, needed);
        });
    }
    status x86_usage_with_repeat(va_x86_usage_info &info, std::vector<va_x86_use> &out,
                                 std::uint64_t count, std::uint32_t stack_bits) const {
        return operand_list(out, [&info, count, stack_bits](const va_instruction *view, va_x86_use *dst,
                                                           std::size_t capacity, std::size_t *needed) {
            return va_x86_usage_with_repeat(view, stack_bits, count, &info, dst, capacity, needed);
        });
    }
    status x86_usage_with_repeat(va_x86_usage_info &info, std::vector<va_x86_use> &out,
                                 std::uint64_t count) const {
        return x86_usage_with_repeat(info, out, count, value_.profile.mode);
    }
    status x86_cpuid(std::vector<va_x86_cpuid_test> &out) const {
        return operand_list(out, va_x86_cpuid);
    }
    status x86_cpuid(va_x86_vendor vendor, std::vector<va_x86_cpuid_test> &out) const {
        return operand_list(out, [vendor](const va_instruction *view, va_x86_cpuid_test *dst,
                                          std::size_t capacity, std::size_t *needed) {
            return va_x86_cpuid_for(view, vendor, dst, capacity, needed);
        });
    }
    // Per-form metadata of this instruction's form, including its 67h
    // modifier, short-branch width and operand shape. Slow compared with
    // decoding. Failure leaves out unchanged.
    status x86_op_info(va_x86_op_info &out) const noexcept {
        va_x86_op_info staged{};
        staged.size = sizeof(staged);
        auto rc = va_x86_op_info_for(&value_, &staged);
        if (rc == VA_OK) out = staged;
        return rc;
    }
    status x86_diagnostics(va_x86_diagnostics &out, std::int32_t cpl = -1) const noexcept {
        return va_x86_diagnose(&value_, cpl, &out);
    }
    status x86_diagnostics(va_x86_diagnostics &out, std::int32_t cpl,
                           va_x86_privilege_state state) const noexcept {
        return va_x86_diagnose_with(&value_, cpl, state, &out);
    }
    status x86_legacy38_implicit(va_x86_legacy38_info &out) const noexcept {
        return va_x86_legacy38_implicit(&value_,&out);
    }
    status x86_padlock_info(va_x86_padlock_info &out,
                            va_x86_padlock_model model = VA_PADLOCK_UNION) const noexcept {
        return va_x86_padlock_query_for(&value_,model,&out);
    }
    status x86_d3now_info(va_x86_d3now_info &out) const noexcept {
        return va_x86_d3now_query(&value_, &out);
    }
    status x86_string_info(va_x86_string_info &out, std::uint64_t count,
                           std::uint32_t rflags = 0) const noexcept {
        return va_x86_string_query(&value_, count, rflags, &out);
    }
    status x86_details(va_x86_detail &out, std::uint32_t cpu = VA_ARCHITECTURAL,
                       std::int32_t cl = -1) const noexcept {
        return va_x86_details(&value_, cpu, cl, &out);
    }
    status x86_observe(va_x86_observation &out, std::uint32_t cpu,
                       std::int32_t cl = -1, const std::uint32_t *prior = nullptr,
                       const std::uint64_t *product = nullptr) const noexcept {
        return va_x86_observe(&value_, cpu, cl, prior, product, &out);
    }
    status x86_observe_result(va_x86_result_observation &out, std::uint32_t cpu,
                              const std::uint64_t *result = nullptr, std::int32_t cl = -1,
                              const std::uint32_t *prior = nullptr,
                              const std::uint64_t *product = nullptr) const noexcept {
        return va_x86_observe_result(&value_,cpu,cl,prior,product,result,&out);
    }
    status x86_observe_operand(va_x86_operand_observation &out, std::uint32_t cpu,
                               const std::uint64_t *operand = nullptr,
                               const std::uint32_t *prior = nullptr, std::int32_t cl = -1,
                               const std::uint64_t *product = nullptr,
                               const std::uint64_t *result = nullptr) const noexcept {
        return va_x86_observe_operand(&value_,cpu,cl,prior,product,result,operand,&out);
    }
    status x86_double_shift_overflow(std::uint32_t cpu, std::uint64_t destination,
                                     std::uint64_t source, std::uint8_t &out) const noexcept {
        return va_x86_double_shift_overflow(&value_,cpu,destination,source,&out);
    }
    status x86_double_shift_overflow_cl(std::uint32_t cpu, std::uint64_t destination,
                                        std::uint64_t source, std::uint8_t cl, std::uint8_t &out) const noexcept {
        return va_x86_double_shift_overflow_cl(&value_,cpu,destination,source,cl,&out);
    }
    status format(std::uint8_t *out, std::size_t capacity, std::size_t &needed,
                  va_syntax syntax = VA_DEFAULT) const noexcept {
        return va_format(&value_, syntax, out, capacity, &needed);
    }
    status format(std::string &text, va_syntax syntax = VA_DEFAULT) const {
        std::size_t n = 0;
        auto code = format(nullptr, 0, n, syntax);
        if (code != VA_CAPACITY && code != VA_OK) return code;
        text.resize(n);
        return format(reinterpret_cast<std::uint8_t *>(text.data()), n, n, syntax);
    }
    // x86 listing with explicit options. See x86::format_options.
    status format_with(std::uint8_t *out, std::size_t capacity, std::size_t &needed,
                       const va_x86_format_options &options) const noexcept {
        return va_format_with(&value_, &options, out, capacity, &needed);
    }
    status format_with(std::string &text, const va_x86_format_options &options) const {
        std::size_t n = 0;
        auto code = format_with(nullptr, 0, n, options);
        if (code != VA_CAPACITY && code != VA_OK) return code;
        std::string staged(n, '\0');
        code = format_with(reinterpret_cast<std::uint8_t *>(staged.data()), n, n, options);
        if (code == VA_OK) text = std::move(staged);
        return code;
    }
    status render(formatted &out, const format_options &options = {}) const {
        return render_impl(out, options, nullptr);
    }
    // x86 spans with explicit listing options, as x86::render_with. The
    // names and VA_TEXT_ONLY come from options. See x86::format_options.
    status render_with(formatted &out, const va_x86_format_options &x86,
                       const format_options &options = {}) const {
        return render_impl(out, options, &x86);
    }
    // Copy the original bytes at their original IP, as Rust Decoded::replay.
    // Without source bytes or at another IP this returns VA_CONTEXT. The
    // span stays the decoded one after edit(). Use encode for edited fields.
    status replay(std::uint64_t ip, bytes &out) const {
        if (!value_.len || !value_.bytes || ip != value_.origin.ip) return VA_CONTEXT;
        out.assign(value_.bytes, value_.bytes + value_.len);
        return VA_OK;
    }
    status encode(std::uint64_t ip, std::uint8_t *out,
                  std::size_t capacity, std::size_t &needed) const noexcept {
        return va_encode(&value_, ip, out, capacity, &needed);
    }
    status encode(std::uint64_t ip, bytes &out) const {
        std::size_t n = 0;
        auto code = encode(ip, nullptr, 0, n);
        if (code != VA_CAPACITY && code != VA_OK) return code;
        out.resize(n);
        return encode(ip, out.data(), n, n);
    }
};

// A snapshot of one probe. Only the first evidence_len bytes are significant.
inline status instruction::render_impl(formatted &out, const format_options &options,
                                       const va_x86_format_options *x86) const {
    std::vector<va_address_name> names;
    names.reserve(options.names.size());
    for (const auto &entry:options.names) {
        const auto &name = entry.second.name;
        names.push_back({entry.first,entry.second.addend,
                        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()}});
    }
    va_format_options opts{sizeof(va_format_options), static_cast<std::uint32_t>(options.syntax),
                           static_cast<std::uint32_t>(options.radix),
                           options.flags,names.data(),names.size()};
    auto run = [&](std::uint8_t *text, std::size_t cap, va_token *tokens, std::size_t room,
                   va_render_counts &counts) {
        return x86 ? va_render_with(&value_,&opts,x86,text,cap,tokens,room,&counts)
                   : va_render(&value_,&opts,text,cap,tokens,room,&counts);
    };
    va_render_counts counts{};
    auto rc = run(nullptr,0,nullptr,0,counts);
    if (rc != VA_OK && rc != VA_CAPACITY) return rc;
    formatted staged;
    staged.text.resize(counts.bytes);
    staged.tokens.resize(counts.tokens);
    rc = run(reinterpret_cast<std::uint8_t *>(staged.text.data()),staged.text.size(),
             staged.tokens.data(),staged.tokens.size(),counts);
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
struct diagnostic {
    va_cursor at{};
    status result{};
    std::size_t needed{}, evidence_len{};
    std::array<std::uint8_t,15> evidence{};
};

class decoder {
    profile profile_;
    std::shared_ptr<bytes> input_;
    va_cursor cursor_{};
    std::uint64_t base_{};
    std::size_t needed_{};
    status valid_, last_;
    bool final_;
    std::size_t slots(std::size_t limit) const noexcept {
        const auto n = input_->size() - cursor_.position;
        if (valid_ != VA_OK || !limit) return 0;
        if (!n) return 1;
        return n < limit ? n : limit;
    }
public:
    decoder(profile p, bytes input, std::uint64_t ip = 0, bool final_input = true)
        : profile_(p), input_(std::make_shared<bytes>(std::move(input))),
          valid_(check_profile(p)), last_(valid_), final_(final_input) {
        cursor_.ip = base_ = ip;
    }
    va_cursor cursor() const noexcept { return cursor_; }
    status profile_status() const noexcept { return valid_; }
    status last_status() const noexcept { return last_; }
    bool final_input() const noexcept { return final_; }
    // Minimum additional bytes after VA_MORE, zero after other statuses.
    std::size_t needed() const noexcept { return needed_; }
    // Append only the new bytes. Keep the whole buffer for checked seek.
    // Previously returned instructions and decoder copies retain their input.
    status feed(const bytes &more, bool final_input = false) {
        if (valid_ != VA_OK) return last_ = valid_;
        if (final_) return last_ = VA_CONTEXT;
        if (more.size() > input_->max_size() - input_->size()) {
            needed_ = 0;
            return last_ = VA_OVERFLOW;
        }
        if (!more.empty()) {
            if (input_.use_count() == 1) {
                input_->insert(input_->end(), more.begin(), more.end());
            } else {
                auto joined = std::make_shared<bytes>();
                joined->reserve(input_->size() + more.size());
                joined->insert(joined->end(), input_->begin(), input_->end());
                joined->insert(joined->end(), more.begin(), more.end());
                input_ = std::move(joined);
            }
        }
        final_ = final_input;
        needed_ = 0;
        return last_ = VA_OK;
    }
    std::size_t position() const noexcept { return cursor_.position; }
    std::uint64_t ip() const noexcept { return cursor_.ip; }
    status seek(std::size_t position, std::size_t *offset = nullptr) noexcept {
        std::size_t at{};
        last_ = va_seek(profile_,input_->data(),input_->size(),final_,base_,position,&cursor_,&at,&needed_);
        if (offset) *offset = at;
        return last_;
    }
    // Probe the next read without changing the last status or consuming input.
    diagnostic diagnose() const noexcept {
        diagnostic d{};
        d.at = cursor_;
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        d.result = va_diagnose(profile_,ptr,n,final_,&cursor_,&d.evidence_len,&d.needed);
        if (d.evidence_len) std::copy_n(ptr,d.evidence_len,d.evidence.begin());
        return d;
    }
    status next(instruction &result) noexcept {
        va_instruction view{};
        view.size = sizeof(view);
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        last_ = va_step(profile_, ptr, n, final_, &cursor_, &view, &needed_);
        if (last_ == VA_OK) {
            result.owner_ = input_;
            result.value_ = view;
        }
        return last_;
    }
    // Both operations keep a successfully decoded prefix on errors.
    // Allocate before advancing so allocation failure cannot skip records.
    status batch(std::vector<instruction> &out, std::size_t limit = 64) {
        const auto cap = slots(limit);
        std::vector<va_instruction> native(cap);
        std::vector<instruction> staged(cap);
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        std::size_t written = 0;
        last_ = va_batch(profile_, ptr, n, final_, &cursor_, native.data(), sizeof(va_instruction),
                         cap, &written, &needed_);
        for (std::size_t k=0; k<written; ++k) {
            staged[k].owner_ = input_;
            staged[k].value_ = native[k];
        }
        staged.resize(written);
        out.swap(staged);
        return last_;
    }
private:
    template<class Row, class Read>
    status scan_into(std::vector<Row> &out, std::size_t limit, Read read) {
        const auto cap = slots(limit);
        out.resize(cap);
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        std::size_t written = 0;
        last_ = read(profile_, ptr, n, final_, &cursor_, out.data(), sizeof(Row),
                     cap, &written, &needed_);
        out.resize(written);
        return last_;
    }
public:
    status scan(std::vector<summary> &out, std::size_t limit = 256) {
        return scan_into(out, limit, va_scan);
    }
    // Physical byte spans only. No output row retains the source buffer.
    status scan_x86_fields(std::vector<x86_field_summary> &out, std::size_t limit = 256) {
        // The native reader still validates the profile at capacity zero.
        return scan_into(out, profile_.target == VA_X86 ? limit : 0, va_x86_scan_fields);
    }
    // Instruction lengths only, from va_x86_scan_lengths. Requires x86.
    status scan_x86_lengths(std::vector<std::uint8_t> &out, std::size_t limit = 1024) {
        // The native reader still validates the profile at capacity zero.
        const auto cap = profile_.target == VA_X86 ? slots(limit) : 0;
        out.resize(cap);
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        std::size_t written = 0;
        last_ = va_x86_scan_lengths(profile_, ptr, n, final_, &cursor_, out.data(), cap,
                                    &written, &needed_);
        out.resize(written);
        return last_;
    }
    // Packed records with every explicit operand. No record retains the input.
    status decode_x86(std::vector<x86_inst> &out, std::size_t limit = 256) {
        return scan_into(out, profile_.target == VA_X86 ? limit : 0, va_x86_decode);
    }
    // Owned Arm records (A64, A32, T32 and Thumb-16). No record retains the input.
    status decode_arm(std::vector<arm_inst> &out, std::size_t limit = 256) {
        return scan_into(out, profile_.target == VA_ARM ? limit : 0, va_arm_decode);
    }
    // Owned 32-byte CIL records. No record retains the input.
    status decode_cil(std::vector<cil_inst> &out, std::size_t limit = 256) {
        return scan_into(out, profile_.target == VA_CIL ? limit : 0, va_cil_decode);
    }
    class iterator {
        decoder *source_;
        instruction current_;
    public:
        using iterator_category = std::input_iterator_tag;
        using value_type = instruction;
        using difference_type = std::ptrdiff_t;
        using pointer = const instruction *;
        using reference = const instruction &;
        explicit iterator(decoder *source=nullptr) : source_(source) { if (source_) ++*this; }
        reference operator*() const { return current_; }
        pointer operator->() const { return &current_; }
        iterator &operator++() {
            if (source_->next(current_) != VA_OK) source_ = nullptr;
            return *this;
        }
        iterator operator++(int) { auto prev = *this; ++*this; return prev; }
        bool operator==(const iterator &rhs) const {
            return source_ == rhs.source_ && (!source_ ||
                current_.view().origin.position == rhs.current_.view().origin.position);
        }
        bool operator!=(const iterator &rhs) const { return !(*this == rhs); }
    };
    iterator begin() { return iterator(this); }
    iterator end() { return iterator(); }
};

struct item {
    va_item_kind kind = VA_INSTRUCTION;
    instruction insn;
    bytes payload;
    std::uint32_t label = 0, operand_index = 0, alignment = 0;
    std::uint8_t fill = 0;
    static item emit(instruction i) { item x; x.insn = std::move(i); return x; }
    static item reference(instruction i, std::uint32_t op, std::uint32_t label) {
        auto x = emit(std::move(i));
        x.kind = VA_REFERENCE; x.label = label; x.operand_index = op; return x;
    }
    static item bind(std::uint32_t label) {
        item x; x.kind = VA_BIND; x.label = label; return x;
    }
    static item data(bytes b) {
        item x; x.kind = VA_DATA; x.payload = std::move(b); return x;
    }
    static item align(std::uint32_t alignment, std::uint8_t fill = 0) {
        item x; x.kind = VA_ALIGN; x.alignment = alignment; x.fill = fill; return x;
    }
};
struct block { std::uint64_t base; std::vector<item> items; };
struct result {
    bytes output;
    std::vector<mapping> map;
    va_result details{};
    std::vector<va_record> records;
};
inline status a64_veneer_info(const instruction &branch, std::uint64_t ip,
                              std::uint32_t expansion, va_a64_veneer &out) noexcept {
    return va_a64_veneer_info(&branch.view(), ip, expansion, &out);
}
// Translate a boundary of a linear source block through a layout's mappings.
inline status map_offset(const result &layout, std::size_t block, std::uint64_t old_base,
                         std::uint64_t new_base, std::uint64_t offset, std::uint64_t &out) noexcept {
    return va_map_offset(layout.map.data(), layout.map.size(), block, old_base, new_base,
                         offset, &out);
}
// The same for one relocated source stream decoded at ip, including IP wrap.
inline status stream_map_offset(const result &layout, profile p, const bytes &source,
                                std::uint64_t ip, std::uint64_t base, std::size_t block,
                                std::uint64_t offset, std::uint64_t &out) noexcept {
    return va_stream_map_offset(p, source.data(), source.size(), ip, base, layout.map.data(),
                                layout.map.size(), block, offset, &out);
}
struct page_pair {
    static constexpr va_page_pair label(std::size_t statement, std::uint32_t id,
                                        std::int64_t addend=0) noexcept {
        return {statement, VA_PAGE_LABEL, id, 0, addend};
    }
    static constexpr va_page_pair absolute(std::size_t statement, std::uint64_t address,
                                           std::int64_t addend=0) noexcept {
        return {statement, VA_PAGE_ABSOLUTE, 0, address, addend};
    }
    static constexpr va_page_pair source(std::size_t statement, std::uint64_t ip,
                                         std::int64_t addend=0) noexcept {
        return {statement, VA_PAGE_SOURCE, 0, ip, addend};
    }
};
namespace detail {
inline va_item native_item(const item &s) noexcept {
    return {static_cast<std::uint32_t>(s.kind), s.label, s.operand_index, s.alignment,
            s.fill, &s.insn.view(), s.payload.data(), s.payload.size()};
}
template<class Layout, class... Extra>
inline status assemble_impl(const std::vector<block> &blocks, result &out,
                            va_branch_policy policy, const std::vector<va_symbol> &symbols,
                            Layout layout, Extra... extra) {
    std::vector<std::vector<va_item>> storage(blocks.size());
    std::vector<va_block> native;
    std::size_t count = 0;
    for (const auto &b : blocks) {
        auto &items = storage[native.size()];
        for (const auto &s : b.items) {
            items.push_back(native_item(s));
        }
        native.push_back({b.base, items.data(), items.size()});
        count += items.size();
    }
    result staged;
    staged.map.resize(count);
    va_layout_options opts{};
    opts.size = sizeof(opts);
    opts.branches = policy;
    opts.symbols = symbols.data();
    opts.symbol_count = symbols.size();
    auto run = [&] {
        opts.records = staged.records.data();
        opts.record_capacity = staged.records.size();
        return layout(native.data(), native.size(), staged.map.data(), count,
            staged.output.data(), staged.output.size(), &staged.details, &opts, extra...);
    };
    auto rc = run();
    if (rc == VA_CAPACITY) {
        staged.output.resize(staged.details.size);
        staged.records.resize(opts.record_count);
        rc = run();
    }
    if (rc == VA_OK) out = std::move(staged);
    else out.details = staged.details;
    return rc;
}
} // namespace detail
inline status assemble(const std::vector<block> &blocks, result &out,
                       va_branch_policy policy=VA_WIDEN, const std::vector<va_symbol> &symbols={}) {
    return detail::assemble_impl(blocks, out, policy, symbols, va_layout_ex);
}
inline status assemble_with_pairs(const std::vector<block> &blocks, result &out,
                                  const std::vector<va_page_pair> &pairs,
                                  va_branch_policy policy=VA_WIDEN,
                                  const std::vector<va_symbol> &symbols={}) {
    return detail::assemble_impl(blocks, out, policy, symbols, va_layout_pairs,
                                 pairs.data(), pairs.size());
}
// A byte stream to relocate: decode data from ip and place it at base.
struct code_block {
    varcha::profile profile{};
    bytes data;
    std::uint64_t ip = 0, base = 0;
};
// Decode every stream and lay it out in one call, as Rust relocate_owned.
// Page pairs count decoded instructions across all streams.
inline status relocate(const std::vector<code_block> &streams, result &out,
                       va_branch_policy policy=VA_WIDEN,
                       const std::vector<va_symbol> &symbols={},
                       const std::vector<va_page_pair> &pairs={}) {
    std::vector<va_code_block> native;
    native.reserve(streams.size());
    for (const auto &s : streams)
        native.push_back({s.profile, s.data.data(), s.data.size(), s.ip, s.base});
    result staged;
    va_layout_options opts{};
    opts.size = sizeof(opts);
    opts.branches = policy;
    opts.symbols = symbols.data();
    opts.symbol_count = symbols.size();
    status rc = VA_OK;
    // The mapping count is the instruction count, known after decoding.
    for (int attempt = 0; attempt < 3; ++attempt) {
        opts.records = staged.records.data();
        opts.record_capacity = staged.records.size();
        rc = va_relocate(native.data(), native.size(), staged.map.data(), staged.map.size(),
                         staged.output.data(), staged.output.size(), &staged.details, &opts,
                         pairs.data(), pairs.size());
        if (rc == VA_SCRATCH && staged.details.mappings > staged.map.size()) {
            staged.map.resize(staged.details.mappings);
        } else if (rc == VA_CAPACITY) {
            staged.output.resize(staged.details.size);
            staged.records.resize(opts.record_count);
        } else {
            break;
        }
    }
    if (rc == VA_OK) out = std::move(staged);
    else out.details = staged.details;
    return rc;
}
namespace detail {
class block_builder {
protected:
    profile profile_;
    status valid_ = VA_PROFILE;
    std::vector<item> items_;
    explicit block_builder(profile p) noexcept : profile_(p) {}
    block_builder(const block_builder &) = default;
    block_builder(block_builder &&) noexcept = default;
    block_builder &operator=(const block_builder &) = default;
    block_builder &operator=(block_builder &&) noexcept = default;
    ~block_builder() = default;
private:
    status detach(item s) {
        if (valid_ != VA_OK) return valid_;
        // Check the profile before reconstruction. Check a reference slot
        // against the final operands, as the Rust builders do.
        const auto &p = s.insn.view().profile;
        if (p.reserved || p.target != profile_.target || p.mode != profile_.mode ||
            p.options != profile_.options || p.extensions != profile_.extensions ||
            p.extensions_1 != profile_.extensions_1 ||
            p.extensions_2 != profile_.extensions_2) return VA_PROFILE;
        auto rc = s.insn.exact(s.insn);
        return rc == VA_OK ? append(std::move(s)) : rc;
    }
public:
    status profile_status() const noexcept { return valid_; }
    std::size_t size() const noexcept { return items_.size(); }
    status bind(std::uint32_t label) { return append(item::bind(label)); }
    status align(std::uint32_t alignment, std::uint8_t fill = 0) {
        return append(item::align(alignment, fill));
    }
    // append and reference retain decoded spans for relocation.
    status append(item statement) {
        if (valid_ != VA_OK) return valid_;
        auto native = native_item(statement);
        auto rc = va_check_item(profile_, &native);
        if (rc == VA_OK) items_.push_back(std::move(statement));
        return rc;
    }
    status reference(instruction i, std::uint32_t operand_index, std::uint32_t label) {
        return append(item::reference(std::move(i), operand_index, label));
    }
    status exact(const instruction &i) { return detach(item::emit(i)); }
    status reference_exact(const instruction &i, std::uint32_t operand_index, std::uint32_t label) {
        return detach(item::reference(i, operand_index, label));
    }
    status snapshot(std::uint64_t base, block &out) const {
        if (valid_ != VA_OK) return valid_;
        out = {base, items_};
        return VA_OK;
    }
    status assemble(std::uint64_t base, result &out, va_branch_policy policy = VA_WIDEN,
                    const std::vector<va_symbol> &symbols = {}) const {
        if (valid_ != VA_OK) return valid_;
        return varcha::assemble({{base, items_}}, out, policy, symbols);
    }
};
} // namespace detail
namespace arm {
inline status header(const arm_inst &inst, arm_header &out) noexcept {
    return va_arm_inst_header(&inst, &out);
}
// Returns the number of explicit operands written, up to five.
inline std::size_t operands(const arm_inst &inst, std::array<operand, 5> &out) noexcept {
    std::size_t count = 0;
    if (va_arm_inst_operands(&inst, out.data(), out.size(), &count) != VA_OK) return 0;
    return count;
}
// Static text owned by the loaded library. Empty on failure.
inline std::string_view mnemonic(const arm_inst &inst) noexcept {
    va_name name{};
    if (va_arm_inst_mnemonic(&inst, &name) != VA_OK) return {};
    return std::string_view(reinterpret_cast<const char *>(name.data), name.len);
}
// Expand into the general record with effects. The result borrows source.
inline status expand(const profile &p, const arm_inst &inst, va_instruction &out,
                     const std::uint8_t *source = nullptr, std::size_t len = 0) noexcept {
    out.size = sizeof(out);
    return va_arm_inst_expand(p, &inst, source, len, nullptr, &out);
}
// Format the record without expanding it. The text matches the listing
// of the record that expand gives under the same profile.
// Pack the current fields of a general Arm record. Effects are rebuilt on expand.
inline status pack(const instruction &view, arm_inst &out) noexcept {
    return va_arm_inst_pack(&view.view(), &out);
}
inline status format(const profile &p, const arm_inst &inst, std::string &text) {
    std::size_t n = 0;
    auto code = va_arm_inst_format(p, &inst, nullptr, 0, &n);
    if (code != VA_CAPACITY && code != VA_OK) return code;
    std::string staged(n, '\0');
    code = va_arm_inst_format(p, &inst, reinterpret_cast<std::uint8_t *>(staged.data()), n, &n);
    if (code == VA_OK) text = std::move(staged);
    return code;
}
namespace detail {
inline constexpr operand value(std::uint8_t kind, std::uint64_t number) noexcept {
    operand op{};
    op.kind = kind;
    op.value = number;
    return op;
}
inline status select_args(profile p, std::string_view mnemonic, const operand *args,
                          std::size_t count, instruction &out, std::int32_t condition,
                          std::uint64_t ip) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_arm_select(p, ip, name, condition, args, count, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
} // namespace detail

// Register 31 names ZR. An out-of-range index produces an invalid operand
// which the selector rejects without changing its destination.
inline constexpr operand w(std::uint64_t index) noexcept {
    return index <= 31 ? detail::value(VA_REG, index) : operand{};
}
inline constexpr operand x(std::uint64_t index) noexcept {
    return index <= 31 ? detail::value(VA_REG, 32 + index) : operand{};
}
inline constexpr operand sp() noexcept { return detail::value(VA_REG, 64); }
inline constexpr operand wsp() noexcept { return detail::value(VA_REG, 65); }
inline constexpr operand immediate(std::uint64_t n) noexcept { return detail::value(VA_IMM, n); }
inline constexpr operand signed_immediate(std::int64_t n) noexcept {
    return detail::value(VA_SIGNED, static_cast<std::uint64_t>(n));
}
inline constexpr operand target(std::uint64_t address) noexcept { return detail::value(VA_TARGET, address); }

// Width counts bits per memory element. Use zero for a prefetch hint.
inline constexpr operand mem(operand base, std::uint64_t width, std::int64_t displacement = 0) noexcept {
    if (base.kind != VA_REG || base.value < 32 || base.value == 63 ||
        base.value > 64 || width > 0xffff) return {};
    operand op{};
    op.kind = VA_MEM;
    op.base = static_cast<std::uint16_t>(base.value);
    op.width = static_cast<std::uint16_t>(width);
    op.displacement = displacement;
    return op;
}
inline constexpr operand indexed(operand base, std::uint64_t width, operand index,
                                 std::uint64_t scale = 1) noexcept {
    if (index.kind != VA_REG || index.value > 63 || !scale || scale > 0xff) return {};
    auto op = mem(base, width);
    if (op.kind == VA_NONE) return {};
    op.index = static_cast<std::uint16_t>(index.value);
    op.scale = static_cast<std::uint8_t>(scale);
    return op;
}

inline status select(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                     instruction &out, std::int32_t condition = -1, std::uint64_t ip = 0) noexcept {
    return detail::select_args(p, mnemonic, args.begin(), args.size(), out, condition, ip);
}

// Explicit transfer addressing for select_with. plain() behaves like select.
inline constexpr va_arm_addressing plain() noexcept { return {VA_ARM_ADDRESS_PLAIN, 0, 0, 0}; }
inline constexpr va_arm_addressing pre_index() noexcept { return {VA_ARM_ADDRESS_PRE_INDEX, 0, 0, 0}; }
inline constexpr va_arm_addressing post_index() noexcept { return {VA_ARM_ADDRESS_POST_INDEX, 0, 0, 0}; }
inline constexpr va_arm_addressing index(va_arm_index_extend extend, bool shifted) noexcept {
    return {VA_ARM_ADDRESS_INDEX, static_cast<std::uint8_t>(extend), shifted, 0};
}
inline status select_with(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                          va_arm_addressing addressing, instruction &out,
                          std::int32_t condition = -1, std::uint64_t ip = 0) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_arm_select_with(p, ip, name, condition, args.begin(), args.size(), addressing,
                                 &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}

// Element arrangements for select_arranged. Start with elements or uniform
// and add constraints, as the Rust Arrangement builder does.
using arrangement = va_arm_arrangement;
inline constexpr arrangement elements(std::uint16_t a, std::uint16_t b = 0, std::uint16_t c = 0,
                                      std::uint16_t d = 0, std::uint16_t e = 0) noexcept {
    arrangement out{};
    out.element_bits[0] = a;
    out.element_bits[1] = b;
    out.element_bits[2] = c;
    out.element_bits[3] = d;
    out.element_bits[4] = e;
    return out;
}
inline constexpr arrangement uniform(std::uint16_t bits) noexcept {
    arrangement out{};
    out.element_bits[0] = bits;
    out.uniform = 1;
    return out;
}
inline constexpr arrangement with_predicate(arrangement a, va_arm_sve_policy policy) noexcept {
    a.require |= VA_ARM_ARRANGE_PREDICATE;
    a.predicate = static_cast<std::uint8_t>(policy);
    return a;
}
inline constexpr arrangement with_shift(arrangement a, std::uint8_t bits) noexcept {
    a.require |= VA_ARM_ARRANGE_SHIFT;
    a.shift = bits;
    return a;
}
inline constexpr arrangement with_registers(arrangement a, const std::array<std::uint8_t,5> &registers,
                                            const std::array<std::uint8_t,5> &stride) noexcept {
    a.require |= VA_ARM_ARRANGE_REGISTERS;
    for (std::size_t n = 0; n < 5; ++n) {
        a.registers[n] = registers[n];
        a.stride[n] = stride[n];
    }
    return a;
}
inline constexpr arrangement with_group(arrangement a, std::uint8_t vgx, std::uint8_t slices) noexcept {
    a.require |= VA_ARM_ARRANGE_GROUP;
    a.vgx = vgx;
    a.slices = slices;
    return a;
}
inline constexpr arrangement with_za(arrangement a, std::uint16_t bits) noexcept {
    a.require |= VA_ARM_ARRANGE_ZA;
    a.za_bits = bits;
    return a;
}
inline constexpr arrangement with_orientation(arrangement a, va_arm_sme_orientation o) noexcept {
    a.require |= VA_ARM_ARRANGE_ORIENTATION;
    a.orientation = static_cast<std::uint8_t>(o);
    return a;
}
inline constexpr arrangement with_extend(arrangement a, va_arm_sve_extend extend,
                                         std::uint8_t address_bits) noexcept {
    a.require |= VA_ARM_ARRANGE_EXTEND;
    a.extend = static_cast<std::uint8_t>(extend);
    a.address_bits = address_bits;
    return a;
}
// Select an SVE or SME form by name, operands and element arrangement.
inline status select_arranged(profile p, std::string_view mnemonic,
                              std::initializer_list<operand> args, const arrangement &shape,
                              instruction &out, std::uint64_t ip = 0) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_arm_select_arranged(p, ip, name, args.begin(), args.size(), &shape,
                                     &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
namespace detail {
inline status scalable_forms(const va_name *name, std::vector<std::uint32_t> &out) {
    std::size_t n{};
    auto rc = va_arm_scalable_forms(name, nullptr, 0, &n);
    if (rc != VA_OK && rc != VA_CAPACITY) return rc;
    std::vector<std::uint32_t> staged(n);
    rc = va_arm_scalable_forms(name, staged.data(), staged.size(), &n);
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
} // namespace detail
// Every SVE and SME form ID, sorted by name and then ID.
inline status scalable_forms(std::vector<std::uint32_t> &out) {
    return detail::scalable_forms(nullptr, out);
}
// The scalable form IDs with a case-insensitive canonical name.
inline status scalable_forms(std::string_view mnemonic, std::vector<std::uint32_t> &out) {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    return detail::scalable_forms(&name, out);
}

class assembler : public varcha::detail::block_builder {
public:
    explicit assembler(profile p) noexcept : block_builder(p) {
        valid_ = check_profile(p);
        if (valid_ == VA_OK && p.target != VA_ARM) valid_ = VA_PROFILE;
    }
    // Append an A32 or wide T32 relative branch targeting label.
    status branch32(std::uint32_t code, std::uint32_t label, std::uint8_t condition = 14) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        const operand arg = target(4);
        auto rc = va_arm_branch32_make(profile_, {}, code, condition, &arg, 1, &i.edit());
        return rc == VA_OK ? reference(std::move(i), 0, label) : rc;
    }
    // Append a two-byte Thumb instruction with args.
    status thumb16(std::uint32_t code, std::initializer_list<operand> args = {}) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = va_arm_thumb16_make(profile_, {}, code, 14, args.begin(), args.size(), &i.edit());
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    // Append a two-byte Thumb PC-relative instruction targeting label.
    // Supplies a placeholder target after leading_args (B, Cbz, Cbnz, Adr, LdrLiteral).
    status thumb16_branch(std::uint32_t code, std::initializer_list<operand> leading_args,
                          std::uint32_t label) {
        if (valid_ != VA_OK) return valid_;
        std::array<operand, std::size(va_instruction{}.operands)> args{};
        if (leading_args.size() >= args.size()) return VA_OPERAND;
        std::copy(leading_args.begin(), leading_args.end(), args.begin());
        if (code == 0x4800u) {
            operand mem{};
            mem.kind = VA_MEM;
            mem.base = 15;
            mem.width = 32;
            mem.has_target = 1;
            mem.value = 4;
            args[leading_args.size()] = mem;
        } else {
            args[leading_args.size()] = target(4);
        }
        instruction i;
        auto rc = va_arm_thumb16_make(profile_, {}, code, 14, args.data(),
                                      leading_args.size() + 1, &i.edit());
        return rc == VA_OK ? reference(std::move(i),
                                       static_cast<std::uint32_t>(leading_args.size()), label)
                           : rc;
    }
    // Append A32 ADR (mode 32, !wide) or Thumb ADR/ADR.W (mode 16) targeting label.
    status adr32(bool wide, std::uint8_t rd, std::uint32_t label, std::uint8_t condition = 14) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        status rc = VA_PROFILE;
        if (profile_.mode == 32 && !wide) {
            rc = va_arm_adr32(profile_, {}, condition, rd, 8, &i.edit());
        } else if (profile_.mode == 16 && !wide) {
            const operand args[2] = {detail::value(VA_REG, rd), target(4)};
            rc = va_arm_thumb16_make(profile_, {}, 0xa000u, condition, args, 2, &i.edit());
        } else if (profile_.mode == 16 && wide) {
            if (condition != 14) return VA_OPERAND;
            const operand args[2] = {detail::value(VA_REG, rd), target(4)};
            rc = va_arm_thumb_imm_make(profile_, {}, 0xf20f0000u, args, 2, &i.edit());
        }
        return rc == VA_OK ? reference(std::move(i), 1, label) : rc;
    }
    // A transfer with explicit pre-index, post-index or extended index addressing.
    status emit_with(std::string_view mnemonic, va_arm_addressing addressing,
                     std::initializer_list<operand> args, std::uint64_t ip = 0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select_with(profile_, mnemonic, args, addressing, i, -1, ip);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    // An SVE or SME form selected by name and element arrangement.
    status emit_arranged(std::string_view mnemonic, const arrangement &shape,
                         std::initializer_list<operand> args, std::uint64_t ip = 0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select_arranged(profile_, mnemonic, args, shape, i, ip);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    // Load a PC-relative literal at a label: LDR to a W, X or SIMD&FP
    // register, LDRSW to an X register, or PRFM with an immediate hint.
    // Layout checks word alignment. Beyond 1 MiB it expands a load into a
    // general register under VA_DIRECT, VA_INDIRECT and the A64 veneer
    // policies, and a SIMD&FP load or PRFM under a veneer policy.
    status literal(std::string_view mnemonic, const operand &rt, std::uint32_t label) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, {rt, target(0)}, i);
        if (rc != VA_OK) return rc;
        const auto &ops = i.view().operands;
        for (std::uint32_t n = 0; n < std::size(ops); ++n) {
            if (ops[n].kind == VA_TARGET || (ops[n].kind == VA_MEM && ops[n].has_target))
                return reference(std::move(i), n, label);
        }
        return VA_OPERAND;
    }
    status emit(std::string_view mnemonic, std::initializer_list<operand> args = {},
                std::int32_t condition = -1, std::uint64_t ip = 0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, args, i, condition, ip);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    // Supply operands before the target in leading. Select at zero with a
    // placeholder address. Resolve the real target through va_layout_ex.
    status branch(std::string_view mnemonic, std::uint32_t label,
                  std::initializer_list<operand> leading = {}, std::int32_t condition = -1) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        std::array<operand, std::size(va_instruction{}.operands)> args{};
        if (leading.size() >= args.size()) return VA_OPERAND;
        std::copy(leading.begin(), leading.end(), args.begin());
        args[leading.size()] = target(0);
        auto rc = detail::select_args(profile_, mnemonic, args.data(), leading.size()+1,
                                      i, condition, 0);
        if (rc != VA_OK) return rc;
        const auto &ops = i.view().operands;
        auto count = std::size(ops);
        while (count && ops[count-1].kind == VA_NONE) --count;
        if (!count) return VA_OPERAND;
        return reference(std::move(i), static_cast<std::uint32_t>(count-1), label);
    }
};
} // namespace arm

inline status arm_z(std::uint8_t index, operand &out) noexcept {
    return va_arm_sve_register(index,0,&out);
}
inline status arm_p(std::uint8_t index, operand &out) noexcept {
    return va_arm_sve_register(index,1,&out);
}
// The tile number of a ZA tile register ID.
inline status arm_sme_tile_index(std::uint16_t id, std::uint8_t &index) noexcept {
    return va_arm_sme_tile_index(id,&index);
}
inline status arm_hint_at(std::uint8_t selector, va_arm_hint &out) noexcept {
    return va_arm_hint_at(selector,&out);
}
// xt is an X register number, 31 for XZR. SET and CLR take no register.
inline status arm_amx_make(profile p, va_arm_amx_op op, std::optional<std::uint8_t> xt,
                           instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_amx_make(p,ip,op,xt ? static_cast<std::int32_t>(*xt) : -1,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_hint_make(profile p, std::uint8_t selector, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_hint_make(p,ip,selector,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mte_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_mte_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mte_select(va_arm_mte_operation operation, va_arm_mte_address address,
                             va_arm_mte_form &out) noexcept {
    return va_arm_mte_select(operation,address,&out);
}
inline status arm_mte_from_code(std::uint32_t code, va_arm_mte_form &out) noexcept {
    return va_arm_mte_from_code(code,&out);
}
inline status arm_mte_memory(std::uint32_t code, std::uint16_t base, std::int64_t displacement,
                             operand &out) noexcept {
    return va_arm_mte_memory(code,base,displacement,&out);
}
inline status arm_mte_make(profile p, std::uint32_t code,
                           std::initializer_list<operand> args, instruction &out,
                           std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_mte_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
using arm_mops_group = std::array<instruction,3>;

inline status arm_mops_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_mops_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mops_select(va_arm_mops_operation operation, va_arm_mops_stage stage,
                              va_arm_mops_access read, va_arm_mops_access write,
                              va_arm_mops_form &out) noexcept {
    return va_arm_mops_select(operation,stage,read,write,&out);
}
inline status arm_mops_named(std::string_view name, va_arm_mops_form &out) noexcept {
    return va_arm_mops_named({reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},&out);
}
inline status arm_mops_from_code(std::uint32_t code, va_arm_mops_form &out) noexcept {
    return va_arm_mops_from_code(code,&out);
}
inline status arm_mops_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                            instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_mops_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mops_build(profile p, std::uint32_t code, va_arm_mops_registers regs,
                             instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_mops_build(p,ip,code,regs,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mops_sequence(profile p, std::uint32_t prologue, va_arm_mops_registers regs,
                                arm_mops_group &out, std::uint64_t ip = 0) noexcept {
    va_instruction views[3]{};
    for (auto &v:views) v.size=sizeof(v);
    auto rc=va_arm_mops_sequence(p,ip,prologue,regs,views);
    if (rc==VA_OK) {
        out={};
        for (std::size_t k=0;k<out.size();++k) out[k].edit()=views[k];
    }
    return rc;
}
inline status arm_mops_decode_group(profile p, const bytes &input, arm_mops_group &out,
                                    std::uint64_t ip = 0, bool last = true,
                                    std::size_t *needed = nullptr) {
    // All three results share an owner. Copies can outlive the group.
    auto end=input.size()>12 ? input.begin()+12 : input.end();
    auto owner=std::make_shared<const bytes>(input.begin(),end);
    va_instruction views[3]{};
    for (auto &v:views) v.size=sizeof(v);
    std::size_t more{};
    auto rc=va_arm_mops_decode_group(p,ip,owner->data(),owner->size(),last,views,&more);
    if (needed) *needed=more;
    if (rc==VA_OK) {
        for (std::size_t k=0;k<out.size();++k) {
            out[k].owner_=owner;
            out[k].edit()=views[k];
        }
    }
    return rc;
}
inline status arm_coprocessor_at(std::uint32_t mode, std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_coprocessor_at(mode,index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_coprocessor_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                  instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_coprocessor_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_vfp_at(std::uint32_t mode, std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_vfp_at(mode,index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_vfp_register(std::uint8_t bits, std::uint8_t index, operand &out) noexcept {
    return va_arm_vfp_register(bits,index,&out);
}
inline status arm_vfp_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                          instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_vfp_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_thumb16_at(profile p, std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_thumb16_at(p,index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_thumb16_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                               instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_thumb16_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_branch32_make(profile p, std::uint32_t code, operand arg,
                                instruction &out, std::uint8_t condition=14, va_cursor origin={}) noexcept {
    instruction staged;
    auto rc=va_arm_branch32_make(p,origin,code,condition,&arg,1,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status arm_predicate_encode_group(const std::vector<instruction> &group, std::uint64_t ip, bytes &out) {
    if (group.size()<2 || group.size()>5) return VA_CONTEXT;
    va_instruction views[5];
    for (std::size_t k=0;k<group.size();++k) views[k]=group[k].view();
    std::uint8_t staged[20];
    std::size_t n{};
    auto rc=va_arm_predicate_encode_group(views,group.size(),ip,staged,sizeof(staged),&n);
    if (rc==VA_OK) out.assign(staged,staged+n);
    return rc;
}
inline status arm_loop_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_loop_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_loop_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                            instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_loop_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mstate_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_mstate_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mstate_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                              instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_mstate_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mve_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_mve_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mve_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                           instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_mve_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_cde_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_cde_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_cde_select(std::uint8_t bank, std::uint8_t class_id, bool accumulate,
                             std::uint32_t &code) noexcept {
    return va_arm_cde_select(bank,class_id,accumulate,&code);
}
inline status arm_cde_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                           instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_cde_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mcp_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_mcp_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mcp_select(std::uint8_t kind, bool second, bool long_transfer,
                             std::uint8_t address, std::uint32_t &code) noexcept {
    return va_arm_mcp_select(kind,second,long_transfer,address,&code);
}
inline status arm_mcp_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                           instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_mcp_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_neon_at(std::uint32_t mode, std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_neon_at(mode,index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_neon_register(std::uint8_t bits, std::uint8_t index, operand &out) noexcept {
    return va_arm_neon_register(bits,index,&out);
}
inline status arm_neon_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                            instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_neon_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_structure_at(std::uint32_t mode, std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_structure_at(mode,index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_structure_select(std::uint32_t mode, const va_arm_structure_form &form,
                                   std::uint32_t &code) noexcept {
    return va_arm_structure_select(mode,&form,&code);
}
inline status arm_structure_memory(std::uint32_t code, std::uint8_t base, operand &out,
                                   std::int32_t index = -1) noexcept {
    return va_arm_structure_memory(code,base,index,&out);
}
inline status arm_structure_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                 instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_structure_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_status_at(profile p, std::size_t index, va_arm_status_form &out) noexcept {
    return va_arm_status_at(p,index,&out);
}
inline status arm_status_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                              instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_status_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_thumb_imm_at(std::size_t index, va_arm_thumb_imm_form &out) noexcept {
    return va_arm_thumb_imm_at(index,&out);
}
inline status arm_thumb_imm_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                 instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_thumb_imm_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_thumb_shift_at(std::size_t index, va_arm_thumb_shift_form &out) noexcept {
    return va_arm_thumb_shift_at(index,&out);
}
inline status arm_thumb_shift_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                   instruction &out, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_thumb_shift_make(p,origin,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_control32_at(profile p, std::size_t index, va_arm_control32_form &out) noexcept {
    return va_arm_control32_at(p,index,&out);
}
inline status arm_control32_from_code(profile p, std::uint32_t code, va_arm_control32_form &out) noexcept {
    return va_arm_control32_from_code(p,code,&out);
}
inline status arm_control32_named(profile p, std::string_view name, std::size_t arity,
                                  va_arm_control32_form &out) noexcept {
    const va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
    return va_arm_control32_named(p,key,arity,&out);
}
inline status arm_control32_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                 instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_control32_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_adr32(profile p, std::uint8_t rd, std::uint32_t target, instruction &out,
                        std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_adr32(p,origin,condition,rd,target,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline va_arm_prefetch_op arm_prefetch_immediate(va_arm_prefetch_hint hint, std::uint8_t base,
                                                  std::int32_t displacement = 0) noexcept {
    va_arm_prefetch_op op{};
    op.hint = static_cast<std::uint8_t>(hint);
    op.base = base;
    op.displacement = displacement;
    return op;
}
inline va_arm_prefetch_op arm_prefetch_literal(va_arm_prefetch_hint hint, std::uint32_t target) noexcept {
    auto op = arm_prefetch_immediate(hint,0);
    op.address = VA_ARM_PREFETCH_LITERAL;
    op.target = target;
    return op;
}
inline va_arm_prefetch_op arm_prefetch_register(va_arm_prefetch_hint hint, std::uint8_t base,
        std::uint8_t index, bool subtract = false, va_arm_shift32 shift = VA_ARM_LSL,
        std::uint8_t amount = 0) noexcept {
    auto op = arm_prefetch_immediate(hint,base);
    op.address = VA_ARM_PREFETCH_REGISTER;
    op.index = index;
    op.subtract = subtract;
    op.shift = static_cast<std::uint8_t>(shift);
    op.amount = amount;
    return op;
}
inline status arm_prefetch_select(profile p, const va_arm_prefetch_op &op, std::uint32_t &code) noexcept {
    return va_arm_prefetch_select(p,&op,&code);
}
inline status arm_prefetch_make(profile p, const va_arm_prefetch_op &op, instruction &out,
                                va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_prefetch_make(p,origin,&op,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_thumb_mem_make(profile p, const va_arm_thumb_mem_op &op, instruction &out,
                                 va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_thumb_mem_make(p,origin,&op,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_media_at(std::size_t index, va_arm_media_form &out) noexcept {
    return va_arm_media_at(index,&out);
}
inline status arm_media_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                            instruction &out, std::uint8_t condition = 14, va_cursor origin = {}) noexcept {
    instruction staged;
    auto rc = va_arm_media_make(p,origin,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mops_check_group(const arm_mops_group &group) noexcept {
    const va_instruction views[]={group[0].view(),group[1].view(),group[2].view()};
    return va_arm_mops_check_group(views,3);
}
inline status arm_mops_encode_group(const arm_mops_group &group, std::uint64_t ip, bytes &out) {
    const va_instruction views[]={group[0].view(),group[1].view(),group[2].view()};
    std::uint8_t staged[12];
    std::size_t n{};
    auto rc=va_arm_mops_encode_group(views,3,ip,staged,sizeof(staged),&n);
    if (rc==VA_OK) out.assign(staged,staged+n);
    return rc;
}

inline status arm_mops_scan(const std::vector<instruction> &items, bool last,
                            std::uint64_t &next_ip, std::uint32_t &next_code) {
    std::vector<va_instruction> views;
    views.reserve(items.size());
    for (const auto &item:items) views.push_back(item.view());
    return va_arm_mops_scan(views.data(),views.size(),last,&next_ip,&next_code);
}

// Keep at most two pending stages. Rejected input leaves the checker intact.
class arm_mops_stream {
    std::array<instruction,2> pending_{};
    std::size_t count_{};
    std::uint64_t ip_{};
    std::uint32_t code_{};
public:
    status advance(const instruction &item) noexcept {
        va_instruction views[3]{};
        for (std::size_t k=0;k<count_;++k) views[k]=pending_[k].view();
        views[count_]=item.view();
        auto rc=va_arm_mops_scan(views,count_+1,0,&ip_,&code_);
        if (rc==VA_OK) {
            if (code_) pending_[count_++]=item;
            else { pending_={}; count_=0; }
        }
        return rc;
    }
    status next(std::uint64_t &ip, va_arm_mops_form &form) const noexcept {
        if (!code_) return VA_END;
        ip=ip_;
        return arm_mops_from_code(code_,form);
    }
    status finish() const noexcept { return code_ ? VA_CONTEXT : VA_OK; }
};
inline status arm_load_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_load_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_load_make(profile p, std::uint32_t code,
                            std::initializer_list<operand> args, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_load_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_ordered_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_ordered_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_ordered_make(profile p, std::uint32_t code,
                             std::initializer_list<operand> args, instruction &out,
                             std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_ordered_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_atomic_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_atomic_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_atomic_select(std::uint8_t operation, std::uint8_t order,
                                std::uint8_t element_bits, std::uint8_t elements,
                                std::uint32_t &code) noexcept {
    return va_arm_atomic_select(operation,order,element_bits,elements,&code);
}
inline status arm_atomic_make(profile p, std::uint32_t code,
                              std::initializer_list<operand> args, instruction &out,
                              std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_atomic_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_lsui_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_lsui_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_lsui_select(std::uint8_t operation, std::uint8_t order,
                              std::uint8_t element_bits, std::uint8_t elements,
                              std::uint8_t address, std::uint32_t &code) noexcept {
    return va_arm_lsui_select(operation,order,element_bits,elements,address,&code);
}
inline status arm_lsui_make(profile p, std::uint32_t code,
                            std::initializer_list<operand> args, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_lsui_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_rcw_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_rcw_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_rcw_registers(profile p, std::uint32_t code, std::uint8_t first,
                                std::uint8_t second, std::uint8_t base, instruction &out,
                                std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_rcw_registers(p,ip,code,first,second,base,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_rcw_make(profile p, std::uint32_t code,
                           std::initializer_list<operand> args, instruction &out,
                           std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_rcw_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_fpatomic_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_fpatomic_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_fpatomic_select(va_arm_fpatomic_operation operation,
                                  va_arm_fpatomic_precision precision,
                                  va_arm_fpatomic_access access, std::uint32_t &code) noexcept {
    return va_arm_fpatomic_select(static_cast<std::uint8_t>(operation),
                                  static_cast<std::uint8_t>(precision),
                                  static_cast<std::uint8_t>(access),&code);
}
inline status arm_fpatomic_registers(profile p, std::uint32_t code, unsigned source,
                                     std::optional<unsigned> destination, unsigned base,
                                     instruction &out, std::uint64_t ip = 0) noexcept {
    if (source>31 || base>31 || (destination && *destination>31)) return VA_OPERAND;
    instruction staged;
    auto rc = va_arm_fpatomic_registers(p,ip,code,static_cast<std::uint8_t>(source),
        destination ? static_cast<std::int32_t>(*destination) : -1,
        static_cast<std::uint8_t>(base),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_fpatomic_make(profile p, std::uint32_t code,
                                std::initializer_list<operand> args, instruction &out,
                                std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_fpatomic_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_system_op_at(std::size_t index, va_arm_system_op &out) noexcept {
    return va_arm_system_op_at(index,&out);
}
inline status arm_system_op_make(profile p, std::uint32_t code, std::uint8_t rt, instruction &out,
                                 std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_system_op_make(p,ip,code,rt,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_system64_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_system64_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_system64_make(profile p, std::uint32_t code,
                               std::initializer_list<operand> args, instruction &out,
                               std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_system64_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_branch64_at(std::size_t index, va_arm_branch64_form &out) noexcept {
    return va_arm_branch64_at(index,&out);
}
inline status arm_branch64_from_code(std::uint32_t code, va_arm_branch64_form &out) noexcept {
    return va_arm_branch64_from_code(code,&out);
}
inline status arm_branch64_example(std::uint32_t code, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_branch64_example(code,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_branch64_make(profile p, std::uint32_t code,
                               std::initializer_list<operand> args, instruction &out,
                               std::int32_t condition = -1, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_branch64_make(p,ip,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_compare_branch(profile p, std::string_view name, std::uint16_t lhs,
                                 operand rhs, std::uint64_t target, instruction &out,
                                 std::uint64_t ip = 0) noexcept {
    instruction staged;
    const va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
    auto rc = va_arm_compare_branch(p,ip,key,lhs,rhs,target,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_pauth_at(std::size_t index, va_arm_pauth_form &out) noexcept {
    return va_arm_pauth_at(index,&out);
}
inline status arm_pauth_from_code(std::uint32_t code, va_arm_pauth_form &out) noexcept {
    return va_arm_pauth_from_code(code,&out);
}
inline status arm_pauth_named(std::string_view name, va_arm_pauth_form &out,
                             bool writeback = false) noexcept {
    const va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
    return va_arm_pauth_named(key,static_cast<std::uint8_t>(writeback),&out);
}
inline status arm_pauth_hint_at(std::size_t index, va_arm_pauth_hint &out) noexcept {
    return va_arm_pauth_hint_at(index,&out);
}
inline status arm_pauth_example(std::uint32_t code, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_pauth_example(code,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_pauth_make(profile p, std::uint32_t code,
                            std::initializer_list<operand> args, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_pauth_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_condition_holds(std::uint32_t condition, std::uint32_t nzcv,
                                  bool &out) noexcept {
    std::uint8_t result{};
    const auto rc = va_arm_condition_holds(condition,nzcv,&result);
    if (rc == VA_OK) out = result != 0;
    return rc;
}

inline status arm_integer_at(std::size_t index, va_arm_integer_form &out) noexcept {
    return va_arm_integer_at(index,&out);
}
inline status arm_integer_from_code(std::uint32_t code, va_arm_integer_form &out) noexcept {
    return va_arm_integer_from_code(code,&out);
}
inline status arm_crypto_at(std::size_t index, va_arm_crypto_form &out) noexcept {
    return va_arm_crypto_at(index,&out);
}
inline status arm_crypto_from_code(std::uint32_t code, va_arm_crypto_form &out) noexcept {
    return va_arm_crypto_from_code(code,&out);
}
inline status arm_integer_make(profile p, std::uint32_t code,
                               std::initializer_list<operand> args, instruction &out,
                               std::int32_t condition = -1, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_integer_make(p,ip,code,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_fp_register(va_arm_fp_view view, std::uint8_t index, operand &out) noexcept {
    return va_arm_fp_register(static_cast<std::uint8_t>(view),index,&out);
}
inline status arm_fp_identify(std::uint16_t id, va_arm_fp_ref &out) noexcept {
    return va_arm_fp_identify(id,&out);
}
inline status arm_fp_constant(va_arm_fp_view view, double value, operand &out) noexcept {
    return va_arm_fp_constant(static_cast<std::uint8_t>(view),value,&out);
}
inline status arm_fp_assemble(profile p, std::string_view name, std::initializer_list<operand> args,
                              instruction &out, std::int32_t condition = -1,
                              std::uint64_t ip = 0) noexcept {
    instruction staged;
    const va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
    auto rc = va_arm_fp_assemble(p,ip,key,condition,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_simd_make(profile p, std::uint32_t code,
                            std::initializer_list<operand> args, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_simd_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_crypto_make(profile p, std::uint32_t code,
                              std::initializer_list<operand> args, instruction &out,
                              std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_crypto_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_saturation_make(profile p, std::uint32_t code,
                                  std::initializer_list<operand> args, instruction &out,
                                  std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_saturation_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_fp_conversion_make(profile p, std::uint32_t code,
                                     std::initializer_list<operand> args, instruction &out,
                                     std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_fp_conversion_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mixed_at(std::size_t index, va_arm_mixed_form &out) noexcept {
    return va_arm_mixed_at(index,&out);
}
inline status arm_mixed_extensions(std::uint32_t code, std::uint64_t &out) noexcept {
    return va_arm_mixed_extensions(code,&out);
}
inline status arm_mixed_from_code(std::uint32_t code, va_arm_mixed_form &out) noexcept {
    return va_arm_mixed_from_code(code,&out);
}
inline status arm_mixed_select(va_arm_mixed_operation op, va_arm_fp_view dst,
                              va_arm_fp_view src, bool indexed, va_arm_mixed_form &out) noexcept {
    return va_arm_mixed_select(static_cast<std::uint8_t>(op),static_cast<std::uint8_t>(dst),
                               static_cast<std::uint8_t>(src),indexed,&out);
}
inline constexpr va_arm_mixed_registers arm_mixed_pair(std::uint8_t d, std::uint8_t n) noexcept {
    return {VA_ARM_MIXED_PAIR,d,n,0,0,{}};
}
inline constexpr va_arm_mixed_registers arm_mixed_three(std::uint8_t d, std::uint8_t n,
                                                       std::uint8_t m) noexcept {
    return {VA_ARM_MIXED_THREE,d,n,m,0,{}};
}
inline constexpr va_arm_mixed_registers arm_mixed_indexed(std::uint8_t d, std::uint8_t n,
                                                         std::uint8_t m, std::uint8_t lane) noexcept {
    return {VA_ARM_MIXED_INDEXED,d,n,m,lane,{}};
}
inline constexpr va_arm_mixed_registers arm_mixed_lookup(std::uint8_t d, std::uint8_t first,
                                                        std::uint8_t indices, std::uint8_t segment) noexcept {
    return {VA_ARM_MIXED_LOOKUP,d,first,indices,segment,{}};
}
inline status arm_mixed_assemble(profile p, std::uint32_t code, va_arm_mixed_registers fields,
                                 instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_mixed_assemble(p,ip,code,fields,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_mixed_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                            instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_mixed_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sme_tile_at(std::size_t index, va_arm_sme_tile_form &out) noexcept {
    return va_arm_sme_tile_at(index,&out);
}
inline status arm_sme_tile_from_code(std::uint32_t code, va_arm_sme_tile_form &out) noexcept {
    return va_arm_sme_tile_from_code(code,&out);
}
inline status arm_sme_tile_select(std::string_view name, unsigned za_bits, unsigned orientation,
                                  unsigned count, unsigned shape, va_arm_sme_tile_form &out) noexcept {
    if (za_bits > UINT16_MAX || orientation > UINT8_MAX ||
        count > UINT8_MAX || shape > UINT8_MAX) return VA_OPERAND;
    return va_arm_sme_tile_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},
        static_cast<std::uint16_t>(za_bits),static_cast<std::uint8_t>(orientation),
        static_cast<std::uint8_t>(count),static_cast<std::uint8_t>(shape),&out);
}
inline status arm_sme_tile_example(std::uint32_t code, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sme_tile_example(code,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sme_tile(std::uint8_t index, operand &out) noexcept {
    return va_arm_sme_tile(index,&out);
}
inline status arm_sme_outer_at(std::size_t index, va_arm_sme_outer_form &out) noexcept {
    return va_arm_sme_outer_at(index,&out);
}
inline status arm_sme_outer_from_code(std::uint32_t code, va_arm_sme_outer_form &out) noexcept {
    return va_arm_sme_outer_from_code(code,&out);
}
inline constexpr va_arm_sme_outer_args arm_sme_outer_predicated(
    std::uint8_t za, std::uint8_t zn, std::uint8_t zm,
    std::uint8_t pn, std::uint8_t pm) noexcept {
    return {VA_SME_OUTER_PREDICATED,za,zn,zm,pn,pm,0,0};
}
inline constexpr va_arm_sme_outer_args arm_sme_outer_quarter(
    std::uint8_t za, std::uint8_t zn, std::uint8_t zm) noexcept {
    return {VA_SME_OUTER_QUARTER,za,zn,zm,0,0,0,0};
}
inline constexpr va_arm_sme_outer_args arm_sme_outer_sparse(
    std::uint8_t za, std::uint8_t zn, std::uint8_t zm,
    std::uint8_t zk, std::uint8_t index) noexcept {
    return {VA_SME_OUTER_SPARSE,za,zn,zm,0,0,zk,index};
}
inline status arm_sme_outer_make(profile p, std::uint32_t code, va_arm_sme_outer_args args,
                                 instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_sme_outer_make(p,ip,code,args,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sme_array_at(std::size_t index, va_arm_sme_array_form &out) noexcept {
    return va_arm_sme_array_at(index,&out);
}
inline status arm_sme_array_from_code(std::uint32_t code, va_arm_sme_array_form &out) noexcept {
    return va_arm_sme_array_from_code(code,&out);
}
inline status arm_sme_array_select(std::string_view name, unsigned za_bits, unsigned source_bits,
                                   unsigned vgx, unsigned shape, va_arm_sme_array_form &out) noexcept {
    if (za_bits > UINT16_MAX || source_bits > UINT16_MAX ||
        vgx > UINT8_MAX || shape > UINT8_MAX) return VA_OPERAND;
    return va_arm_sme_array_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},
        static_cast<std::uint16_t>(za_bits),static_cast<std::uint16_t>(source_bits),
        static_cast<std::uint8_t>(vgx),static_cast<std::uint8_t>(shape),&out);
}
inline status arm_sme_transfer_at(std::size_t index, va_arm_sme_transfer_form &out) noexcept {
    return va_arm_sme_transfer_at(index,&out);
}
inline status arm_sme_transfer_from_code(std::uint32_t code, va_arm_sme_transfer_form &out) noexcept {
    return va_arm_sme_transfer_from_code(code,&out);
}
inline status arm_sme_transfer_select(std::string_view name, unsigned count, unsigned stride,
                                      unsigned address, va_arm_sme_transfer_form &out) noexcept {
    if (count > UINT8_MAX || stride > UINT8_MAX || address > UINT8_MAX) return VA_OPERAND;
    return va_arm_sme_transfer_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},
        static_cast<std::uint8_t>(count),static_cast<std::uint8_t>(stride),
        static_cast<std::uint8_t>(address),&out);
}
inline status arm_sme_transfer_memory(std::uint32_t code, unsigned base, unsigned index,
                                      std::int64_t displacement, operand &out) noexcept {
    if (base > UINT16_MAX || index > UINT16_MAX) return VA_OPERAND;
    return va_arm_sme_transfer_memory(code,static_cast<std::uint16_t>(base),
                                      static_cast<std::uint16_t>(index),displacement,&out);
}
inline status arm_sme_transfer_build(profile p, std::uint32_t code, unsigned first, unsigned pn,
                                     const operand &address, instruction &out,
                                     std::uint64_t ip = 0) noexcept {
    if (first > UINT8_MAX || pn > UINT8_MAX) return VA_OPERAND;
    instruction staged;
    auto rc = va_arm_sme_transfer_build(p,ip,code,static_cast<std::uint8_t>(first),
                                        static_cast<std::uint8_t>(pn),&address,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sme_make(profile p, std::uint32_t code,
                           std::initializer_list<operand> args, instruction &out,
                           std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_sme_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_unary_select(std::string_view name, std::uint16_t dst, std::uint16_t src,
                                   va_arm_sve_policy policy, std::uint32_t &code) noexcept {
    return va_arm_sve_unary_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},dst,src,
        static_cast<std::uint8_t>(policy),&code);
}
inline status arm_sve_extra_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_extra_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_unary_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_unary_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_arithmetic_info(std::uint32_t code, va_arm_sve_arithmetic &out) noexcept {
    return va_arm_sve_arithmetic_info(code,&out);
}
inline status arm_sve_arithmetic_select(std::string_view name, std::uint16_t element_bits,
                                        va_arm_sve_arithmetic_shape shape, std::uint32_t &code) noexcept {
    return va_arm_sve_arithmetic_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},element_bits,
        static_cast<std::uint8_t>(shape),&code);
}
inline status arm_sve_arithmetic_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_arithmetic_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_perm_info(std::uint32_t code, va_arm_sve_perm &out) noexcept {
    return va_arm_sve_perm_info(code,&out);
}
inline status arm_sve_perm_select(std::string_view name, std::uint16_t element_bits,
                                  va_arm_sve_perm_shape shape, std::uint32_t &code) noexcept {
    return va_arm_sve_perm_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},element_bits,
        static_cast<std::uint8_t>(shape),&code);
}
inline status arm_sve_perm_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_perm_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_transfer_select(std::string_view name, va_arm_sve_shape shape,
                                      std::uint32_t &code) noexcept {
    return va_arm_sve_transfer_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},shape,&code);
}
inline status arm_sve_transfer_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_transfer_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_memory(std::uint32_t code, std::uint16_t base, std::uint16_t index,
                             std::int64_t displacement, operand &out) noexcept {
    return va_arm_sve_memory(code,base,index,displacement,&out);
}
inline status arm_sve_transfer_build(profile p, std::uint32_t code, std::uint8_t first,
                                    std::uint8_t pg, const operand &address, instruction &out,
                                    std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_sve_transfer_build(p,ip,code,first,pg,&address,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_intx_select(std::string_view name, std::uint16_t destination_bits,
                                  std::uint16_t source_bits, bool indexed,
                                  std::uint32_t &code) noexcept {
    return va_arm_sve_intx_select({reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},
                                  destination_bits,source_bits,indexed,&code);
}
inline status arm_sve_intx_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc = va_arm_sve_intx_at(index,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_fp_at(std::size_t index, va_arm_sve_fp_form &out) noexcept {
    return va_arm_sve_fp_at(index,&out);
}
inline status arm_sve_fp_from_code(std::uint32_t code, va_arm_sve_fp_form &out) noexcept {
    return va_arm_sve_fp_from_code(code,&out);
}
inline status arm_sve_fp_make(profile p, std::uint32_t code,
                             std::initializer_list<std::uint64_t> values, instruction &out,
                             std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_sve_fp_make(p,ip,code,values.begin(),values.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_make(profile p, std::uint32_t code,
                           std::initializer_list<operand> args, instruction &out,
                           std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_sve_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_sve_make(profile p, va_arm_sve_kind kind, std::uint16_t element_bits,
                           std::initializer_list<operand> args, instruction &out,
                           std::uint64_t ip = 0) noexcept {
    std::uint32_t code{};
    auto rc = va_arm_sve_form(static_cast<std::uint8_t>(kind),element_bits,&code);
    return rc == VA_OK ? arm_sve_make(p,code,args,out,ip) : rc;
}
// The pair retains the consumer's original storage, including after edits.
using arm_movprfx_pair = std::array<instruction,2>;

inline status arm_movprfx_make(profile p, va_arm_movprfx_kind kind, std::uint8_t dst,
                              std::uint8_t source, instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_movprfx_make(p,ip,kind,dst,source,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status arm_movprfx_prepend(va_arm_movprfx_kind kind, std::uint8_t source,
                                  const instruction &consumer, arm_movprfx_pair &out) noexcept {
    instruction prefix;
    auto rc = va_arm_movprfx_prepend(kind,source,&consumer.view(),&prefix.edit());
    if (rc == VA_OK) out = {std::move(prefix),consumer};
    return rc;
}
inline status arm_movprfx_query(const instruction &prefix, const instruction &consumer,
                                va_arm_movprfx_info &out) noexcept {
    return va_arm_movprfx_query(&prefix.view(),&consumer.view(),&out);
}
inline status arm_movprfx_query(const arm_movprfx_pair &pair, va_arm_movprfx_info &out) noexcept {
    return arm_movprfx_query(pair[0],pair[1],out);
}
inline status arm_movprfx_encode_pair(const instruction &prefix, const instruction &consumer,
                                      bytes &out) {
    std::uint8_t staged[8];
    std::size_t n{};
    auto rc = va_arm_movprfx_encode_pair(&prefix.view(),&consumer.view(),staged,sizeof(staged),&n);
    if (rc == VA_OK) out.assign(staged,staged+n);
    return rc;
}
inline status arm_movprfx_encode_pair(const arm_movprfx_pair &pair, bytes &out) {
    return arm_movprfx_encode_pair(pair[0],pair[1],out);
}
namespace x86 {
inline status header(const x86_inst &inst, x86_header &out) noexcept {
    return va_x86_inst_header(&inst, &out);
}
// Returns the number of explicit operands written, up to five.
inline std::size_t operands(const x86_inst &inst, std::array<operand, 5> &out) noexcept {
    std::size_t count = 0;
    if (va_x86_inst_operands(&inst, out.data(), out.size(), &count) != VA_OK) return 0;
    return count;
}
// Static text owned by the loaded library. Empty on failure.
inline std::string_view mnemonic(const x86_inst &inst) noexcept {
    va_name name{};
    if (va_x86_inst_mnemonic(&inst, &name) != VA_OK) return {};
    return std::string_view(reinterpret_cast<const char *>(name.data), name.len);
}
// Expand into the general record with effects. Pass the original bytes when
// available. The result borrows them.
inline status expand(const profile &p, const x86_inst &inst, va_instruction &out,
                     const std::uint8_t *source = nullptr, std::size_t len = 0) noexcept {
    out.size = sizeof(out);
    return va_x86_inst_expand(p, &inst, source, len, nullptr, &out);
}
// Uses of a packed record, as instruction::x86_usage on its expansion.
// Zero stack bits select the code width.
inline status usage(const profile &p, const x86_inst &inst, va_x86_usage_info &info,
                    std::vector<va_x86_use> &out, std::uint32_t stack_bits = 0) {
    std::size_t n{};
    va_x86_usage_info summary{};
    auto rc = va_x86_inst_usage(p, &inst, stack_bits, &summary, nullptr, 0, &n);
    if (rc != VA_OK && rc != VA_CAPACITY) return rc;
    std::vector<va_x86_use> staged(n);
    rc = va_x86_inst_usage(p, &inst, stack_bits, &summary, staged.data(), staged.size(), &n);
    if (rc != VA_OK) return rc;
    out.swap(staged);
    info = summary;
    return rc;
}
// Listing options with the defaults of a syntax. Change fields before use.
// String options are borrowed: keep their storage alive while formatting.
inline va_x86_format_options format_options(va_syntax syntax = VA_DEFAULT) noexcept {
    va_x86_format_options out{};
    out.size = sizeof(out);
    if (va_x86_format_defaults(static_cast<std::uint32_t>(syntax), &out) != VA_OK) out.size = 0;
    return out;
}
inline va_span text(std::string_view s) noexcept {
    return {reinterpret_cast<const std::uint8_t *>(s.data()), s.size()};
}
// Format a packed record without expanding it. Pass the original bytes
// when available. The text matches the expanded record's listing.
inline status format(const x86_inst &inst, std::string &text, const va_x86_format_options &options,
                     const std::uint8_t *source = nullptr, std::size_t len = 0) {
    std::size_t n = 0;
    auto code = va_x86_inst_format_with(&inst, source, len, &options, nullptr, 0, &n);
    if (code != VA_CAPACITY && code != VA_OK) return code;
    std::string staged(n, '\0');
    code = va_x86_inst_format_with(&inst, source, len, &options,
                                   reinterpret_cast<std::uint8_t *>(staged.data()), n, &n);
    if (code == VA_OK) text = std::move(staged);
    return code;
}
inline status format(const x86_inst &inst, std::string &text, va_syntax syntax = VA_DEFAULT,
                     const std::uint8_t *source = nullptr, std::size_t len = 0) {
    return format(inst, text, format_options(syntax), source, len);
}
// Pack the current fields of a general record. Effects are not kept.
inline status pack(const instruction &view, x86_inst &out) noexcept {
    return va_x86_inst_pack(&view.view(), &out);
}
namespace detail {
template<class Change>
inline status adjust(const instruction &view, instruction &out, Change change) noexcept {
    // The copy shares the source buffer, which the result keeps as provenance.
    instruction staged = view;
    auto rc = change(&view.view(), &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
} // namespace detail
// Short or near relative branch forms and the RIP or EIP width of a
// PC-relative operand. VA_UNSUPPORTED means no such form.
inline status shorten(const instruction &view, instruction &out) noexcept {
    return detail::adjust(view, out, va_x86_shorten);
}
inline status promote(const instruction &view, instruction &out) noexcept {
    return detail::adjust(view, out, va_x86_promote);
}
inline status set_relative_ip_width(const instruction &view, std::uint8_t bits,
                                    instruction &out) noexcept {
    return detail::adjust(view, out, [bits](const va_instruction *in, va_instruction *result) {
        return va_x86_set_relative_ip_width(in, bits, result);
    });
}
// An absolute memory address, address immediate or far-pointer offset that
// a reference can bind to a label, as Rust x86::address_operand. The record
// holds a va_x86_address_field kind. VA_OPERAND means the operand holds none.
using address_info = va_x86_address;
inline status address_operand(const instruction &view, std::size_t operand_index,
                              address_info &out) noexcept {
    return va_x86_address_operand(&view.view(), operand_index, &out);
}
// Store an address in that operand, as Rust x86::set_address. VA_RANGE
// means the field cannot hold it. The result keeps the source span.
inline status set_address(const instruction &view, std::size_t operand_index,
                          std::uint64_t address, instruction &out) noexcept {
    return detail::adjust(view, out, [=](const va_instruction *in, va_instruction *result) {
        return va_x86_set_address(in, operand_index, address, result);
    });
}
// The bytes of that operand within an encoding, from the same encoding's
// field summary, as Rust x86::address_span. A far pointer's span is its offset.
inline status address_span(const instruction &view, const x86_field_summary &fields,
                           std::size_t operand_index, std::uint8_t &offset,
                           std::uint8_t &len) noexcept {
    std::uint8_t at{}, n{};
    auto rc = va_x86_address_span(&view.view(), &fields, operand_index, &at, &n);
    if (rc == VA_OK) {
        offset = at;
        len = n;
    }
    return rc;
}
// Mnemonic of a form ID with its modifiers. Static text.
inline status form_name(profile p, std::uint32_t code, std::uint64_t modifiers,
                        std::string_view &out) noexcept {
    va_name name{};
    auto rc = va_x86_form_name(p, code, modifiers, &name);
    if (rc == VA_OK) out = std::string_view(reinterpret_cast<const char *>(name.data), name.len);
    return rc;
}
// Per-form metadata. Every query derives the record from the form's recipe
// and is slow compared with decoding. Cache the form list and records.
using op_info_record = va_x86_op_info;
inline status forms(profile p, std::vector<std::uint32_t> &out) {
    // Sized above every current profile, so one walk normally suffices.
    std::vector<std::uint32_t> staged(16384);
    std::size_t n{};
    auto rc = va_x86_forms(p, staged.data(), staged.size(), &n);
    if (rc == VA_CAPACITY) {
        staged.resize(n);
        rc = va_x86_forms(p, staged.data(), staged.size(), &n);
    }
    if (rc == VA_OK) {
        staged.resize(n);
        out.swap(staged);
    }
    return rc;
}
inline status op_info(profile p, std::uint32_t code, op_info_record &out) noexcept {
    op_info_record staged{};
    staged.size = sizeof(staged);
    auto rc = va_x86_op_info_from_code(p, code, &staged);
    if (rc == VA_OK) out = staged;
    return rc;
}
inline status op_info_for(const instruction &view, op_info_record &out) noexcept {
    return view.x86_op_info(out);
}
inline std::string_view mnemonic(const op_info_record &info) noexcept {
    return std::string_view(reinterpret_cast<const char *>(info.mnemonic.data), info.mnemonic.len);
}
namespace detail {
inline status notation(decltype(&va_x86_op_code_string) query, const op_info_record &info,
                       std::string &out) {
    std::size_t n{};
    auto rc = query(&info, nullptr, 0, &n);
    if (rc != VA_CAPACITY && rc != VA_OK) return rc;
    std::string staged(n, '\0');
    rc = query(&info, reinterpret_cast<std::uint8_t *>(staged.data()), n, &n);
    if (rc == VA_OK) out.swap(staged);
    return rc;
}
} // namespace detail
// "EVEX.512.66.0F38.W0 50 /r"
inline status op_code_string(const op_info_record &info, std::string &out) {
    return detail::notation(va_x86_op_code_string, info, out);
}
// "VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst"
inline status instruction_string(const op_info_record &info, std::string &out) {
    return detail::notation(va_x86_instruction_string, info, out);
}
inline status op_cpuid(const op_info_record &info, std::vector<va_x86_cpuid_test> &out) {
    std::size_t n{};
    auto rc = va_x86_op_cpuid(&info, nullptr, 0, &n);
    if (rc != VA_CAPACITY && rc != VA_OK) return rc;
    std::vector<va_x86_cpuid_test> staged(n);
    if (n) rc = va_x86_op_cpuid(&info, staged.data(), n, &n);
    if (rc == VA_OK) out.swap(staged);
    return rc;
}
// A checked representative whose profile enables every CPU feature.
inline status representative(profile p, std::uint32_t code, va_x86_operand_shape shape,
                             instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_representative(p, code, shape, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
// The name borrows static storage from the loaded library. Catalog order is build-local.
inline status mnemonic_at(std::size_t index, std::string_view &out) noexcept {
    va_name name{};
    auto rc = va_x86_mnemonic_at(index, &name);
    if (rc == VA_OK) out = std::string_view(reinterpret_cast<const char *>(name.data), name.len);
    return rc;
}
inline status padlock_features(va_x86_padlock_model model, std::uint32_t edx,
                              std::uint64_t &present, std::uint64_t &enabled) noexcept {
    return va_x86_padlock_features(model,edx,&present,&enabled);
}
inline status st(std::uint8_t index, operand &out) noexcept {
    return va_x86_st(index,&out);
}
inline status mm(std::uint8_t index, operand &out) noexcept {
    return va_x86_mm(index,&out);
}
inline status tmm(std::uint8_t index, operand &out) noexcept {
    return va_x86_tmm(index,&out);
}
inline status cr(std::uint8_t index, std::uint16_t width, operand &out) noexcept {
    return va_x86_cr(index,width,&out);
}
inline status dr(std::uint8_t index, std::uint16_t width, operand &out) noexcept {
    return va_x86_dr(index,width,&out);
}
inline status tr(std::uint8_t index, operand &out) noexcept {
    return va_x86_tr(index,&out);
}
inline status bnd(std::uint8_t index, operand &out) noexcept {
    return va_x86_bnd(index,&out);
}
inline status zmm(std::uint8_t index, operand &out) noexcept {
    return va_x86_zmm(index,&out);
}
inline status opmask(std::uint8_t index, operand &out) noexcept {
    return va_x86_opmask(index,&out);
}
inline status xmm(std::uint8_t index, operand &out) noexcept { return va_x86_xmm(index,&out); }
inline status ymm(std::uint8_t index, operand &out) noexcept { return va_x86_ymm(index,&out); }
inline status bsr0(operand &out) noexcept { return va_x86_bsr0(&out); }
using vector_candidate = va_x86_vector_candidate;
using vector_options = va_x86_vector_options;
inline status vector_candidates(std::vector<vector_candidate> &out) {
    std::size_t n{};
    auto rc=va_x86_vector_candidates(nullptr,0,&n);
    if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
    std::vector<vector_candidate> staged(n);
    rc=va_x86_vector_candidates(staged.data(),staged.size(),&n);
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status vector_lookup(std::string_view mnemonic, std::vector<vector_candidate> &out,
                            std::optional<std::uint8_t> &control) {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    std::size_t n{};
    std::uint16_t immediate{};
    auto rc = va_x86_vector_lookup(name, nullptr, 0, &n, &immediate);
    if (rc != VA_CAPACITY && rc != VA_OK) return rc;
    std::vector<vector_candidate> staged(n);
    rc = va_x86_vector_lookup(name, staged.data(), staged.size(), &n, &immediate);
    if (rc == VA_OK) {
        out = std::move(staged);
        if (immediate == VA_X86_NO_CONTROL) control.reset();
        else control = static_cast<std::uint8_t>(immediate);
    }
    return rc;
}
inline status vector_options_of(const instruction &view, vector_options &out) noexcept {
    return va_x86_vector_options_query(&view.view(),&out);
}
inline status select_vector(profile p,std::string_view mnemonic,std::initializer_list<operand> args,
                            instruction &out,vector_options options={}) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()),mnemonic.size()};
    instruction staged;
    auto rc=va_x86_select_vector(p,name,args.begin(),args.size(),options,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
using vector_info = va_x86_vector_info;
using evex_options = va_evex_options;
inline status vector_at(std::size_t index, vector_info &out) noexcept {
    return va_x86_vector_at(index,&out);
}
inline status vector_query(const instruction &view, vector_info &out) noexcept {
    return va_x86_vector_query(&view.view(),&out);
}
inline status vector_make(profile p, const vector_info &form,
                          std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_vector_make(p,form.code,args.begin(),args.size(),form.options,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
using knc_info = va_x86_knc_info;
using mvex_options = va_mvex_options;
inline status knc_at(std::size_t index, knc_info &out) noexcept {
    return va_x86_knc_at(index,&out);
}
inline status knc_query(const instruction &view, knc_info &out) noexcept {
    return va_x86_knc_query(&view.view(),&out);
}
inline status knc_make(profile p, const knc_info &form,
                       std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_knc_make(p,form.code,args.begin(),args.size(),form.options,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
// Select a Knights Corner form by published name. The shortest form wins.
inline status select_knc(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                         instruction &out, mvex_options options = {}) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_x86_select_knc(p, name, args.begin(), args.size(), options, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status segment(std::uint8_t index, operand &out) noexcept {
    return va_x86_segment(index, &out);
}
inline status gpr(std::uint8_t index, std::uint16_t width, operand &out) noexcept {
    return va_x86_gpr(index, width, &out);
}
inline status high8(std::uint8_t index, operand &out) noexcept {
    return va_x86_high8(index, &out);
}
inline operand immediate(std::uint64_t value) noexcept {
    operand op{};
    op.kind = VA_IMM;
    op.value = value;
    return op;
}
inline operand signed_immediate(std::int64_t value) noexcept {
    auto op = immediate(static_cast<std::uint64_t>(value));
    op.kind = VA_SIGNED;
    return op;
}
inline operand target(std::uint64_t address) noexcept {
    auto op = immediate(address);
    op.kind = VA_TARGET;
    return op;
}
inline status push_flags(profile p, std::uint8_t bits, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_push_flags(p, bits, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status pop_flags(profile p, std::uint8_t bits, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_pop_flags(p, bits, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status retf(profile p, std::uint8_t bits, instruction &out,
                   std::optional<std::uint16_t> release = {}) noexcept {
    instruction staged;
    auto rc = va_x86_retf(p, bits, release ? &*release : nullptr, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mov_moffs(profile p, const operand &dst, const operand &src,
                        std::uint8_t address_bits, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_mov_moffs(p, address_bits, &dst, &src, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status reserved_nop(profile p, std::uint8_t byte, const operand &dst,
                           const operand &src, instruction &out) noexcept {
    instruction staged;
    auto rc = va_x86_reserved_nop(p, byte, &dst, &src, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status select(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                     instruction &out, std::uint32_t flags=0) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_x86_select(p, name, args.begin(), args.size(), flags, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
// The select name and flags that rebuild a scalar instruction, as Rust
// Mnemonic::of and Modifiers::of. The name is static.
inline status select_query(const instruction &view, std::string_view &mnemonic,
                           std::uint32_t &flags) noexcept {
    va_name name{};
    std::uint32_t bits{};
    auto rc = va_x86_select_query(&view.view(), &name, &bits);
    if (rc == VA_OK) {
        mnemonic = {reinterpret_cast<const char *>(name.data), name.len};
        flags = bits;
    }
    return rc;
}
// Width, VA_X86_CLASS_* class and index of a register ID.
inline status register_info(std::uint16_t id, va_x86_register &out) noexcept {
    return va_x86_register_query(id, &out);
}
// The opposite condition code, as Rust Condition::inverse.
inline constexpr std::uint8_t inverse(std::uint8_t condition) noexcept {
    return static_cast<std::uint8_t>(condition ^ 1);
}
class assembler : public varcha::detail::block_builder {
public:
    explicit assembler(profile p) noexcept : block_builder(p) {
        instruction test;
        valid_ = select(p, "nop", {}, test);
    }
    status emit(std::string_view mnemonic, std::initializer_list<operand> args={},
                std::uint32_t flags=0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, args, i, flags);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    status emit_vector(std::string_view mnemonic, std::initializer_list<operand> args,
                       vector_options options={}) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select_vector(profile_, mnemonic, args, i, options);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    // A Knights Corner form by published name. Use an x86-knc profile.
    status emit_knc(std::string_view mnemonic, std::initializer_list<operand> args,
                    mvex_options options={}) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select_knc(profile_, mnemonic, args, i, options);
        if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
        return rc;
    }
    status branch(std::string_view mnemonic, std::uint32_t label, std::uint32_t flags=0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, {target(0)}, i, flags);
        return rc == VA_OK ? reference(std::move(i), 0, label) : rc;
    }
    // Select a scalar form by name, then bind operand operand_index to the
    // label, as Rust Assembler::emit_reference: a direct target, IP-relative
    // memory or an operand that address_operand accepts. The placeholder
    // value selects the form, so pass VA_X86_FULL_IMMEDIATE for an address
    // immediate that a short sign-extended form cannot hold.
    status emit_reference(std::string_view mnemonic, std::initializer_list<operand> args,
                          std::uint32_t operand_index, std::uint32_t label,
                          std::uint32_t flags=0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, args, i, flags);
        return rc == VA_OK ? reference(std::move(i), operand_index, label) : rc;
    }
    status zero_bytes() { return append(item::data({})); }
};
} // namespace x86


namespace detail {
inline va_span span(const bytes &b) noexcept { return {b.data(),b.size()}; }
template<class Write> status replacement(bytes &out, Write write) {
    std::size_t needed = 0;
    auto rc = write(nullptr, 0, &needed);
    if (rc != VA_CAPACITY && rc != VA_OK) return rc;
    bytes staged(needed);
    if (needed) {
        rc = write(staged.data(), staged.size(), &needed);
        if (rc != VA_OK) return rc;
        if (needed != staged.size()) return VA_CONTEXT;
    }
    out.swap(staged);
    return VA_OK;
}
}

struct cil {
    static status operators(profile p, std::vector<va_cil_operator> &out) {
        std::size_t n{};
        auto rc=va_cil_operators(p,nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_cil_operator> staged(n);
        rc=va_cil_operators(p,staged.data(),n,&n);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status select(profile p, std::string_view name, const std::vector<operand> &args,
                         instruction &out, std::uint64_t ip=0) {
        va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
        return instruction::cil_payload(nullptr,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_cil_select(p,key,ip,args.data(),args.size(),storage,cap,n,result);
        });
    }
    static status mono_operator(profile p, std::uint8_t subopcode, va_cil_mono_info &out) noexcept {
        return va_cil_mono_operator(p,subopcode,&out);
    }
    static status simple(profile p, std::uint32_t code, instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_simple(p,code,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status constant(profile p, va_cil_constant_kind kind, std::uint64_t bits,
                           instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_constant(p,kind,bits,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status variable(profile p, va_cil_variable_kind kind, std::uint32_t slot,
                           instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_variable(p,kind,slot,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status branch(profile p, va_cil_branch_kind kind, va_cil_branch_width width,
                         std::uint64_t target, instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_branch(p,kind,width,target,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status token(profile p, va_cil_reference_kind code, std::uint32_t token,
                        instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_reference(p,code,token,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status raw_prefix(profile p, va_cil_prefix prefix, instruction &out) noexcept {
        instruction staged;
        auto rc=va_cil_raw_prefix(p,prefix,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status switch_table(profile p, std::uint64_t ip,
                               const std::vector<std::uint64_t> &targets, instruction &out) {
        return instruction::cil_payload(nullptr,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_cil_switch(p,ip,targets.data(),targets.size(),storage,cap,n,result);
        });
    }
    static status parse_local_signature(const bytes &blob, std::uint16_t &local_count) noexcept {
        return va_cil_parse_local_signature({blob.data(),blob.size()}, &local_count);
    }
    static status header(const cil_inst &inst, cil_header &out) noexcept {
        return va_cil_inst_header(&inst, &out);
    }
    static std::size_t operands(const cil_inst &inst, std::array<operand, 5> &out) noexcept {
        std::size_t count = 0;
        if (va_cil_inst_operands(&inst, out.data(), out.size(), &count) != VA_OK) return 0;
        return count;
    }
    static std::string_view mnemonic(const cil_inst &inst) noexcept {
        va_name name{};
        if (va_cil_inst_mnemonic(&inst, &name) != VA_OK) return {};
        return std::string_view(reinterpret_cast<const char *>(name.data), name.len);
    }
    static status expand(const profile &p, const cil_inst &inst, va_instruction &out,
                         const std::uint8_t *source = nullptr, std::size_t len = 0) noexcept {
        out.size = sizeof(out);
        return va_cil_inst_expand(p, &inst, source, len, nullptr, &out);
    }
    static status pack(const instruction &view, cil_inst &out) noexcept {
        return va_cil_inst_pack(&view.view(), &out);
    }
    static status format(const cil_inst &inst, std::string &text) {
        std::size_t n = 0;
        auto code = va_cil_inst_format(&inst, nullptr, 0, &n);
        if (code != VA_CAPACITY && code != VA_OK) return code;
        std::string staged(n, '\0');
        code = va_cil_inst_format(&inst, reinterpret_cast<std::uint8_t *>(staged.data()), n, &n);
        if (code == VA_OK) text = std::move(staged);
        return code;
    }
    static status encode(const cil_inst &inst, std::uint64_t ip, bytes &out) {
        std::size_t n = 0;
        auto code = va_cil_inst_encode(&inst, ip, nullptr, 0, &n);
        if (code != VA_CAPACITY && code != VA_OK) return code;
        bytes staged(n);
        code = va_cil_inst_encode(&inst, ip, staged.data(), staged.size(), &n);
        if (code == VA_OK) {
            staged.resize(n);
            out = std::move(staged);
        }
        return code;
    }
    class assembler : public varcha::detail::block_builder {
    public:
        explicit assembler(profile p) noexcept : block_builder(p) {
            instruction test;
            valid_ = cil::simple(p, 0x00, test);
        }
        status simple(std::uint32_t code) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::simple(profile_, code, i);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status constant(va_cil_constant_kind kind, std::uint64_t bits) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::constant(profile_, kind, bits, i);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status variable(va_cil_variable_kind kind, std::uint32_t slot) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::variable(profile_, kind, slot, i);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status token(va_cil_reference_kind kind, std::uint32_t value) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::token(profile_, kind, value, i);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status raw_prefix(va_cil_prefix prefix) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::raw_prefix(profile_, prefix, i);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status emit(std::string_view name, const std::vector<operand> &args = {}, std::uint64_t ip = 0) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::select(profile_, name, args, i, ip);
            if (rc == VA_OK) items_.push_back(item::emit(std::move(i)));
            return rc;
        }
        status branch(va_cil_branch_kind kind, std::uint32_t label,
                      va_cil_branch_width width = VA_CIL_SHORT) {
            if (valid_ != VA_OK) return valid_;
            instruction i;
            auto rc = cil::branch(profile_, kind, width, 0, i);
            return rc == VA_OK ? reference(std::move(i), 0, label) : rc;
        }
        status branch(std::string_view mnemonic, std::uint32_t label) {
            if (valid_ != VA_OK) return valid_;
            operand placeholder{};
            placeholder.kind = VA_TARGET;
            instruction i;
            auto rc = cil::select(profile_, mnemonic, {placeholder}, i, 0);
            return rc == VA_OK ? reference(std::move(i), 0, label) : rc;
        }
    };
};

struct cil_metadata {
    va_cil_method method{};
    std::vector<va_cil_section> sections;
    std::vector<va_cil_clause> clauses;
    bytes code;
};
struct cil_stack {
    std::uint16_t maximum{};
    std::vector<va_cil_entry> entries;
};
struct cil_method {
    profile dialect{};
    bytes data;

    status token_sites(std::vector<va_cil_token_site> &out) const {
        std::size_t n{};
        auto rc=va_cil_method_token_sites(dialect,detail::span(data),nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_cil_token_site> staged(n);
        if (n) rc=va_cil_method_token_sites(dialect,detail::span(data),staged.data(),n,&n);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    status replace_tokens(const std::vector<std::uint32_t> &values, cil_method &out) const {
        auto rc=detail::replacement(out.data,[&](std::uint8_t *dst,std::size_t cap,std::size_t *len) {
            return va_cil_method_replace_tokens(dialect,detail::span(data),values.data(),
                                                values.size(),dst,cap,len);
        });
        if (rc==VA_OK) out.dialect=dialect;
        return rc;
    }

    status tokens(std::vector<va_cil_token> &out) const {
        std::size_t n{};
        auto rc=va_cil_method_tokens(dialect,detail::span(data),nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_cil_token> staged(n);
        if (n) rc=va_cil_method_tokens(dialect,detail::span(data),staged.data(),n,&n);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }

    status analyze_stack(const va_cil_signature &owner, cil_stack &out,
                         const std::map<std::uint32_t,va_cil_signature> &signatures={},
                         std::int32_t local_count=-1) const {
        std::vector<va_cil_resolution> table;
        table.reserve(signatures.size());
        for (const auto &pair:signatures) table.push_back({pair.first,pair.second});
        va_cil_stack stack{};
        cil_stack staged;
        auto run=[&]() {
            return va_cil_analyze_stack_locals(dialect,detail::span(data),&owner,local_count,
                                               table.data(),table.size(),
                                               staged.entries.data(),staged.entries.size(),&stack);
        };
        auto rc=run();
        if (rc==VA_CAPACITY) {
            staged.entries.resize(stack.reachable);
            rc=run();
        }
        if (rc==VA_OK) {
            staged.maximum=stack.maximum;
            out=std::move(staged);
        }
        return rc;
    }

    status read(cil_metadata &out) const {
        cil_metadata staged;
        auto &m = staged.method;
        m.size = sizeof(m);
        auto rc = va_cil_read(dialect,detail::span(data),&m,nullptr,0,nullptr,0);
        if (rc == VA_CAPACITY) {
            staged.sections.resize(m.sections);
            staged.clauses.resize(m.clauses);
            rc = va_cil_read(dialect,detail::span(data),&m,staged.sections.data(),m.sections,
                             staged.clauses.data(),m.clauses);
        }
        if (rc != VA_OK) return rc;
        staged.code.assign(data.data()+m.code_offset, data.data()+m.code_offset+m.code_len);
        out = std::move(staged);
        return VA_OK;
    }

    status replace_code(const bytes &code, const std::vector<va_offset> &map,
                        cil_method &out, va_cil_branches branches = VA_CIL_PLACED) const {
        auto rc = detail::replacement(out.data,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_cil_replace(dialect,detail::span(data),detail::span(code),
                                  map.data(),map.size(),branches,dst,n,len);
        });
        if (rc == VA_OK) out.dialect = dialect;
        return rc;
    }
};

struct cil_method_info {
    std::uint32_t token{};
    std::uint32_t rva{};
    std::uint16_t impl_flags{};
    std::uint16_t method_flags{};
    std::string name;
    bytes signature;
};

struct cil_pe {
    bytes data;

    status methods(std::vector<cil_method_info> &out) const {
        std::size_t n{};
        auto rc=va_cil_pe_methods(detail::span(data),nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_cil_method_def> raw(n);
        if (n) rc=va_cil_pe_methods(detail::span(data),raw.data(),n,&n);
        if (rc!=VA_OK) return rc;
        std::vector<cil_method_info> staged;
        staged.reserve(n);
        for (std::size_t k=0;k<n;++k) {
            const auto &r=raw[k];
            staged.push_back({
                r.token, r.rva, r.impl_flags, r.method_flags,
                std::string(reinterpret_cast<const char *>(r.name.data), r.name.len),
                bytes(r.signature.data, r.signature.data+r.signature.len),
            });
        }
        out=std::move(staged);
        return VA_OK;
    }
    status method_body(std::uint32_t token_or_rid, bytes &out) const noexcept {
        va_span body{};
        auto rc=va_cil_pe_method_body(detail::span(data),token_or_rid,&body);
        if (rc!=VA_OK) return rc;
        out.assign(body.data,body.data+body.len);
        return VA_OK;
    }
    status method(profile dialect, std::uint32_t token_or_rid, cil_method &out) const {
        bytes body;
        auto rc=method_body(token_or_rid,body);
        if (rc!=VA_OK) return rc;
        out={dialect,std::move(body)};
        return VA_OK;
    }
    status token_name(va_cil_token token, std::string &out) const {
        va_name name{};
        auto rc=va_cil_pe_token_name(detail::span(data),token,&name);
        if (rc!=VA_OK) return rc;
        out.assign(reinterpret_cast<const char *>(name.data),name.len);
        return VA_OK;
    }
    status analyze_method(profile dialect, std::uint32_t token_or_rid, cil_stack &out) const {
        va_cil_stack stack{};
        cil_stack staged;
        auto run=[&]() {
            return va_cil_pe_analyze_method(dialect,detail::span(data),token_or_rid,
                                            staged.entries.data(),staged.entries.size(),&stack);
        };
        auto rc=run();
        if (rc==VA_CAPACITY) {
            staged.entries.resize(stack.reachable);
            rc=run();
        }
        if (rc==VA_OK) {
            staged.maximum=stack.maximum;
            out=std::move(staged);
        }
        return rc;
    }
    status verify_method(profile dialect, std::uint32_t token_or_rid, cil_stack &out,
                         bool strict = false) const {
        va_cil_stack stack{};
        cil_stack staged;
        auto run=[&]() {
            return va_cil_pe_verify_method(dialect,detail::span(data),token_or_rid,
                                           strict ? 1 : 0,staged.entries.data(),
                                           staged.entries.size(),&stack);
        };
        auto rc=run();
        if (rc==VA_CAPACITY) {
            staged.entries.resize(stack.reachable);
            rc=run();
        }
        if (rc==VA_OK) {
            staged.maximum=stack.maximum;
            out=std::move(staged);
        }
        return rc;
    }
};

} // namespace varcha
#endif
