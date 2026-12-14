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

inline bool compatible_abi() noexcept {
    return va_version()==VA_ABI_VERSION && va_instruction_size()==sizeof(va_instruction);
}

inline status defaults(va_target target, profile &out) noexcept {
    return va_default(static_cast<std::uint16_t>(target), &out);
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
inline status extension_hi_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_extension_hi_at, target, key, out);
}
inline status extension_2_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_extension_2_at, target, key, out);
}
inline status option_bit(va_target target, std::string_view key, std::uint64_t &out) noexcept {
    return detail::feature_bit(va_option_at, target, key, out);
}

class decoder;
inline status mips_fp_register(std::uint16_t id, va_mips_register &out) noexcept {
    return va_mips_fp_register(id,&out);
}
inline status mips_fpr(profile p, std::uint8_t index, std::uint16_t bits, std::uint16_t &out) noexcept {
    return va_mips_fpr(p,index,bits,&out);
}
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
inline status cil_parse_signature(const bytes &blob,va_cil_signature &out) noexcept {
    return va_cil_parse_signature({blob.data(),blob.size()},&out);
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
inline status wasm_simd(std::uint32_t subopcode, va_simd_operator &out) noexcept {
    return va_wasm_simd(subopcode, &out);
}
inline status wasm_atomic(std::uint32_t subopcode, va_atomic_operator &out) noexcept {
    return va_wasm_atomic(subopcode, &out);
}
inline status wasm_gc(std::uint32_t subopcode, va_wasm_gc_operator &out) noexcept {
    return va_wasm_gc(subopcode, &out);
}
class instruction {
    // Both the original span and any edited byte operands refer into this owner.
    std::shared_ptr<const bytes> owner_;
    va_instruction value_{};
    friend class decoder;
    friend status arm_mops_decode_group(profile,const bytes &,std::array<instruction,3>&,
                                        std::uint64_t,bool,std::size_t *);
    friend struct lua_chunk;
    friend struct jit_chunk;
    friend struct evm;
    friend struct cil;
    friend struct wasm;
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
public:
    instruction() noexcept { value_.size = sizeof(value_); }
    instruction(profile p, std::uint32_t code) noexcept : instruction() {
        value_.profile = p;
        value_.code = code;
        value_.available = 1;
    }
    const va_instruction &view() const noexcept { return value_; }
    va_instruction &edit() noexcept { return value_; }
    status evm_value(std::uint8_t (&out)[32]) const noexcept {
        return va_evm_value(&value_,out);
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
    status wasm_depths(std::vector<std::uint32_t> &out) const {
        return operand_list(out,va_wasm_depths);
    }
    status with_wasm_depths(const std::vector<std::uint32_t> &values, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_wasm_with_depths(&value_,values.data(),values.size(),storage,cap,n,result);
        });
    }
    status with_wasm_labels(const std::vector<std::uint32_t> &scope,
                            const std::vector<std::uint32_t> &targets, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_wasm_with_labels(&value_,scope.data(),scope.size(),targets.data(),
                                       targets.size(),storage,cap,n,result);
        });
    }
    status wasm_remap(const std::vector<va_wasm_index_edit> &edits, instruction &out) const {
        return cil_payload(this,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_wasm_remap(&value_,edits.data(),edits.size(),storage,cap,n,result);
        });
    }
    status wasm_gc_immediate(va_wasm_gc_immediate &out) const noexcept {
        return va_wasm_gc_immediate_of(&value_,&out);
    }
    status wasm_catches(std::vector<va_wasm_catch> &out) const {
        return operand_list(out,va_wasm_catches);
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
    status x86_conditional(std::uint32_t rflags, va_x86_condition &out) const noexcept {
        return va_x86_conditional(&value_, rflags, &out);
    }
    status x86_conditional_move(std::uint32_t rflags, va_effects &out) const noexcept {
        return va_x86_conditional_move(&value_,rflags,&out);
    }
    status mips_fcsr_effects(va_mips_fcsr &out) const noexcept {
        return va_mips_fcsr_effects(&value_,&out);
    }
    status mips_fp_effects(va_mips_fp &out) const noexcept {
        return va_mips_fp_effects(&value_,&out);
    }
    status mips16_effects(va_mips16_access &out) const noexcept {
        return va_mips16_effects(&value_,&out);
    }
    status mips_standard_effects(va_mips_standard_access &out) const noexcept {
        return va_mips_standard_effects(&value_,&out);
    }
    status mips_micro_effects(va_mips_micro_access &out) const noexcept {
        return va_mips_micro_effects(&value_,&out);
    }
    status mips16e2_effects(va_mips16e2_detail &out) const noexcept {
        return va_mips16e2_effects(&value_,&out);
    }
    status x87_stack(va_x87_stack_effect &out) const noexcept {
        std::uint32_t effect{};
        auto rc = va_x87_stack(&value_, &effect);
        if (rc == VA_OK) out = static_cast<va_x87_stack_effect>(effect);
        return rc;
    }
    status power_integer_effects(va_power_integer &out) const noexcept {
        return va_power_integer_effects(&value_, &out);
    }
    status power_branch_info(va_power_branch_info &out) const noexcept {
        return va_power_branch_query(&value_,&out);
    }
    status power_alu_info(va_power_alu_info &out) const noexcept {
        return va_power_alu_query(&value_, &out);
    }
    status power_extended_info(va_power_extended_info &out) const noexcept {
        return va_power_extended_query(&value_, &out);
    }
    status power_system_info(va_power_system_info &out) const noexcept {
        return va_power_system_query(&value_, &out);
    }
    status power_fp_effects(va_power_fp &out) const noexcept {
        return va_power_fp_effects(&value_, &out);
    }
    status power_vector_effects(va_power_vector &out) const noexcept {
        return va_power_vector_effects(&value_, &out);
    }
    status power_vle_context(va_power_vle_context &out) const noexcept {
        return va_power_vle_context_query(&value_, &out);
    }
    status power_atomic_info(va_power_atomic_info &out) const noexcept {
        return va_power_atomic_query(&value_, &out);
    }
    status power_mma_info(va_power_mma_info &out) const noexcept {
        return va_power_mma_query(&value_, &out);
    }
    status arm_vector_effects(va_arm_vector &out) const noexcept {
        return va_arm_vector_effects(&value_, &out);
    }
    status arm_mixed_form(va_arm_mixed_form &out) const noexcept {
        return va_arm_mixed_query(&value_,&out);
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
    status arm_system_op(va_arm_system_op &out) const noexcept {
        return va_arm_system_op_query(&value_,&out);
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
    status arm_mops_info(va_arm_mops_info &out) const noexcept {
        return va_arm_mops_query(&value_,&out);
    }
    status arm_mte_info(va_arm_mte_info &out) const noexcept {
        return va_arm_mte_query(&value_,&out);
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
    status arm_mstate_info(va_arm_mstate_info &out) const noexcept {
        return va_arm_mstate_query(&value_,&out);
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
    status arm_load_info(va_arm_load_info &out) const noexcept {
        return va_arm_load_query(&value_,&out);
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
    status arm_atomic_info(va_arm_atomic_info &out) const noexcept {
        return va_arm_atomic_query(&value_, &out);
    }
    status arm_transfer_info(va_arm_transfer_info &out) const noexcept {
        return va_arm_transfer_query(&value_, &out);
    }
    status arm_table_target(std::uint16_t entry, std::uint32_t &out) const noexcept {
        return va_arm_table_target(&value_, entry, &out);
    }
    status arm_amx_effects(va_arm_amx &out) const noexcept {
        return va_arm_amx_effects(&value_, &out);
    }
    status arm_amx_transfer(std::uint64_t xt_value, va_arm_amx_memory &out) const noexcept {
        return va_arm_amx_transfer(&value_, xt_value, &out);
    }
    status x86_usage(va_x86_usage_info &info, std::vector<va_x86_use> &out) const {
        return operand_list(out, [&info](const va_instruction *view, va_x86_use *dst,
                                       std::size_t capacity, std::size_t *needed) {
            return va_x86_usage(view, &info, dst, capacity, needed);
        });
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
    status render(formatted &out, const format_options &options = {}) const {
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
        va_render_counts counts{};
        auto rc = va_render(&value_,&opts,nullptr,0,nullptr,0,&counts);
        if (rc != VA_OK && rc != VA_CAPACITY) return rc;
        formatted staged;
        staged.text.resize(counts.bytes);
        staged.tokens.resize(counts.tokens);
        rc = va_render(&value_,&opts,reinterpret_cast<std::uint8_t *>(staged.text.data()),
                       staged.text.size(),staged.tokens.data(),staged.tokens.size(),&counts);
        if (rc == VA_OK) out = std::move(staged);
        return rc;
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

namespace power {
using masks = va_power_mma_masks;
using spr = va_power_spr;
inline status system_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_system_at(index,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status system_select(std::string_view name, std::uint32_t &code) noexcept {
    return va_power_system_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},&code);
}
inline status system_make(profile p, std::uint64_t ip, std::uint32_t code,
                          std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_system_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status spr_at(std::size_t index, spr &out) noexcept {
    return va_power_spr_at(index,&out);
}
inline status spr_query(std::uint16_t number, spr &out) noexcept {
    return va_power_spr_query(number,&out);
}
inline status spr_select(std::string_view name, bool write, spr &out) noexcept {
    return va_power_spr_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},write,&out);
}
inline status spr_make(profile p, std::uint64_t ip, std::uint16_t number, bool write,
                       std::uint8_t gpr, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_spr_make(p,ip,number,write,gpr,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status classic_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_classic_at(index,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status classic_select(std::string_view name, bool prefix_relative, std::uint32_t &code) noexcept {
    return va_power_classic_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},prefix_relative,&code);
}
inline status classic_make(profile p, std::uint64_t ip, std::uint32_t code,
                           std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_classic_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status extended_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_extended_at(index,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status extended_select(std::string_view name, std::uint32_t &code) noexcept {
    return va_power_extended_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},&code);
}
inline status extended_make(profile p, std::uint64_t ip, std::uint32_t code,
                            std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_extended_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status alu_at(std::size_t index, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_alu_at(index,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status alu_select(std::string_view name, std::uint32_t &code) noexcept {
    return va_power_alu_select(
        {reinterpret_cast<const std::uint8_t *>(name.data()),name.size()},&code);
}
inline status alu_make(profile p, std::uint64_t ip, std::uint32_t code,
                       std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_alu_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status vle_make(profile p, std::uint64_t ip, std::uint32_t code,
                       std::initializer_list<operand> args, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_vle_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status vle_branch(profile p, std::uint64_t ip, std::uint64_t target, va_power_vle_width width,
                         va_power_vle_condition condition, std::uint8_t bi, bool link,
                         instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_vle_branch(p,ip,target,width,condition,bi,link,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status atomic(profile p, std::uint64_t ip, va_power_atomic_op op, std::uint8_t rt_rs,
                     std::uint8_t ra, va_power_atomic_function function, instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_atomic(p,ip,op,rt_rs,ra,function,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status move_acc(profile p, std::uint64_t ip, va_power_move op, std::uint8_t acc,
                       instruction &out) noexcept {
    instruction staged;
    auto rc=va_power_move_acc(p,ip,op,acc,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status ger(profile p, std::uint64_t ip, va_power_ger_op op, std::uint8_t acc,
                  std::uint8_t xa, std::uint8_t xb, instruction &out,
                  const masks *mask=nullptr) noexcept {
    instruction staged;
    auto rc=va_power_ger(p,ip,op,acc,xa,xb,mask,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
}

class decoder {
    profile profile_;
    std::shared_ptr<const bytes> input_;
    va_cursor cursor_{};
    status last_ = VA_OK;
    std::size_t slots(std::size_t limit) const noexcept {
        const auto n = input_->size() - cursor_.position;
        if (!limit) return 0;
        if (!n) return 1;
        return n < limit ? n : limit;
    }
public:
    decoder(profile p, bytes input, std::uint64_t ip = 0)
        : profile_(p), input_(std::make_shared<const bytes>(std::move(input))) {
        cursor_.ip = ip;
    }
    va_cursor cursor() const noexcept { return cursor_; }
    status last_status() const noexcept { return last_; }
    status next(instruction &result) noexcept {
        va_instruction view{};
        view.size = sizeof(view);
        std::size_t more = 0;
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        last_ = va_step(profile_, ptr, n, 1, &cursor_, &view, &more);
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
        std::size_t written = 0, needed = 0;
        last_ = va_batch(profile_, ptr, n, 1, &cursor_, native.data(), sizeof(va_instruction),
                         cap, &written, &needed);
        for (std::size_t k=0; k<written; ++k) {
            staged[k].owner_ = input_;
            staged[k].value_ = native[k];
        }
        staged.resize(written);
        out.swap(staged);
        return last_;
    }
    status scan(std::vector<summary> &out, std::size_t limit = 256) {
        const auto cap = slots(limit);
        out.resize(cap);
        const auto n = input_->size() - cursor_.position;
        const auto ptr = n ? input_->data() + cursor_.position : nullptr;
        std::size_t written = 0, needed = 0;
        last_ = va_scan(profile_, ptr, n, 1, &cursor_, out.data(), sizeof(summary),
                        cap, &written, &needed);
        out.resize(written);
        return last_;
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
            items.push_back({static_cast<std::uint32_t>(s.kind), s.label,
                s.operand_index, s.alignment, s.fill, &s.insn.view(),
                s.payload.data(), s.payload.size()});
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
struct evm {
    static status dependency(const instruction &source,std::uint8_t &kind) noexcept {
        return va_evm_dependency(&source.value_,&kind);
    }
    static status declare_jump(const instruction &source,instruction &out,bool automatic=false) noexcept {
        instruction staged;
        auto rc=va_evm_declare_jump(&source.value_,automatic,&staged.value_);
        if (rc==VA_OK) {
            staged.owner_=source.owner_;
            out=std::move(staged);
        }
        return rc;
    }
    static status opcode(profile p, std::uint8_t code, va_evm_op &out) noexcept {
        return va_evm_opcode(p,code,&out);
    }
    static status make(profile p, va_evm_kind kind, std::uint64_t value,
                       instruction &out, std::uint8_t width=0) noexcept {
        instruction staged;
        auto rc=va_evm_make(p,kind,value,width,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status push(profile p, bytes payload, instruction &out, bool minimal=false) {
        instruction staged;
        staged.owner_=std::make_shared<const bytes>(std::move(payload));
        auto rc=va_evm_push(p,staged.owner_->data(),staged.owner_->size(),minimal,&staged.value_);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static bool is_jumpdest(const bytes &code, std::size_t offset) noexcept {
        std::uint8_t answer{};
        return va_evm_is_jumpdest(code.data(),code.size(),offset,&answer)==VA_OK && answer;
    }
};
inline status arm_z(std::uint8_t index, operand &out) noexcept {
    return va_arm_sve_register(index,0,&out);
}
inline status arm_p(std::uint8_t index, operand &out) noexcept {
    return va_arm_sve_register(index,1,&out);
}
inline status mips_micro_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                              instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips_micro_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips_micro_multiple(profile p, std::uint32_t code, std::uint32_t mask,
                                  std::uint8_t base, std::int16_t displacement, instruction &out,
                                  std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips_micro_multiple(p,ip,code,mask,base,displacement,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips_standard_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                                 instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips_standard_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips_pc_relative(profile p, std::uint32_t code, std::uint8_t rt, std::uint64_t target,
                               instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips_pc_relative(p,ip,code,rt,target,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips_bank_id(va_mips_bank bank, std::uint8_t index, std::uint16_t &out) noexcept {
    return va_mips_bank_id(static_cast<std::uint16_t>(bank),index,&out);
}
inline status mips_bank_register(std::uint16_t id, va_mips_bank &bank, std::uint8_t &index) noexcept {
    std::uint16_t value = 0;
    auto rc = va_mips_bank_register(id,&value,&index);
    if (rc == VA_OK) bank = static_cast<va_mips_bank>(value);
    return rc;
}
inline status mips16_form_at(std::size_t index, va_mips16_form_info &out) noexcept {
    return va_mips16_form_at(index,&out);
}
inline status mips16e2_form_at(std::size_t index, va_mips16e2_form_info &out) noexcept {
    return va_mips16e2_form_at(index,&out);
}
inline status mips16e2_example(profile p, std::uint32_t code, instruction &out,
                               std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16e2_example(p,ip,code,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_make(profile p, std::uint32_t code, std::initializer_list<operand> args,
                          instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16_make(p,ip,code,args.begin(),args.size(),&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_branch(profile p, std::uint64_t target, va_mips16_test test, std::uint8_t reg,
                            bool extended, instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16_branch(p,ip,target,static_cast<std::uint8_t>(test),reg,extended,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_jump(profile p, std::uint64_t target, bool exchange, instruction &out,
                          std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16_jump(p,ip,target,exchange,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_register_jump(profile p, std::uint8_t source, bool link, bool no_delay,
                                   instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16_register_jump(p,ip,source,link,no_delay,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_stack(profile p, va_mips16_frame frame, bool restore, bool extended,
                           instruction &out, std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_mips16_stack(p,ip,frame,restore,extended,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
inline status mips16_with_slot(const instruction &jump, std::uint32_t code,
                               std::initializer_list<operand> args, instruction &out_jump,
                               instruction &out_slot) noexcept {
    if (&out_jump == &out_slot) return VA_ARGUMENT;
    instruction head, slot;
    auto rc = va_mips16_with_slot(&jump.view(),code,args.begin(),args.size(),&head.edit(),&slot.edit());
    if (rc == VA_OK) {
        out_jump = std::move(head);
        out_slot = std::move(slot);
    }
    return rc;
}
inline status arm_hint_make(profile p, std::uint8_t selector, instruction &out,
                            std::uint64_t ip = 0) noexcept {
    instruction staged;
    auto rc = va_arm_hint_make(p,ip,selector,&staged.edit());
    if (rc == VA_OK) out = std::move(staged);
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
inline status arm_integer_at(std::size_t index, va_arm_integer_form &out) noexcept {
    return va_arm_integer_at(index,&out);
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
namespace x86 {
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
inline status segment(std::uint8_t index, operand &out) noexcept {
    return va_x86_segment(index, &out);
}
inline status gpr(std::uint8_t index, std::uint16_t width, operand &out) noexcept {
    return va_x86_gpr(index, width, &out);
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
inline status select(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                     instruction &out, std::uint32_t flags=0) noexcept {
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()), mnemonic.size()};
    instruction staged;
    auto rc = va_x86_select(p, name, args.begin(), args.size(), flags, &staged.edit());
    if (rc == VA_OK) out = std::move(staged);
    return rc;
}
class assembler {
    profile profile_;
    status valid_;
    std::vector<item> items_;
public:
    explicit assembler(profile p) noexcept : profile_(p) {
        instruction test;
        valid_ = select(p, "nop", {}, test);
    }
    status profile_status() const noexcept { return valid_; }
    std::size_t size() const noexcept { return items_.size(); }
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
    status branch(std::string_view mnemonic, std::uint32_t label, std::uint32_t flags=0) {
        if (valid_ != VA_OK) return valid_;
        instruction i;
        auto rc = select(profile_, mnemonic, {target(0)}, i, flags);
        if (rc == VA_OK) items_.push_back(item::reference(std::move(i), 0, label));
        return rc;
    }
    status bind(std::uint32_t label) { return append(item::bind(label)); }
    status append(item statement) {
        if (valid_ != VA_OK) return valid_;
        if (statement.kind == VA_INSTRUCTION || statement.kind == VA_REFERENCE) {
            const auto &p = statement.insn.view().profile;
            if (p.reserved || p.target != profile_.target || p.mode != profile_.mode ||
                p.options != profile_.options || p.extensions != profile_.extensions ||
                p.extensions_hi != profile_.extensions_hi ||
                p.extensions_2 != profile_.extensions_2) return VA_PROFILE;
        }
        items_.push_back(std::move(statement));
        return VA_OK;
    }
    status snapshot(std::uint64_t base, block &out) const {
        if (valid_ != VA_OK) return valid_;
        out = {base, items_};
        return VA_OK;
    }
    status assemble(std::uint64_t base, result &out, va_branch_policy policy=VA_WIDEN,
                    const std::vector<va_symbol> &symbols={}) const {
        if (valid_ != VA_OK) return valid_;
        return varcha::assemble({{base, items_}}, out, policy, symbols);
    }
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
                         const std::map<std::uint32_t,va_cil_signature> &signatures={}) const {
        std::vector<va_cil_resolution> table;
        table.reserve(signatures.size());
        for (const auto &pair:signatures) table.push_back({pair.first,pair.second});
        va_cil_stack stack{};
        cil_stack staged;
        auto run=[&]() {
            return va_cil_analyze_stack(dialect,detail::span(data),&owner,table.data(),table.size(),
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

struct wasm {
    static status operators(profile p, std::vector<va_wasm_operator> &out) {
        std::size_t n=0;
        auto rc=va_wasm_operators(p,nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<va_wasm_operator> staged(n);
        rc=va_wasm_operators(p,staged.data(),staged.size(),&n);
        if (rc==VA_OK) out=std::move(staged);
        return rc;
    }
    static status select(profile p, std::string_view name, const std::vector<operand> &args,
                         instruction &out, std::int32_t code=-1) {
        va_name key{reinterpret_cast<const std::uint8_t *>(name.data()),name.size()};
        return instruction::cil_payload(nullptr,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_wasm_select(p,key,code,args.data(),args.size(),storage,cap,n,result);
        });
    }
    static status br_table(profile p, const std::vector<std::uint32_t> &arms,
                           std::uint32_t default_depth, instruction &out) {
        return instruction::cil_payload(nullptr,out,[&](auto storage,auto cap,auto n,auto result) {
            return va_wasm_br_table(p,arms.data(),arms.size(),default_depth,storage,cap,n,result);
        });
    }
    // Keep an owner for any variable operands without attaching a source
    // location to the constructed instruction.
    static status from_encoding(profile p, bytes wire, instruction &out) {
        instruction staged;
        auto owner=std::make_shared<const bytes>(std::move(wire));
        auto rc=va_wasm_from_encoding(p,detail::span(*owner),&staged.value_);
        if (rc!=VA_OK) return rc;
        staged.owner_=std::move(owner);
        out=std::move(staged);
        return VA_OK;
    }
    static constexpr va_wasm_heap heap(va_wasm_reference kind, bool nullable=false) noexcept {
        return {static_cast<std::uint32_t>(kind),0,nullable ? 1u : 0u};
    }
    static constexpr va_wasm_heap type_heap(std::uint32_t index, bool nullable=false) noexcept {
        return {0,index,nullable ? 1u : 0u};
    }
    static status gc(profile p, std::uint32_t subopcode, const va_wasm_gc_immediate &arg,
                     instruction &out) {
        bytes wire;
        auto rc=detail::replacement(wire,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_wasm_gc_make(p,subopcode,arg,dst,n,len);
        });
        if (rc!=VA_OK) return rc;
        return from_encoding(p,std::move(wire),out);
    }
    static status ref_eq(profile p, instruction &out) {
        bytes wire;
        auto rc=detail::replacement(wire,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_wasm_ref_eq(p,dst,n,len);
        });
        if (rc!=VA_OK) return rc;
        return from_encoding(p,std::move(wire),out);
    }
    static status try_table(profile p, const va_operand &block,
                            const std::vector<va_wasm_catch> &clauses, instruction &out) {
        return build(p,31,block,clauses,out);
    }
    static status try_table(profile p, std::int64_t block,
                            const std::vector<va_wasm_catch> &clauses, instruction &out) {
        va_operand type{};
        type.kind=VA_SIGNED;
        type.value=static_cast<std::uint64_t>(block);
        return try_table(p,type,clauses,out);
    }
    static status throw_tag(profile p, std::uint32_t tag, instruction &out) {
        va_operand arg{};
        arg.kind=VA_INDEX;
        arg.value=tag;
        return build(p,8,arg,{},out);
    }
    static status throw_ref(profile p, instruction &out) {
        return build(p,10,{},{},out);
    }
private:
    static status build(profile p, std::uint32_t code, va_operand arg,
                        const std::vector<va_wasm_catch> &clauses, instruction &out) {
        bytes wire;
        auto rc=detail::replacement(wire,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_wasm_exception(p,code,arg,clauses.data(),clauses.size(),dst,n,len);
        });
        if (rc!=VA_OK) return rc;
        return from_encoding(p,std::move(wire),out);
    }
};

struct wasm_metadata {
    va_wasm_module module{};
    std::vector<va_wasm_section> sections;
    std::vector<va_wasm_body> bodies;
};

struct wasm_module {
    profile dialect{};
    bytes data;

    // Framing only. Offsets in both arrays refer to this module's data.
    status read(wasm_metadata &out) const {
        wasm_metadata staged;
        auto &m = staged.module;
        m.size = sizeof(m);
        auto rc = va_wasm_read(dialect,detail::span(data),&m,nullptr,0,nullptr,0);
        if (rc == VA_CAPACITY) {
            staged.sections.resize(m.sections);
            staged.bodies.resize(m.bodies);
            rc = va_wasm_read(dialect,detail::span(data),&m,staged.sections.data(),m.sections,
                              staged.bodies.data(),m.bodies);
        }
        if (rc == VA_OK) out = std::move(staged);
        return rc;
    }

    status check_body(std::uint32_t index) const noexcept {
        return va_wasm_check_body(dialect,detail::span(data),index);
    }
    status validate(va_wasm_diagnostic *diagnostic = nullptr) const noexcept {
        return va_wasm_validate(dialect,detail::span(data),diagnostic);
    }
    status tag_types(std::vector<std::uint32_t> &out) const {
        std::size_t n{};
        auto rc=va_wasm_tag_types(dialect,detail::span(data),nullptr,0,&n);
        if (rc!=VA_CAPACITY && rc!=VA_OK) return rc;
        std::vector<std::uint32_t> staged(n);
        if (n) rc=va_wasm_tag_types(dialect,detail::span(data),staged.data(),n,&n);
        if (rc==VA_OK) out.swap(staged);
        return rc;
    }
    status replace_tags_checked(const std::vector<std::uint32_t> &types, wasm_module &out,
                                va_wasm_diagnostic *diagnostic = nullptr) const {
        auto rc=detail::replacement(out.data,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_wasm_replace_tags(dialect,detail::span(data),types.data(),types.size(),
                                        dst,n,len,diagnostic);
        });
        if (rc==VA_OK) out.dialect=dialect;
        return rc;
    }
    status replace_checked(std::uint32_t index, const bytes &expression, wasm_module &out,
                           va_wasm_diagnostic *diagnostic = nullptr) const {
        return replace(index, expression, out, VA_WASM_TYPED, diagnostic);
    }
    status replace_expression(std::uint32_t index, const bytes &expression, wasm_module &out) const {
        return replace(index, expression, out, VA_WASM_STRUCTURE, nullptr);
    }
private:
    status replace(std::uint32_t index, const bytes &expression, wasm_module &out,
                   va_wasm_check mode, va_wasm_diagnostic *diagnostic) const {
        auto rc = detail::replacement(out.data,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_wasm_replace(dialect,detail::span(data),index,detail::span(expression),
                                   mode,dst,n,len,diagnostic);
        });
        if (rc == VA_OK) out.dialect = dialect;
        return rc;
    }
};

struct lua_row {
    instruction value;
    std::size_t line{};
    bool has_line{};
};
struct lua_prototype {
    va_lua_proto info{};
    std::vector<va_lua_constant> constants;
    std::vector<std::size_t> children;
    std::vector<va_span> names;
    std::vector<va_lua_local> locals;
    std::vector<lua_row> rows;
private:
    std::shared_ptr<const bytes> owner_;
    friend struct lua_chunk;
};
struct lua_chunk {
    explicit lua_chunk(bytes input = {}) : data_(std::make_shared<const bytes>(std::move(input))) {}
    const bytes &data() const noexcept { return *data_; }

    // Both the metadata and each instruction keep the backing chunk alive.
    status read(std::size_t index, lua_prototype &out) const {
        lua_prototype staged;
        auto &m = staged.info;
        m.size = sizeof(m);
        auto rc = va_lua_read(detail::span(data()),index,&m,nullptr);
        if (rc != VA_OK) return rc;
        staged.owner_ = data_;
        staged.constants.resize(m.constants);
        staged.children.resize(m.children);
        staged.names.resize(m.names);
        staged.locals.resize(m.locals);
        std::vector<va_lua_row> rows(m.rows);
        va_lua_tables tables{staged.constants.data(),m.constants,staged.children.data(),m.children,
            staged.names.data(),m.names,staged.locals.data(),m.locals,rows.data(),m.rows};
        rc = va_lua_read(detail::span(data()),index,&m,&tables);
        if (rc != VA_OK) return rc;
        staged.rows.reserve(rows.size());
        for (const auto &row:rows) {
            instruction i;
            i.owner_ = data_;
            i.value_ = row.instruction;
            staged.rows.push_back({std::move(i),row.line,row.has_line!=0});
        }
        out = std::move(staged);
        return VA_OK;
    }

    status capture(std::size_t index, std::size_t slot, va_lua_capture &out,
                   std::size_t site = SIZE_MAX) const noexcept {
        return va_lua_capture_at(detail::span(data()),index,site,slot,&out);
    }

    status arithmetic(std::size_t index, std::size_t offset, va_lua_arithmetic_info &out) const noexcept {
        return va_lua_arithmetic(detail::span(data()),index,offset,&out);
    }

    status for_loop(std::size_t index, std::size_t offset, va_lua_for_loop_info &out) const noexcept {
        return va_lua_for_loop(detail::span(data()),index,offset,&out);
    }

    status word_lines(std::size_t index, std::vector<std::size_t> &out) const {
        std::size_t count{};
        auto rc = va_lua_word_lines(detail::span(data()),index,nullptr,0,&count);
        if (rc != VA_CAPACITY && rc != VA_OK) return rc;
        std::vector<std::size_t> staged(count);
        if (count) {
            rc = va_lua_word_lines(detail::span(data()),index,staged.data(),staged.size(),&count);
            if (rc != VA_OK) return rc;
            if (count != staged.size()) return VA_CONTEXT;
        }
        out.swap(staged);
        return VA_OK;
    }

    status splice_with_debug(std::size_t index, std::size_t start, std::size_t end,
                             const bytes &code, const std::vector<std::size_t> &lines,
                             lua_chunk &out) const {
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_lua_splice_with_debug(detail::span(data()),index,start,end,detail::span(code),
                                            lines.data(),lines.size(),dst,n,len);
        });
        if (rc == VA_OK) out = lua_chunk(std::move(result));
        return rc;
    }

    status rewrite_with_debug(std::size_t index, const bytes &code, const std::vector<std::size_t> &lines,
                              const std::vector<va_lua_local> &locals, lua_chunk &out) const {
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_lua_rewrite_with_debug(detail::span(data()),index,detail::span(code),
                                             lines.data(),lines.size(),locals.data(),locals.size(),dst,n,len);
        });
        if (rc == VA_OK) out = lua_chunk(std::move(result));
        return rc;
    }

    status splice(std::size_t index, std::size_t start, std::size_t end,
                  const bytes &code, lua_chunk &out, va_lua_debug policy = VA_LUA_PRESERVE) const {
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_lua_splice(detail::span(data()),index,start,end,detail::span(code),
                                 policy,dst,n,len);
        });
        if (rc == VA_OK) out = lua_chunk(std::move(result));
        return rc;
    }
private:
    std::shared_ptr<const bytes> data_;
};

inline status jit_patch(profile runtime, std::uint32_t word, va_jit_patch_info &out) noexcept {
    return va_jit_patch(runtime,word,&out);
}
inline status jit_recover_snapshot(profile runtime, bool fr2, const bytes &snapshot,
                                   const std::vector<va_jit_trace_start> &starts, bytes &out) {
    return detail::replacement(out,[&](std::uint8_t *p,std::size_t n,std::size_t *size) {
        return va_jit_recover_snapshot(runtime,fr2,detail::span(snapshot),starts.data(),
                                        starts.size(),p,n,size);
    });
}

struct jit_prototype {
    va_jit_proto info{};
    std::vector<va_jit_value> gc, numbers, entries;
    std::vector<std::size_t> children;
    std::vector<va_jit_upvalue> upvalues;
    std::vector<va_jit_local> locals;
    std::vector<lua_row> rows;
private:
    std::shared_ptr<const bytes> owner_;
    friend struct jit_chunk;
};

// Native PCs include LuaJIT's implicit PC 0 header. The snapshot owns names.
struct jit_debug_local {
    bytes name;
    std::size_t start_pc{}, end_pc{};
    bool special{};
};
struct jit_debug_info {
    std::size_t first_line{}, line_span{};
    std::vector<std::size_t> lines;
    std::vector<bytes> upvalue_names;
    std::vector<jit_debug_local> locals;
};

struct jit_chunk {
    explicit jit_chunk(bytes input = {}) : data_(std::make_shared<const bytes>(std::move(input))) {}
    const bytes &data() const noexcept { return *data_; }

    status recover_snapshot(std::size_t index, profile runtime, const bytes &snapshot,
                            const std::vector<va_jit_trace_start> &starts, bytes &out) const {
        return detail::replacement(out,[&](std::uint8_t *p,std::size_t n,std::size_t *size) {
            return va_jit_snapshot_for(runtime,detail::span(data()),index,detail::span(snapshot),
                                       starts.data(),starts.size(),p,n,size);
        });
    }

    // The root is last in a LuaJIT binary dump. Child references in gc
    // carry absolute postorder indexes suitable for read().
    status root(jit_prototype &out) const { return read(SIZE_MAX,out); }
    status read(std::size_t index, jit_prototype &out) const {
        jit_prototype staged;
        auto &m = staged.info;
        m.size = sizeof(m);
        auto rc = va_jit_read(detail::span(data()),index,&m,nullptr);
        if (rc != VA_OK) return rc;
        staged.owner_ = data_;
        staged.gc.resize(m.gc_count);
        staged.numbers.resize(m.numbers);
        staged.entries.resize(m.entries);
        staged.children.resize(m.children);
        staged.upvalues.resize(m.upvalues);
        staged.locals.resize(m.locals);
        std::vector<va_jit_row> rows(m.rows);
        va_jit_tables tables{staged.gc.data(),m.gc_count,staged.numbers.data(),m.numbers,
            staged.entries.data(),m.entries,staged.children.data(),m.children,
            staged.upvalues.data(),m.upvalues,staged.locals.data(),m.locals,rows.data(),m.rows};
        rc = va_jit_read(detail::span(data()),index,&m,&tables);
        if (rc != VA_OK) return rc;
        staged.rows.reserve(rows.size());
        for (const auto &row:rows) {
            instruction i;
            i.owner_ = data_;
            i.value_ = row.instruction;
            staged.rows.push_back({std::move(i),row.line,row.has_line!=0});
        }
        out = std::move(staged);
        return VA_OK;
    }

    status for_loop(std::size_t index, std::size_t offset, va_jit_for_loop_info &out) const noexcept {
        return va_jit_for_loop(detail::span(data()),index,offset,&out);
    }

    // A missing packed debug section returns VA_CONTEXT. Use read() to
    // inspect a stripped prototype, or supply all fields for a new section.
    status debug_info(std::size_t index, jit_debug_info &out) const {
        jit_prototype p;
        auto rc = read(index,p);
        if (rc != VA_OK) return rc;
        if (!p.info.has_debug) return VA_CONTEXT;
        std::vector<va_jit_debug_local> locals(p.info.locals);
        std::size_t needed{};
        rc = va_jit_debug_locals(detail::span(data()),index,locals.data(),locals.size(),&needed);
        if (rc != VA_OK) return rc;
        if (needed != locals.size()) return VA_CONTEXT;
        jit_debug_info result;
        result.first_line = p.info.first_line;
        result.line_span = p.info.last_line - p.info.first_line;
        result.lines.reserve(p.rows.size());
        for (const auto &row:p.rows) result.lines.push_back(row.line);
        auto copy = [](va_span s) { return s.len ? bytes(s.data,s.data+s.len) : bytes{}; };
        for (const auto &uv:p.upvalues) result.upvalue_names.push_back(copy(uv.name));
        for (const auto &l:locals)
            result.locals.push_back({copy(l.name),l.start_pc,l.end_pc,l.special!=0});
        out = std::move(result);
        return VA_OK;
    }

    status splice_with_debug(std::size_t index, std::size_t start, std::size_t end,
                             const bytes &code, const std::vector<std::size_t> &lines,
                             jit_chunk &out) const {
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_jit_splice_with_debug(detail::span(data()),index,start,end,detail::span(code),
                                            lines.data(),lines.size(),dst,n,len);
        });
        if (rc == VA_OK) out = jit_chunk(std::move(result));
        return rc;
    }

    status rewrite_with_debug(std::size_t index, const bytes &code, const jit_debug_info &info,
                              jit_chunk &out) const {
        std::vector<va_span> names;
        for (const auto &name:info.upvalue_names) names.push_back(detail::span(name));
        std::vector<va_jit_debug_local> locals;
        for (const auto &l:info.locals)
            locals.push_back({detail::span(l.name),l.start_pc,l.end_pc,std::uint8_t(l.special)});
        va_jit_debug_info debug{info.first_line,info.line_span,info.lines.data(),info.lines.size(),
                               names.data(),names.size(),locals.data(),locals.size()};
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_jit_rewrite_with_debug(detail::span(data()),index,detail::span(code),
                                             &debug,dst,n,len);
        });
        if (rc == VA_OK) out = jit_chunk(std::move(result));
        return rc;
    }

    status splice(std::size_t index, std::size_t start, std::size_t end,
                  const bytes &code, jit_chunk &out, va_lua_debug policy = VA_LUA_PRESERVE) const {
        bytes result;
        auto rc = detail::replacement(result,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
            return va_jit_splice(detail::span(data()),index,start,end,detail::span(code),
                                 policy,dst,n,len);
        });
        if (rc == VA_OK) out = jit_chunk(std::move(result));
        return rc;
    }
private:
    std::shared_ptr<const bytes> data_;
};

inline status python_opcode(profile p, std::uint32_t code, va_python_opcode &out) noexcept {
    return va_python_opcode_info(p, code, &out);
}
inline status python_monitoring_event(profile p, std::uint32_t code, std::uint32_t argument,
                                      std::uint32_t &event) noexcept {
    return va_python_monitoring_event(p,code,argument,&event);
}
inline status python_resolve_monitoring(profile p, const bytes &snapshot,
                                        const bytes &baseline, bytes &out,
                                        std::uint64_t ip=0) {
    bytes staged(snapshot.size());
    std::size_t written{};
    auto rc = va_python_resolve_monitoring(p,detail::span(snapshot),detail::span(baseline),
                                            ip,staged.data(),staged.size(),&written);
    if (rc != VA_OK) return rc;
    if (written != staged.size()) return VA_CONTEXT;
    out.swap(staged);
    return VA_OK;
}
inline status python_make(profile p, std::uint32_t code, va_python_arg_kind kind,
                          std::uint64_t value, instruction &out) noexcept {
    instruction staged;
    auto rc=va_python_make(p,code,kind,value,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status python_operand_spec(profile p, std::uint32_t code, va_python_operands &out) noexcept {
    return va_python_operand_spec(p,code,&out);
}
inline status python_compiler_window(profile p, std::uint32_t code, std::uint32_t arg,
                                     va_python_window &out) noexcept {
    return va_python_compiler_window(p,code,arg,&out);
}
inline status python_select(profile p, std::string_view mnemonic, std::initializer_list<operand> args,
                            instruction &out) noexcept {
    instruction staged;
    va_name name{reinterpret_cast<const std::uint8_t *>(mnemonic.data()),mnemonic.size()};
    auto rc=va_python_select(p,name,args.begin(),args.size(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status python_canonical(const instruction &source,instruction &out) noexcept {
    instruction staged;
    auto rc=va_python_canonical(&source.view(),&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status python_compare(profile p, va_python_comparison predicate, instruction &out) noexcept {
    instruction staged;
    auto rc=va_python_compare(p,predicate,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status python_load_attr(profile p, std::uint32_t index, bool method,
                               va_python_receiver receiver, instruction &out) noexcept {
    instruction staged;
    auto rc=va_python_load_attr(p,index,method,receiver,&staged.edit());
    if (rc==VA_OK) out=std::move(staged);
    return rc;
}
inline status python_stack_io(profile p, std::uint32_t code, std::uint32_t oparg,
                              std::int32_t taken, va_python_stack &out) noexcept {
    return va_python_stack_io(p,code,oparg,taken,&out);
}
inline status python_deoptimize_stream(profile p, const bytes &input, bytes &out,
                                       std::uint64_t ip=0) {
    bytes staged(input.size());
    std::size_t written{};
    auto rc = va_python_deoptimize_stream(p,detail::span(input),ip,staged.data(),
                                          staged.size(),&written);
    if (rc != VA_OK) return rc;
    if (written != staged.size()) return VA_CONTEXT;
    out.swap(staged);
    return VA_OK;
}
inline status python_deoptimize(const instruction &input, instruction &out) {
    const auto &src = input.view();
    bytes code;
    auto rc = detail::replacement(code,[&](std::uint8_t *dst,std::size_t n,std::size_t *len) {
        return va_python_deoptimize(&src,dst,n,len);
    });
    if (rc != VA_OK) return rc;
    profile baseline = src.profile;
    baseline.options = 0;
    instruction staged;
    rc = decoder(baseline,std::move(code),src.origin.ip).next(staged);
    if (rc == VA_OK) {
        staged.edit().origin = src.origin;
        out = std::move(staged);
    }
    return rc;
}
struct python_metadata {
    std::size_t instructions{};
    std::vector<va_python_handler> handlers;
    std::vector<va_python_position> positions;
};

struct python_code {
    profile dialect{};
    bytes code, exceptions, locations;
    std::uint32_t first_line{};

    status resolve_monitoring(const bytes &baseline,python_code &out) const {
        python_code staged;
        auto rc = python_resolve_monitoring(dialect,code,baseline,staged.code);
        if (rc != VA_OK) return rc;
        staged.dialect = dialect;
        staged.exceptions = exceptions;
        staged.locations = locations;
        staged.first_line = first_line;
        out = std::move(staged);
        return VA_OK;
    }

    status deoptimize(python_code &out) const {
        python_code staged;
        const auto src = view();
        va_python_counts counts{};
        auto rc = va_python_read(&src,nullptr,0,nullptr,0,&counts);
        if (rc != VA_OK && rc != VA_CAPACITY) return rc;
        rc = python_deoptimize_stream(dialect,code,staged.code);
        if (rc != VA_OK) return rc;
        staged.dialect = dialect;
        staged.dialect.options = 0;
        staged.exceptions = exceptions;
        staged.locations = locations;
        staged.first_line = first_line;
        out = std::move(staged);
        return VA_OK;
    }

    status read(python_metadata &out) const {
        const auto src = view();
        va_python_counts counts{};
        python_metadata staged;
        auto run = [&] {
            return va_python_read(&src, staged.handlers.data(), staged.handlers.size(),
                                  staged.positions.data(), staged.positions.size(), &counts);
        };
        auto rc = run();
        if (rc == VA_CAPACITY) {
            staged.handlers.resize(counts.handlers);
            staged.positions.resize(counts.positions);
            rc = run();
        }
        if (rc == VA_OK) {
            staged.instructions = counts.instructions;
            out = std::move(staged);
        }
        return rc;
    }

    status splice(std::size_t start, std::size_t end, const bytes &replacement, python_code &out) const {
        const auto src = view();
        va_python_splice_sizes sizes{};
        python_code staged;
        auto run = [&] {
            return va_python_splice(&src, start, end, span(replacement),
                                    staged.code.data(), staged.code.size(),
                                    staged.exceptions.data(), staged.exceptions.size(),
                                    staged.locations.data(), staged.locations.size(), &sizes);
        };
        auto rc = run();
        if (rc == VA_CAPACITY) {
            staged.code.resize(sizes.code);
            staged.exceptions.resize(sizes.exceptions);
            staged.locations.resize(sizes.locations);
            rc = run();
        }
        if (rc == VA_OK) {
            staged.dialect = dialect;
            staged.first_line = first_line;
            out = std::move(staged);
        }
        return rc;
    }

    status remap(const bytes &replacement, const std::vector<va_offset> &map, python_code &out) const {
        const auto src = view();
        va_python_sizes sizes{};
        python_code staged;
        auto run = [&] {
            return va_python_remap(&src, span(replacement), map.data(), map.size(),
                                   staged.exceptions.data(), staged.exceptions.size(),
                                   staged.locations.data(), staged.locations.size(), &sizes);
        };
        auto rc = run();
        if (rc == VA_CAPACITY) {
            staged.exceptions.resize(sizes.exceptions);
            staged.locations.resize(sizes.locations);
            rc = run();
        }
        if (rc == VA_OK) {
            staged.dialect = dialect;
            staged.first_line = first_line;
            staged.code = replacement;
            out = std::move(staged);
        }
        return rc;
    }
private:
    static va_span span(const bytes &b) noexcept { return {b.data(),b.size()}; }
    va_python_code view() const noexcept {
        return {dialect,span(code),span(exceptions),span(locations),first_line};
    }
};
} // namespace varcha
#endif
