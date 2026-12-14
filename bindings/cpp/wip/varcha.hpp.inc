// Dormant portions of bindings/cpp/include/varcha.hpp. Preserve source order for future integration.

// Former lines 98..103
inline status mips_fp_register(std::uint16_t id, va_mips_register &out) noexcept {
    return va_mips_fp_register(id,&out);
}
inline status mips_fpr(profile p, std::uint8_t index, std::uint16_t bits, std::uint16_t &out) noexcept {
    return va_mips_fpr(p,index,bits,&out);
}

// Former lines 123..125
inline status cil_parse_signature(const bytes &blob,va_cil_signature &out) noexcept {
    return va_cil_parse_signature({blob.data(),blob.size()},&out);
}

// Former lines 143..151
inline status wasm_simd(std::uint32_t subopcode, va_simd_operator &out) noexcept {
    return va_wasm_simd(subopcode, &out);
}
inline status wasm_atomic(std::uint32_t subopcode, va_atomic_operator &out) noexcept {
    return va_wasm_atomic(subopcode, &out);
}
inline status wasm_gc(std::uint32_t subopcode, va_wasm_gc_operator &out) noexcept {
    return va_wasm_gc(subopcode, &out);
}

// Former lines 159..163
    friend struct lua_chunk;
    friend struct jit_chunk;
    friend struct evm;
    friend struct cil;
    friend struct wasm;

// Former lines 174..201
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

// Former lines 211..276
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

// Former lines 283..300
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

// Former lines 307..336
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

// Former lines 355..370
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

// Former lines 374..382
    status arm_thumb_mem_info(va_arm_thumb_mem_info &out) const noexcept {
        return va_arm_thumb_mem_query(&value_,&out);
    }
    status arm_prefetch_info(va_arm_prefetch_info &out) const noexcept {
        return va_arm_prefetch_query(&value_,&out);
    }
    status arm_status_info(va_arm_status_form &out) const noexcept {
        return va_arm_status_query(&value_,&out);
    }

// Former lines 401..424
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

// Former lines 469..474
    status arm_transfer_info(va_arm_transfer_info &out) const noexcept {
        return va_arm_transfer_query(&value_, &out);
    }
    status arm_table_target(std::uint16_t entry, std::uint32_t &out) const noexcept {
        return va_arm_table_target(&value_, entry, &out);
    }

// Former lines 595..721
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


// Former lines 909..943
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

// Former lines 950..1047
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

// Former lines 1055..1330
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

// Former lines 2118..2926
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
