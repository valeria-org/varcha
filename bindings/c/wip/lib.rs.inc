// Dormant portions of bindings/c/src/lib.rs. Preserve source order for future integration.

// Former lines 5..5
mod arm_media;

// Former lines 9..12
mod evm;
mod mips16;
mod power;
mod python;

// Former lines 17..17
mod vm;

// Former lines 329..340
        if self.len == 0
            && self.profile.target == e::Target::Mips as u16
            && self.profile.options & e::mips::MIPS16 != 0
        {
            return unsafe { mips16::checked(self) }.map(|pair| pair.0);
        }
        if self.len == 0 && self.profile.target == e::Target::Mips as u16 {
            return unsafe { mips16::standard::checked(self) };
        }
        if self.len == 0 && self.profile.target == e::Target::Power as u16 {
            return power::checked(&unsafe { self.import()? });
        }

// Former lines 352..371
        if self.len == 0 && self.profile.target == e::Target::Arm as u16 {
            return arm_media::checked(&unsafe { self.import()? }, self.origin);
        }
        if self.len == 0 && self.profile.target == e::Target::CPython as u16 {
            return e::cpython::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Wasm as u16 {
            return e::wasm::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Lua as u16 {
            return e::lua::checked(&unsafe { self.import()? });
        }
        if self.len == 0 && self.profile.target == e::Target::Cil as u16 {
            return e::cil::asm::checked(&unsafe { self.import()? });
        }
        if self.profile.target == e::Target::Evm as u16
            && (self.len == 0 || self.modifiers & e::evm::JUMP_TARGET != 0)
        {
            return e::evm::checked(&unsafe { self.import()? });
        }

// Former lines 400..413
        // A 5.1 CLOSURE snapshot produced by the chunk reader includes
        // the inline captures. Restore them from the immutable span, never
        // from the editable foreign operand pointers.
        if i.profile.target == e::Target::Lua
            && i.profile.mode == 51
            && i.code as u8 == 36
            && i.profile.options & e::lua::RAW_WORDS == 0
            && self.len > 4
        {
            let span = unsafe { input(self.bytes, self.len)? };
            i.operands[2] = e::Operand::Bytes(&span[4..]);
            i.bytes = span;
            return e::lua::checked(&i);
        }

// Former lines 468..477
        if i.profile.target == e::Target::Arm
            && i.profile.mode == 16
            && e::arm::predicate_state(&i)
                != (e::State {
                    a: self.origin.a,
                    b: self.origin.b,
                })
        {
            return Err(e::Error::Context);
        }

// Former lines 1221..1222
        let mut switch = vec![0x45, 80, 0, 0, 0];
        switch.resize(5 + 80 * 4, 0);

// Former lines 1225..1225
            (e::cil::DEFAULT, &switch),

// Former lines 1231..1231
            assert_eq!(line.len() > 128, profile == e::cil::DEFAULT);
