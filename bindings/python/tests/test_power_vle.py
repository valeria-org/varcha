"""VLE construction, edits and volatile context transfers."""
import unittest

from varcha import (
    Assembler, Flow, Memory, Operand, PowerVleCondition as Condition,
    PowerVleContext, PowerVleGroup as Group, PowerVleWidth as Width,
    Profile, Status, Target, VarchaError, decode, power_vle_branch, power_vle_make,
)


class TestPowerVle(unittest.TestCase):
    def test_direct_forms(self):
        p = Profile.named(Target.POWER, "vle")
        for width, cond, bit, link, wire, alias in (
            (Width.SHORT, Condition.ALWAYS, 0, False, "e803", "se_b"),
            (Width.SHORT, Condition.ALWAYS, 0, True, "e903", "se_bl"),
            (Width.SHORT, Condition.SET, 2, False, "e603", "se_beq"),
            (Width.LONG, Condition.ALWAYS, 0, False, "78000006", "e_b"),
            (Width.LONG, Condition.ALWAYS, 0, True, "78000007", "e_bl"),
            (Width.LONG, Condition.SET, 6, False, "7a160006", "e_beq cr1,"),
            (Width.LONG, Condition.CLEAR, 15, True, "7a0f0007", "e_bnsl cr3,"),
            (Width.LONG, Condition.COUNTER_NONZERO, 0, False, "7a200006", "e_bdnz"),
            (Width.LONG, Condition.COUNTER_ZERO, 0, True, "7a300007", "e_bdzl"),
        ):
            i = power_vle_branch(0x1006, width, cond, bit, link=link, ip=0x1000)
            self.assertEqual((i.profile, i.ip, i.advance, i.bytes), (p, 0x1000, width.value, b""))
            self.assertEqual(i.format(), f"{alias} 0x1006")
            self.assertEqual(i.encode().hex(), wire)
            self.assertEqual(i.operands[-1], Operand.target(0x1006))
            self.assertEqual(i, power_vle_make(i.code, *i.operands, profile=p, ip=i.ip))
            self.assertEqual(i.effects.read,
                             1 << (31 - bit) if cond in (Condition.CLEAR, Condition.SET) else 0)
            self.assertEqual(i.flow, Flow.CALL if link else
                             Flow.BRANCH if cond == Condition.ALWAYS else Flow.CONDITIONAL)
            self.assertIsNone(i.power_vle_context())
            self.assertEqual(i.normalized(0x1002).operands, i.operands)

    def test_edits_and_movement(self):
        p = Profile.named(Target.POWER, "vle")
        ctr = decode(p, bytes.fromhex("7a250004"))
        self.assertEqual(ctr.format(), "e_bc 2, 5, 0x4")
        self.assertEqual(power_vle_make(ctr.code, *ctr.operands).encode(), ctr.replay())
        short = power_vle_branch(0xfffffffe, Width.SHORT, Condition.SET, 2)
        self.assertEqual(short.encode().hex(), "e6ff")
        self.assertEqual(short.encode(0xfffffffc).hex(), "e601")
        edited = short.with_operand(2, Operand.target(0x1006))
        with self.assertRaises(VarchaError) as err:
            edited.encode()
        self.assertEqual(err.exception.status, Status.RANGE)
        a = Assembler()
        a.emit(edited)
        a.emit(power_vle_make(4))
        self.assertEqual(a.assemble(0x1000).data.hex(), "e6030004")
        self.assertEqual(power_vle_make(0x18008000, Operand.reg(2), Operand.reg(6),
                                        Operand.signed(-1)).encode().hex(), "184684ff")

    def test_context_register_groups(self):
        for group in Group:
            width = {Group.GPR: 352, Group.SPR: 128}.get(group, 64)
            for load in (True, False):
                bits = {Group.GPR: 0, Group.SPR: 1, Group.SRR: 4, Group.CSRR: 5,
                        Group.DSRR: 6, Group.MCSRR: 7}[group]
                code = 0x18001000 | bits << 21 | int(not load) << 8
                op = Operand.mem(Memory(base=1, displacement=-128, width=width))
                i = power_vle_make(code, op)
                self.assertEqual(i.encode(), (code | 0x10080).to_bytes(4, "big"))
                self.assertEqual(i.power_vle_context(), PowerVleContext(group, load))
                self.assertEqual(i.normalized().power_vle_context(), i.power_vle_context())
                gpr = i.power_integer_effects()
                regs = 0x1ff9 if group == Group.GPR else 0
                self.assertEqual(gpr.gpr_read, 2 | (0 if load else regs))
                self.assertEqual(gpr.gpr_written, regs if load else 0)
                self.assertIsNone(i.power_mma_info())
                self.assertIsNone(i.power_atomic_info())
                changed = i.edit(code=code ^ 0x100)
                if group == Group.SPR:
                    # Switching direction also changes LR/CTR/XER access bits.
                    with self.assertRaises(VarchaError):
                        changed.power_vle_context()
                    changed = power_vle_make(changed.code, *changed.operands)
                self.assertEqual(changed.power_vle_context(), PowerVleContext(group, not load))

    def test_bad_arguments(self):
        for width, cond, bit, link in (
            (Width.SHORT, Condition.CLEAR, 0, True),
            (Width.SHORT, Condition.SET, 4, False),
            (Width.SHORT, Condition.COUNTER_ZERO, 0, False),
            (Width.LONG, Condition.CLEAR, 16, False),
            (Width.LONG, Condition.COUNTER_NONZERO, 1, False),
            (Width.LONG, Condition.ALWAYS, 1, True),
        ):
            with self.assertRaises(VarchaError) as err:
                power_vle_branch(0, width, cond, bit, link=link)
            self.assertEqual(err.exception.status, Status.OPERAND)
        with self.assertRaises(TypeError):
            power_vle_branch(0, 4)
        with self.assertRaises(TypeError):
            power_vle_branch(0, Width.LONG, link=2)
        with self.assertRaises(OverflowError):
            power_vle_branch(0, Width.SHORT, Condition.SET, 256)
        with self.assertRaises(VarchaError):
            power_vle_branch(0, Width.SHORT, profile=Profile.default(Target.POWER))
        with self.assertRaises(VarchaError):
            power_vle_branch(1, Width.LONG)
        with self.assertRaises(VarchaError):
            power_vle_make(4, *([Operand.imm(1)] * 6))
        with self.assertRaises(VarchaError):
            power_vle_make(0x18001000, Operand.raw(b""))
        with self.assertRaises(VarchaError):
            power_vle_make(0x18001000, Operand.mem(Memory(width=32)))
        with self.assertRaises(VarchaError):
            power_vle_make(0x18001000, Operand.mem(Memory(width=352, target=0)))
        with self.assertRaises(VarchaError):
            power_vle_make(0x18000100, Operand.reg(7), Operand.mem(Memory(width=16)))
