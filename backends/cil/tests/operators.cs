#:property PublishAot=false
// Optional .NET 10 metadata encoder oracle. Build syntax fragments in memory.
// Nothing is compiled from or invoked on the encoded bytes.
using System;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

if (Environment.Version.Major != 10 || Environment.Version.Minor != 0 || Environment.Version.Build < 13)
    throw new Exception($"Expected .NET 10.0.13 or newer 10.0.x, got {Environment.Version}");
int n = 0;
foreach (var op in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
                                .Select(f => (OpCode)f.GetValue(null)!)
                                .OrderBy(o => (ushort)o.Value)) {
    if (op.OpCodeType == OpCodeType.Nternal)
        continue; // Reserved prefix byte markers
    var tag = (ILOpCode)(ushort)op.Value;
    for (int pass = 0; pass <= 1; pass++) {
        bool high = pass != 0;
        var bytes = new BlobBuilder();
        var encoder = new InstructionEncoder(bytes, new ControlFlowBuilder());
        var back = encoder.DefineLabel();
        var next = encoder.DefineLabel();
        encoder.MarkLabel(back);
        for (int i = 0; i < 19; i++)
            encoder.OpCode(ILOpCode.Nop);
        int start = encoder.Offset;
        if (op.OperandType is OperandType.ShortInlineBrTarget or OperandType.InlineBrTarget) {
            encoder.Branch(tag, high ? back : next);
        } else if (op.OperandType == OperandType.InlineSwitch) {
            int count = high ? 64 : 3;
            var arms = encoder.Switch(count);
            for (int arm = 0; arm < count; arm++)
                arms.Branch((arm & 1) == 0 ? back : next);
        } else {
            encoder.OpCode(tag);
            int rid = high ? 0x1234 : 7;
            switch (op.OperandType) {
            case OperandType.InlineNone: break;
            case OperandType.ShortInlineVar: bytes.WriteByte(high ? (byte)255 : (byte)2); break;
            case OperandType.InlineVar: bytes.WriteUInt16(high ? (ushort)65535 : (ushort)2); break;
            case OperandType.ShortInlineI:
                bytes.WriteByte(op.Name == "unaligned." ? (high ? (byte)4 : (byte)1)
                                : (high ? (byte)127 : (byte)128)); break;
            case OperandType.InlineI: bytes.WriteInt32(high ? int.MaxValue : -31); break;
            case OperandType.InlineI8: bytes.WriteInt64(high ? long.MaxValue : long.MinValue); break;
            case OperandType.ShortInlineR: bytes.WriteSingle(high ? -13.25f : 1.5f); break;
            case OperandType.InlineR: bytes.WriteDouble(high ? -17.25 : 2.5); break;
            case OperandType.InlineField: encoder.Token(0x04000000 | rid); break;
            case OperandType.InlineMethod: encoder.Token(0x06000000 | rid); break;
            case OperandType.InlineSig: encoder.Token(0x11000000 | rid); break;
            case OperandType.InlineString: encoder.Token(0x70000000 | rid); break;
            case OperandType.InlineType: case OperandType.InlineTok:
                encoder.Token(0x02000000 | rid); break;
            default: throw new Exception(op.OperandType.ToString());
            }
        }
        int end = encoder.Offset;
        for (int i = 0; i < 17; i++)
            encoder.OpCode(ILOpCode.Nop);
        encoder.MarkLabel(next);
        encoder.OpCode(ILOpCode.Ret);
        var bodies = new BlobBuilder();
        int at = new MethodBodyStreamEncoder(bodies).AddMethodBody(encoder);
        var body = bodies.ToArray();
        int code = at + ((body[at] & 3) == 2 ? 1 : (body[at + 1] >> 4) * 4);
        var wire = Convert.ToHexString(body.AsSpan(code + start, end - start));
        Console.WriteLine($"op|{(ushort)op.Value:X4}|{op.Name}|{op.OperandType}|{pass}|{wire}");
        n++;
    }
}
if (n != 2 * 218)
    throw new Exception($"Expected 436 forms, got {n}");
