// PEReader only reads bytes. The target assembly is never loaded for execution.
using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

// The metadata decoder traverses complete signatures, including nested function
// pointers. Only the return-type distinction between void and a value is needed.
sealed class VoidType : ISignatureTypeProvider<bool, object?>
{
    public bool GetPrimitiveType(PrimitiveTypeCode code) => code == PrimitiveTypeCode.Void;
    public bool GetModifiedType(bool mod, bool type, bool required) => type;
    public bool GetArrayType(bool element, ArrayShape shape) => false;
    public bool GetByReferenceType(bool element) => false;
    public bool GetFunctionPointerType(MethodSignature<bool> signature) => false;
    public bool GetGenericInstantiation(bool type, ImmutableArray<bool> args) => false;
    public bool GetGenericMethodParameter(object? context, int index) => false;
    public bool GetGenericTypeParameter(object? context, int index) => false;
    public bool GetPinnedType(bool element) => false;
    public bool GetPointerType(bool element) => false;
    public bool GetSZArrayType(bool element) => false;
    public bool GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte kind) => false;
    public bool GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte kind) => false;
    public bool GetTypeFromSpecification(MetadataReader reader, object? context, TypeSpecificationHandle handle, byte kind) => false;
}

sealed class Reader(PEReader pe, BinaryWriter output)
{
    static readonly VoidType Types = new();
    static readonly Dictionary<ushort, OpCode> Operations = typeof(OpCodes)
        .GetFields(BindingFlags.Static | BindingFlags.Public)
        .Select(field => (OpCode)field.GetValue(null)!)
        .ToDictionary(op => (ushort)op.Value);
    readonly MetadataReader metadata = pe.GetMetadataReader();
    readonly Dictionary<int, MethodSignature<bool>> signatures = new();

    static void Main(string[] args)
    {
        if (args.Length != 1) throw new ArgumentException("Expected one managed PE file");
        using var stream = File.OpenRead(args[0]);
        using var pe = new PEReader(stream);
        using var output = new BinaryWriter(new BufferedStream(Console.OpenStandardOutput()));
        new Reader(pe, output).Write();
    }

    void Signature(EntityHandle row, BlobHandle blob, MethodSignature<bool> sig)
    {
        var token = MetadataTokens.GetToken(row);
        signatures.Add(token, sig);
        var bytes = metadata.GetBlobBytes(blob);
        output.Write((byte)'S');
        output.Write(token);
        output.Write(bytes.Length);
        output.Write(bytes);
        output.Write(sig.ParameterTypes.Length);
        output.Write(sig.Header.IsInstance);
        output.Write(sig.Header.HasExplicitThis);
        output.Write(!sig.ReturnType);
    }

    void Write()
    {
        foreach (var row in metadata.MethodDefinitions)
        {
            var def = metadata.GetMethodDefinition(row);
            Signature(row, def.Signature, def.DecodeSignature(Types, null));
        }
        foreach (var row in metadata.MemberReferences)
        {
            var member = metadata.GetMemberReference(row);
            if (member.GetKind() == MemberReferenceKind.Method)
                Signature(row, member.Signature, member.DecodeMethodSignature(Types, null));
        }
        for (int n = 1; n <= metadata.GetTableRowCount(TableIndex.StandAloneSig); ++n)
        {
            var row = MetadataTokens.StandaloneSignatureHandle(n);
            var sig = metadata.GetStandaloneSignature(row);
            if (sig.GetKind() == StandaloneSignatureKind.Method)
                Signature(row, sig.Signature, sig.DecodeMethodSignature(Types, null));
        }
        // A MethodSpec supplies type arguments. Arity comes from the declaration.
        for (int n = 1; n <= metadata.GetTableRowCount(TableIndex.MethodSpec); ++n)
        {
            var row = MetadataTokens.MethodSpecificationHandle(n);
            int token = MetadataTokens.GetToken(row);
            int parent = MetadataTokens.GetToken(metadata.GetMethodSpecification(row).Method);
            signatures.Add(token, signatures[parent]);
            output.Write((byte)'G');
            output.Write(token);
            output.Write(parent);
        }
        foreach (var row in metadata.MethodDefinitions)
        {
            var def = metadata.GetMethodDefinition(row);
            int rva = def.RelativeVirtualAddress;
            if (rva == 0 || (def.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
                continue;
            Body(MetadataTokens.GetToken(row), rva);
        }
        output.Write((byte)'E');
    }

    void Body(int token, int rva)
    {
        var body = pe.GetMethodBody(rva);
        output.Write((byte)'B');
        output.Write(token);
        output.Write(body.Size);
        output.Write(pe.GetSectionData(rva).GetContent(0, body.Size).AsSpan());
        output.Write(body.MaxStack);
        output.Write(body.LocalVariablesInitialized);
        output.Write(body.LocalSignature.IsNil ? 0 : MetadataTokens.GetToken(body.LocalSignature));
        if (!body.LocalSignature.IsNil) CheckReference(7, MetadataTokens.GetToken(body.LocalSignature));
        output.Write(body.ExceptionRegions.Length);
        foreach (var region in body.ExceptionRegions)
        {
            if (region.Kind == ExceptionRegionKind.Catch)
                CheckReference(1, MetadataTokens.GetToken(region.CatchType));
            output.Write((byte)region.Kind);
            output.Write(region.TryOffset);
            output.Write(region.TryLength);
            output.Write(region.HandlerOffset);
            output.Write(region.HandlerLength);
            output.Write(region.Kind switch {
                ExceptionRegionKind.Catch => MetadataTokens.GetToken(region.CatchType),
                ExceptionRegionKind.Filter => region.FilterOffset,
                _ => 0
            });
        }
        var il = body.GetILReader();
        output.Write(il.Length);
        var records = new List<Step>();
        while (il.RemainingBytes > 0) records.Add(Instruction(ref il, signatures[token]));
        Heights(body, records, il.Length);
    }

    readonly record struct Step(int Start, int End, OpCode Op, int Pop, int Push, int[] Targets);

    // Work in physical instruction offsets, treating prefixes as independent
    // zero-effect operations. Publish heights only at the starts of groups.
    void Heights(MethodBodyBlock body, List<Step> code, int size)
    {
        var byOffset = new int[size];
        Array.Fill(byOffset, -1);
        for (int n = 0; n < code.Count; ++n) byOffset[code[n].Start] = n;
        var heights = new int[code.Count];
        Array.Fill(heights, -1);
        var queue = new Queue<int>();
        void Seed(int offset, int height)
        {
            int n = byOffset[offset];
            if (n < 0 || height < 0 || height > body.MaxStack)
                throw new InvalidDataException($"Invalid edge to IL_{offset:x4}");
            if (heights[n] == height) return;
            if (heights[n] >= 0) throw new InvalidDataException($"Inconsistent height at IL_{offset:x4}");
            heights[n] = height;
            queue.Enqueue(n);
        }
        Seed(0, 0);
        foreach (var region in body.ExceptionRegions)
        {
            if (region.Kind == ExceptionRegionKind.Filter) Seed(region.FilterOffset, 1);
            Seed(region.HandlerOffset, region.Kind is ExceptionRegionKind.Catch or ExceptionRegionKind.Filter ? 1 : 0);
        }
        while (queue.TryDequeue(out int n))
        {
            var step = code[n];
            int height = step.Pop == -1 ? 0 : heights[n] - step.Pop;
            if (height < 0) throw new InvalidDataException($"Stack underflow at IL_{step.Start:x4}");
            height += step.Push;
            foreach (int target in step.Targets) Seed(target, height);
            if (step.Op != OpCodes.Jmp &&
                step.Op.FlowControl is not (FlowControl.Branch or FlowControl.Throw or FlowControl.Return))
                Seed(step.End, height);
        }
        for (int n = 0; n < code.Count; ++n)
        {
            bool interior = n != 0 && code[n - 1].Op.OpCodeType == OpCodeType.Prefix;
            output.Write(interior ? -1 : heights[n]);
        }
    }

    static int Arity(StackBehaviour b) => b switch {
        StackBehaviour.Pop0 or StackBehaviour.Push0 => 0,
        StackBehaviour.Varpop or StackBehaviour.Varpush => -1,
        _ => b.ToString().Split('_').Length
    };

    void CheckReference(byte role, int token)
    {
        var handle = MetadataTokens.Handle(token);
        if (role == 4)
        {
            metadata.GetUserString((UserStringHandle)handle);
            return;
        }
        var table = (TableIndex)(token >> 24);
        if (handle.IsNil || (token & 0x00ffffff) > metadata.GetTableRowCount(table))
            throw new InvalidDataException($"Missing metadata row {token:x8}");
        int kind = handle.Kind switch {
            HandleKind.TypeDefinition or HandleKind.TypeReference or HandleKind.TypeSpecification => 1,
            HandleKind.MethodDefinition or HandleKind.MethodSpecification => 2,
            HandleKind.FieldDefinition => 3,
            HandleKind.MemberReference => metadata.GetMemberReference((MemberReferenceHandle)handle)
                .GetKind() == MemberReferenceKind.Method ? 2 : 3,
            HandleKind.StandaloneSignature => metadata.GetStandaloneSignature((StandaloneSignatureHandle)handle)
                .GetKind() == StandaloneSignatureKind.Method ? 5 : 7,
            _ => throw new InvalidDataException($"Unexpected handle {token:x8}")
        };
        if (role != kind && !(role == 6 && kind <= 3))
            throw new InvalidDataException($"Wrong metadata kind for {token:x8}");
    }

    Step Instruction(ref BlobReader il, MethodSignature<bool> owner)
    {
        int start = il.Offset;
        ushort code = il.ReadByte();
        if (code == 0xfe) code = (ushort)(0xfe00 | il.ReadByte());
        OpCode op = Operations[code];
        byte kind = op.OperandType switch {
            OperandType.InlineType => 1,
            OperandType.InlineMethod => 2,
            OperandType.InlineField => 3,
            OperandType.InlineString => 4,
            OperandType.InlineSig => 5,
            OperandType.InlineTok => 6,
            _ => 0
        };
        int token = 0;
        int[] targets = [];
        if (kind != 0)
        {
            token = il.ReadInt32();
            CheckReference(kind, token);
        }
        else if (op.OperandType == OperandType.InlineSwitch)
        {
            int count = il.ReadInt32();
            int end = checked(il.Offset + count * 4);
            targets = new int[count];
            for (int n = 0; n < count; ++n) targets[n] = checked(end + il.ReadInt32());
        }
        else if (op.OperandType is OperandType.ShortInlineBrTarget or OperandType.InlineBrTarget)
        {
            int delta = op.OperandType == OperandType.ShortInlineBrTarget ? il.ReadSByte() : il.ReadInt32();
            targets = [checked(il.Offset + delta)];
        }
        else
        {
            int width = op.OperandType switch {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI or OperandType.ShortInlineR => 4,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                _ => throw new InvalidDataException(op.Name)
            };
            il.Offset += width;
        }

        int pop = Arity(op.StackBehaviourPop), push = Arity(op.StackBehaviourPush);
        if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Calli || op == OpCodes.Newobj)
        {
            var callee = signatures[token];
            pop = callee.ParameterTypes.Length;
            if (op != OpCodes.Newobj && callee.Header.IsInstance && !callee.Header.HasExplicitThis) ++pop;
            if (op == OpCodes.Calli) ++pop;
            push = op == OpCodes.Newobj || !callee.ReturnType ? 1 : 0;
        }
        else if (op == OpCodes.Ret) pop = owner.ReturnType ? 0 : 1;
        else if (op == OpCodes.Leave || op == OpCodes.Leave_S) pop = -1;
        output.Write(code);
        output.Write(il.Offset);
        output.Write(kind);
        if (kind != 0) output.Write(token);
        output.Write(pop);
        output.Write(push);
        return new Step(start, il.Offset, op, pop, push, targets);
    }
}
