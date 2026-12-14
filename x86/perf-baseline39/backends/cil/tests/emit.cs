#:property PublishAot=false
// Optional .NET 10 reference. Inspect emitted IL and signatures without
// invoking any sample method. No dependency outside the framework.
using System;
using System.Reflection;
using System.Reflection.Emit;
using static System.Reflection.Emit.OpCodes;

var a = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Reference"), AssemblyBuilderAccess.Run);
var m = a.DefineDynamicModule("Methods");
var t = m.DefineType("Calls");
var abs = typeof(Math).GetMethod(nameof(Math.Abs), [typeof(int)])!;
var ctor = typeof(string).GetConstructor([typeof(char), typeof(int)])!;
var length = typeof(string).GetProperty(nameof(string.Length))!.GetMethod!;

void Define(string name, Action<ILGenerator> emit)
{
    var method = t.DefineMethod(name, MethodAttributes.Public | MethodAttributes.Static, typeof(int), [typeof(int)]);
    var il = method.GetILGenerator();
    emit(il);
    il.Emit(Ret);
}

Define("direct", il => {
    il.Emit(Ldarg_0);
    il.Emit(Call, abs);
});
Define("indirect", il => {
    il.Emit(Ldarg_0);
    il.Emit(Ldftn, abs);
    il.EmitCalli(Calli, CallingConventions.Standard, typeof(int), [typeof(int)], null);
});
Define("constructed", il => {
    il.Emit(Ldc_I4, 97);
    il.Emit(Ldarg_0);
    il.Emit(Newobj, ctor);
    il.Emit(Callvirt, length);
});
Define("table", il => {
    var zero = il.DefineLabel();
    var one = il.DefineLabel();
    il.Emit(Ldarg_0);
    il.Emit(Switch, [zero, one]);
    il.Emit(Ldc_I4_M1);
    il.Emit(Ret);
    il.MarkLabel(zero);
    il.Emit(Ldc_I4_0);
    il.Emit(Ret);
    il.MarkLabel(one);
    il.Emit(Ldc_I4_1);
});

var methods = t.CreateType().GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly);
void Signature(int token) =>
    Console.WriteLine($"sig|{token:X8}|{Convert.ToHexString(m.ResolveSignature(token))}");

Signature(m.GetMethodMetadataToken(abs));
Signature(m.GetMethodMetadataToken(ctor));
Signature(m.GetMethodMetadataToken(length));
foreach (var method in methods) {
    var body = method.GetMethodBody()!;
    var code = body.GetILAsByteArray()!;
    if (method.Name == "indirect")
        Signature(BitConverter.ToInt32(code, 8));
    var sig = m.ResolveSignature(method.MetadataToken);
    Console.WriteLine($"body|{method.Name}|{Convert.ToHexString(sig)}|{body.MaxStackSize}|{Convert.ToHexString(code)}");
}
