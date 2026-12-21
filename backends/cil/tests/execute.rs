#![cfg(all(feature = "asm", feature = "info"))]
use std::path::{Path, PathBuf};
use std::process::Command;
use varcha_cil::asm::{self, Branch, BranchWidth, Constant, Prefix, Reference, Simple, Variable};
use varcha_cil::container::PeImage;
use varcha_cil::method::{BranchHandling, Header, MethodBody, Offset};
use varcha_cil::{DEFAULT, STATIC_VIRTUAL, Token, TokenKind, decode, encode};
use varcha_core::{Operand, State};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find_dotnet() -> Option<PathBuf> {
    let pinned = Path::new("/home/claude/projects/refs/dotnet-10/dotnet");
    if pinned.is_file() {
        return Some(pinned.to_path_buf());
    }
    Command::new("dotnet")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| PathBuf::from("dotnet"))
}

fn find_method_rid(img: &PeImage<'_>, name: &str) -> u32 {
    let md = img.metadata();
    (1..=md.table_rows(0x06))
        .find(|&rid| md.method_def(rid).unwrap().name == name)
        .unwrap_or_else(|| panic!("missing MethodDef {name}"))
}

fn find_us_token(img: &PeImage<'_>, target: &str) -> u32 {
    let md = img.metadata();
    for rid in 1..=md.table_rows(0x06) {
        let Some(body) = img.method_def_body(rid).unwrap() else {
            continue;
        };
        let mut found = None;
        let _ = body.visit_tokens(DEFAULT.with_options(STATIC_VIRTUAL), |t| {
            if t.kind == TokenKind::String
                && let Ok(raw) = md.user_string(t.value)
                && !raw.is_empty()
            {
                let units: Vec<u16> = raw[..raw.len() - 1]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                if String::from_utf16_lossy(&units) == target {
                    found = Some(t.value);
                }
            }
            Ok(())
        });
        if let Some(tok) = found {
            return tok;
        }
    }
    panic!("missing #US string {target:?}");
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

/// Append a 4-byte-aligned replacement body by extending the last PE section
/// and updating the target `MethodDef` row's RVA field in-place.
fn append_method_body(pe: &mut Vec<u8>, method_rid: u32, body: &[u8]) {
    let pe_off = read_u32(pe, 0x3c) as usize;
    let num_sec = read_u16(pe, pe_off + 6) as usize;
    let opt_size = read_u16(pe, pe_off + 20) as usize;
    let opt_off = pe_off + 24;
    let magic = read_u16(pe, opt_off);
    let sec_align = read_u32(pe, opt_off + 32);
    let file_align = read_u32(pe, opt_off + 36);
    assert!(matches!(magic, 0x10b | 0x20b));

    let sec_tbl = opt_off + opt_size;
    let last_sec = sec_tbl + (num_sec - 1) * 40;
    let old_vsize = read_u32(pe, last_sec + 8);
    let sec_va = read_u32(pe, last_sec + 12);
    let old_raw_size = read_u32(pe, last_sec + 16);
    let raw_ptr = read_u32(pe, last_sec + 20);
    assert_eq!(
        (raw_ptr + old_raw_size) as usize,
        pe.len(),
        "expected last section at EOF"
    );

    let insert_rel = old_vsize.max(old_raw_size).next_multiple_of(4);
    let new_rva = sec_va + insert_rel;
    let new_end_rel = insert_rel + body.len() as u32;
    let new_raw_size = new_end_rel.next_multiple_of(file_align);
    let new_vsize = new_end_rel;
    let new_size_of_image = (sec_va + new_vsize).next_multiple_of(sec_align);

    pe.resize((raw_ptr + insert_rel) as usize, 0);
    pe.extend_from_slice(body);
    pe.resize((raw_ptr + new_raw_size) as usize, 0);

    write_u32(pe, last_sec + 8, new_vsize);
    write_u32(pe, last_sec + 16, new_raw_size);
    write_u32(pe, opt_off + 56, new_size_of_image);

    // Locate MethodDef row's 4-byte RVA field directly inside `#~`.
    let img = PeImage::parse(pe).unwrap();
    let dir14 = opt_off + if magic == 0x20b { 112 } else { 96 } + 14 * 8;
    let cli_off = img.rva_to_offset(read_u32(pe, dir14)).unwrap();
    let meta_rva = read_u32(pe, cli_off + 8);
    let meta_off = img.rva_to_offset(meta_rva).unwrap();
    let meta_size = read_u32(pe, cli_off + 12) as usize;
    let meta = &pe[meta_off..meta_off + meta_size];
    let ver_len = read_u32(meta, 12) as usize;
    let streams = read_u16(meta, 16 + ver_len + 2) as usize;
    let mut cur = 16 + ver_len + 4;
    let mut t_off = 0usize;
    for _ in 0..streams {
        let soff = read_u32(meta, cur) as usize;
        cur += 8;
        let nul = meta[cur..].iter().position(|&b| b == 0).unwrap();
        let sname = &meta[cur..cur + nul];
        cur += (nul + 1).next_multiple_of(4);
        if sname == b"#~" {
            t_off = meta_off + soff;
            break;
        }
    }
    let heap_sizes = pe[t_off + 6];
    let valid = u64::from_le_bytes(pe[t_off + 8..t_off + 16].try_into().unwrap());
    let mut pos = t_off + 24;
    let mut rows = [0u32; 64];
    for (i, r) in rows.iter_mut().enumerate() {
        if (valid >> i) & 1 != 0 {
            *r = read_u32(pe, pos);
            pos += 4;
        }
    }
    let s_w = if heap_sizes & 1 != 0 { 4 } else { 2 };
    let g_w = if heap_sizes & 2 != 0 { 4 } else { 2 };
    let b_w = if heap_sizes & 4 != 0 { 4 } else { 2 };
    // Compute offset of table 0x06 (MethodDef) assuming only small tables (true for our fixture).
    assert!(rows.iter().all(|&r| r < 2048));
    let mut row_off = pos;
    for t in 0..6u8 {
        let stride = match t {
            0 => 2 + s_w + 3 * g_w,
            1 => 2 + 2 * s_w,
            2 => 4 + 2 * s_w + 2 + 2 + 2,
            4 => 2 + s_w + b_w,
            _ => 0,
        };
        row_off += rows[t as usize] as usize * stride;
    }
    let method_stride = 4 + 2 + 2 + s_w + b_w + 2;
    let rva_field = row_off + (method_rid as usize - 1) * method_stride;
    write_u32(pe, rva_field, new_rva);
}

#[test]
fn patch_and_execute_on_dotnet10() {
    let Some(dotnet) = find_dotnet() else {
        eprintln!("skipping patch_and_execute_on_dotnet10: dotnet not found");
        return;
    };
    let ws_target = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("target")
        .join(format!("cil-exec-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws_target);
    std::fs::create_dir_all(&ws_target).unwrap();
    let _guard = TempDir(ws_target.clone());

    std::fs::write(
        ws_target.join("App.csproj"),
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Optimize>false</Optimize>
    <DebugType>none</DebugType>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
  </PropertyGroup>
</Project>
"#,
    )
    .unwrap();

    std::fs::write(
        ws_target.join("Program.cs"),
        r#"using System;

interface IAdder<T> where T : IAdder<T>
{
    static abstract T AddTen(T x);
}

struct MyNum : IAdder<MyNum>
{
    public int V;
    public MyNum(int v) { V = v; }
    public static MyNum AddTen(MyNum x) => new MyNum(x.V + 10);
}

class Program
{
    static int Arith(int a, int b)
    {
        if (a <= 0)
            return b;
        return a + b;
    }

    static int Dispatch(int x)
    {
        switch (x)
        {
            case 0: return 10;
            case 1: return 20;
            case 2: return 30;
            case 3: return 40;
            default: return 99;
        }
    }

    static string TargetA() => "A";
    static string TargetB() => "B";
    static string KeepRefs() => TargetB() + "patched";

    static string Caller()
    {
        return string.Concat(TargetA(), ":", "orig");
    }

    static int UseStaticVirtual<T>(T x) where T : IAdder<T>
    {
        T r = T.AddTen(x);
        return r.GetHashCode();
    }

    static int AssembledEh(int mode)
    {
        int local = 0;
        try
        {
            if (mode == 1) throw new InvalidOperationException();
            local = 5;
        }
        catch (InvalidOperationException) when (mode == 1)
        {
            local = 7;
        }
        finally
        {
            local += 1;
        }
        return local;
    }

    static void Main()
    {
        Console.WriteLine(Arith(3, 4));
        Console.WriteLine(Arith(0, 4));
        Console.WriteLine(Dispatch(0) + "," + Dispatch(1) + "," + Dispatch(2) + "," + Dispatch(3) + "," + Dispatch(4));
        Console.WriteLine(Caller());
        Console.WriteLine(AssembledEh(0) + "," + AssembledEh(1));
        if (Environment.GetEnvironmentVariable("NEVER_SET_KEEP") == "1")
            Console.WriteLine(KeepRefs() + UseStaticVirtual(new MyNum(1)));
    }
}
"#,
    )
    .unwrap();

    let build = Command::new(&dotnet)
        .args(["build", "-c", "Release", "--nologo", "-v", "q"])
        .current_dir(&ws_target)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "dotnet build failed:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let dll_path = ws_target.join("bin/Release/net10.0/App.dll");
    let mut pe = std::fs::read(&dll_path).unwrap();
    let profile = DEFAULT.with_options(STATIC_VIRTUAL);

    let (
        arith_rid,
        dispatch_rid,
        caller_rid,
        target_b_rid,
        eh_rid,
        sv_rid,
        patched_us,
        mynum_tok,
        addten_tok,
    ) = {
        let img = PeImage::parse(&pe).unwrap();
        let md = img.metadata();
        let arith_rid = find_method_rid(&img, "Arith");
        let dispatch_rid = find_method_rid(&img, "Dispatch");
        let caller_rid = find_method_rid(&img, "Caller");
        let target_b_rid = find_method_rid(&img, "TargetB");
        let eh_rid = find_method_rid(&img, "AssembledEh");
        let sv_rid = find_method_rid(&img, "UseStaticVirtual");
        let patched_us = find_us_token(&img, "patched");
        let mynum_tok = (1..=md.table_rows(0x02))
            .find(|&r| md.type_def(r).unwrap().name == "MyNum")
            .map(|r| 0x0200_0000 | r)
            .unwrap();
        let addten_tok = (1..=md.table_rows(0x0a))
            .find(|&r| md.member_ref(r).unwrap().name == "AddTen")
            .map(|r| 0x0a00_0000 | r)
            .unwrap();
        (
            arith_rid,
            dispatch_rid,
            caller_rid,
            target_b_rid,
            eh_rid,
            sv_rid,
            patched_us,
            mynum_tok,
            addten_tok,
        )
    };

    // 1. Arith rewrite via replace_checked(Remap): widen a short branch across 140 NOPs and add +100 before ret.
    let arith_new_body = {
        let img = PeImage::parse(&pe).unwrap();
        let body = img.method_def_body(arith_rid).unwrap().unwrap();
        let old = body.code();
        let mut insns = Vec::new();
        let mut at = 0usize;
        while at < old.len() {
            let (i, _) = decode(profile, &old[at..], at as u64, State::default(), true).unwrap();
            at += i.bytes.len();
            insns.push(i);
        }
        let mut new_code = Vec::new();
        let mut offsets = Vec::new();
        let mut widened_one = false;
        let mut tmp = [0u8; 32];
        for i in &insns {
            offsets.push(Offset {
                old: i.ip as u32,
                new: new_code.len() as u32,
            });
            if !widened_one && matches!(i.code, 0x2b..=0x37) {
                widened_one = true;
                let mut w = *i;
                varcha_cil::promote(&mut w);
                let n = encode(&w, 0, &mut tmp).unwrap_or(0);
                // Write placeholder with valid 4-byte width; Remap repairs displacement.
                new_code.push(w.code as u8);
                new_code.extend_from_slice(&[0; 4]);
                assert!(n == 0 || n == 5);
                new_code.resize(new_code.len() + 140, 0x00); // >130 nops force long branch
            } else if i.code == 0x2a {
                // Add 100 to return value right before ret.
                let mut extra = [0u8; 8];
                let a = asm::constant(profile, Constant::I4(100)).unwrap();
                let b = asm::simple(profile, Simple::Add).unwrap();
                let n1 = encode(&a, 0, &mut extra).unwrap();
                let n2 = encode(&b, 0, &mut extra[n1..]).unwrap();
                // Wait: update offset for `ret`? Keep `ret`'s mapped offset at `ret` itself if targeted.
                // Put the +100 before `ret` by shifting `ret` offset.
                offsets.pop();
                new_code.extend_from_slice(&extra[..n1 + n2]);
                offsets.push(Offset {
                    old: i.ip as u32,
                    new: new_code.len() as u32,
                });
                new_code.push(0x2a);
            } else {
                new_code.extend_from_slice(i.bytes);
            }
        }
        assert!(widened_one, "expected a short branch in Arith");
        offsets.push(Offset {
            old: old.len() as u32,
            new: new_code.len() as u32,
        });
        let mut scratch = vec![
            0;
            body.replacement_scratch(new_code.len(), BranchHandling::Remap)
                .unwrap()
        ];
        let mut out = vec![0; 4096];
        let n = body
            .replace_checked(
                profile,
                &new_code,
                &offsets,
                BranchHandling::Remap,
                &mut scratch,
                &mut out,
            )
            .unwrap();
        out.truncate(n);
        out
    };
    append_method_body(&mut pe, arith_rid, &arith_new_body);

    // 2. Dispatch: resize switch table from 4 arms to 5 arms (adding case 4 -> 50) via replace_checked(Placed).
    let dispatch_new_body = {
        let img = PeImage::parse(&pe).unwrap();
        let body = img.method_def_body(dispatch_rid).unwrap().unwrap();
        let mut new_code = Vec::new();
        let mut buf = [0u8; 64];
        let mut emit = |ins: varcha_core::Instruction<'_>, out: &mut Vec<u8>| {
            let n = encode(&ins, out.len() as u64, &mut buf).unwrap();
            out.extend_from_slice(&buf[..n]);
        };
        // ldarg.0; switch(L0, L1, L2, L3, L4); ldc.i4.s 99; ret; L0..L4 return 11,22,33,44,55.
        let sw_ip = 1u64;
        let sw_len = 5 + 5 * 4;
        let default_ip = sw_ip + sw_len;
        let l0 = default_ip + 3; // ldc.i4.s(2) + ret(1)
        let l1 = l0 + 3;
        let l2 = l1 + 3;
        let l3 = l2 + 3;
        let l4 = l3 + 3;
        emit(
            asm::variable(profile, Variable::Ldarg, 0).unwrap(),
            &mut new_code,
        );
        let mut sw_buf = [0u8; 20];
        let sw = asm::switch(profile, sw_ip, &[l0, l1, l2, l3, l4], &mut sw_buf).unwrap();
        emit(sw, &mut new_code);
        emit(
            asm::constant(profile, Constant::I4(99)).unwrap(),
            &mut new_code,
        );
        emit(asm::simple(profile, Simple::Ret).unwrap(), &mut new_code);
        for val in [11, 22, 33, 44, 55] {
            emit(
                asm::constant(profile, Constant::I4(val)).unwrap(),
                &mut new_code,
            );
            emit(asm::simple(profile, Simple::Ret).unwrap(), &mut new_code);
        }
        let offsets = [
            Offset { old: 0, new: 0 },
            Offset {
                old: body.code().len() as u32,
                new: new_code.len() as u32,
            },
        ];
        let mut scratch = vec![
            0;
            body.replacement_scratch(new_code.len(), BranchHandling::Placed)
                .unwrap()
        ];
        let mut out = vec![0; 512];
        let n = body
            .replace_checked(
                profile,
                &new_code,
                &offsets,
                BranchHandling::Placed,
                &mut scratch,
                &mut out,
            )
            .unwrap();
        out.truncate(n);
        out
    };
    append_method_body(&mut pe, dispatch_rid, &dispatch_new_body);

    // 3. Caller: redirect call TargetA -> TargetB and ldstr "orig" -> "patched" via replace_tokens.
    let caller_new_body = {
        let img = PeImage::parse(&pe).unwrap();
        let md = img.metadata();
        let body = img.method_def_body(caller_rid).unwrap().unwrap();
        let mut values = Vec::new();
        body.visit_tokens(profile, |t| {
            let next = if t.kind == TokenKind::Method && md.token_name(t) == Some("TargetA") {
                0x0600_0000 | target_b_rid
            } else if t.kind == TokenKind::String
                && md
                    .user_string(t.value)
                    .is_ok_and(|raw| raw == b"o\0r\0i\0g\0\0")
            {
                patched_us
            } else {
                t.value
            };
            values.push(next);
            Ok(())
        })
        .unwrap();
        let mut scratch = vec![0; body.code().len().div_ceil(8)];
        let mut out = vec![0; body.bytes().len()];
        let n = body
            .replace_tokens(profile, &values, &mut scratch, &mut out)
            .unwrap();
        assert_eq!(n, out.len());
        out
    };
    append_method_body(&mut pe, caller_rid, &caller_new_body);

    // 4. AssembledEh: full replacement body assembled via varcha_cil::asm with local,
    //    try/filter/catch/finally EH clauses, and verifying UseStaticVirtual too.
    let eh_new_body = {
        let img = PeImage::parse(&pe).unwrap();
        let orig = img.method_def_body(eh_rid).unwrap().unwrap();
        let local_sig = match orig.header() {
            Header::Fat {
                local_signature, ..
            } => local_signature,
            Header::Tiny => panic!("expected fat header with int local in AssembledEh"),
        };
        let mut code = Vec::new();
        let mut buf = [0u8; 32];
        let mut emit = |code: &mut Vec<u8>, ins: varcha_core::Instruction<'_>| {
            let n = encode(&ins, code.len() as u64, &mut buf).unwrap();
            code.extend_from_slice(&buf[..n]);
        };
        // int local = 0; (stloc.0)
        // try { if (arg0 == 1) throw new Exception; local = 20; leave.s DONE }
        //   filter { pop; ldarg.0; ldc.i4.1; ceq; endfilter }
        //   catch-filter { pop; local = 42; leave.s DONE }
        // finally { local = local + 3; endfinally }
        // DONE: ldloc.0; ret
        emit(&mut code, asm::constant(profile, Constant::I4(0)).unwrap());
        emit(
            &mut code,
            asm::variable(profile, Variable::Stloc, 0).unwrap(),
        );
        let try_outer_start = code.len() as u32;
        let try_inner_start = code.len() as u32;
        emit(
            &mut code,
            asm::variable(profile, Variable::Ldarg, 0).unwrap(),
        );
        emit(&mut code, asm::constant(profile, Constant::I4(1)).unwrap());
        let bne_pos = code.len();
        emit(
            &mut code,
            asm::branch(profile, Branch::BneUn, BranchWidth::Short, 0).unwrap(),
        );
        emit(&mut code, asm::simple(profile, Simple::Ldnull).unwrap());
        emit(&mut code, asm::simple(profile, Simple::Throw).unwrap());
        let after_throw = code.len();
        code[bne_pos + 1] = (after_throw - (bne_pos + 2)) as u8;
        emit(&mut code, asm::constant(profile, Constant::I4(20)).unwrap());
        emit(
            &mut code,
            asm::variable(profile, Variable::Stloc, 0).unwrap(),
        );
        let leave_try = code.len();
        emit(
            &mut code,
            asm::branch(profile, Branch::Leave, BranchWidth::Short, 0).unwrap(),
        );
        let try_inner_end = code.len() as u32;

        // Filter starts here: pops exception, pushes (arg0 == 1).
        let filter_start = code.len() as u32;
        emit(&mut code, asm::simple(profile, Simple::Pop).unwrap());
        emit(
            &mut code,
            asm::variable(profile, Variable::Ldarg, 0).unwrap(),
        );
        emit(&mut code, asm::constant(profile, Constant::I4(1)).unwrap());
        emit(&mut code, asm::simple(profile, Simple::Ceq).unwrap());
        emit(&mut code, asm::simple(profile, Simple::Endfilter).unwrap());

        // Filter handler starts here: pops exception, sets local = 42, leaves outer try.
        let handler_start = code.len() as u32;
        emit(&mut code, asm::simple(profile, Simple::Pop).unwrap());
        emit(&mut code, asm::constant(profile, Constant::I4(42)).unwrap());
        emit(
            &mut code,
            asm::variable(profile, Variable::Stloc, 0).unwrap(),
        );
        let leave_handler = code.len();
        emit(
            &mut code,
            asm::branch(profile, Branch::Leave, BranchWidth::Short, 0).unwrap(),
        );
        let handler_end = code.len() as u32;
        let try_outer_end = handler_end;

        // Finally starts here: local += 3; endfinally.
        let finally_start = code.len() as u32;
        emit(
            &mut code,
            asm::variable(profile, Variable::Ldloc, 0).unwrap(),
        );
        emit(&mut code, asm::constant(profile, Constant::I4(3)).unwrap());
        emit(&mut code, asm::simple(profile, Simple::Add).unwrap());
        emit(
            &mut code,
            asm::variable(profile, Variable::Stloc, 0).unwrap(),
        );
        emit(&mut code, asm::simple(profile, Simple::Endfinally).unwrap());
        let finally_end = code.len() as u32;

        let done = code.len() as u32;
        code[leave_try + 1] = (done as usize - (leave_try + 2)) as u8;
        code[leave_handler + 1] = (done as usize - (leave_handler + 2)) as u8;
        emit(
            &mut code,
            asm::variable(profile, Variable::Ldloc, 0).unwrap(),
        );
        emit(&mut code, asm::simple(profile, Simple::Ret).unwrap());

        let mut body = vec![0x1b, 0x30]; // Fat | InitLocals | MoreSects
        body.extend_from_slice(&4u16.to_le_bytes()); // max_stack
        body.extend_from_slice(&(code.len() as u32).to_le_bytes());
        body.extend_from_slice(&local_sig.to_le_bytes());
        body.extend_from_slice(&code);
        body.resize(body.len().next_multiple_of(4), 0);
        // Small EH section with 2 clauses (4 + 2 * 12 = 28 bytes).
        body.extend_from_slice(&[0x01, 28, 0, 0]);
        // Clause 0: Filter
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&(try_inner_start as u16).to_le_bytes());
        body.push((try_inner_end - try_inner_start) as u8);
        body.extend_from_slice(&(handler_start as u16).to_le_bytes());
        body.push((handler_end - handler_start) as u8);
        body.extend_from_slice(&filter_start.to_le_bytes());
        // Clause 1: Finally
        body.extend_from_slice(&2u16.to_le_bytes());
        body.extend_from_slice(&(try_outer_start as u16).to_le_bytes());
        body.push((try_outer_end - try_outer_start) as u8);
        body.extend_from_slice(&(finally_start as u16).to_le_bytes());
        body.push((finally_end - finally_start) as u8);
        body.extend_from_slice(&0u32.to_le_bytes());
        body
    };
    append_method_body(&mut pe, eh_rid, &eh_new_body);

    // Also assemble a constrained. static-virtual call check using cil::asm (and verify UseStaticVirtual in PE).
    let mut pre_buf = [0u8; 8];
    let sv_call = asm::prefixed(
        asm::token(profile, Reference::Call, addten_tok).unwrap(),
        &[Prefix::Constrained(mynum_tok)],
        &mut pre_buf,
    )
    .unwrap();
    let mut sv_bytes = [0u8; 16];
    let sv_len = encode(&sv_call, 0, &mut sv_bytes).unwrap();
    assert_eq!(sv_len, 11);
    let _ = Operand::None;

    // Re-parse modified PE and analyze every modified method + UseStaticVirtual.
    {
        let img = PeImage::parse(&pe).unwrap();
        for rid in [arith_rid, dispatch_rid, caller_rid, eh_rid, sv_rid] {
            let body = img.method_def_body(rid).unwrap().unwrap();
            let mut scratch = vec![0; body.stack_scratch().unwrap()];
            let map = img.analyze_method(profile, rid, &mut scratch).unwrap();
            assert!(map.is_some(), "method rid {rid} failed analysis");
        }
        assert!(
            img.metadata()
                .validate_token(Token::new(TokenKind::Method, addten_tok).unwrap())
                .is_ok()
        );
    }

    std::fs::write(&dll_path, &pe).unwrap();
    let run = Command::new(&dotnet).arg(&dll_path).output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "dotnet exec failed: {stderr}\nstdout: {stdout}"
    );
    assert_eq!(
        stdout.replace("\r\n", "\n"),
        "107\n104\n11,22,33,44,55\nB:patched\n23,45\n"
    );
    // Double-check MethodBody::parse on standalone rebuilt body matches too.
    assert!(MethodBody::parse(&eh_new_body).is_ok());
}
