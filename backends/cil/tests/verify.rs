#![cfg(feature = "info")]
use std::path::Path;
use std::process::Command;
use varcha_cil::container::{Metadata, PeImage};
use varcha_cil::method::MethodBody;
use varcha_cil::{DEFAULT, MONO, STATIC_VIRTUAL, VerifyMode};
use varcha_core::Error;

const DOTNET_DIR: &str =
    "/home/claude/projects/refs/dotnet-10/shared/Microsoft.NETCore.App/10.0.16";
const DOTNET_BIN: &str = "/home/claude/projects/refs/dotnet-10/dotnet";
const ASSEMBLIES: &[&str] = &[
    "System.Private.CoreLib.dll",
    "System.Linq.dll",
    "System.Collections.dll",
    "System.Collections.Immutable.dll",
    "System.Text.RegularExpressions.dll",
    "System.Runtime.dll",
    "Microsoft.CSharp.dll",
];

// --- Minimal PE / metadata builder for explicit verification tests ---

struct Heap {
    bytes: Vec<u8>,
}

impl Heap {
    fn new() -> Self {
        Self { bytes: vec![0] }
    }
    fn add_str(&mut self, s: &str) -> u16 {
        let off = self.bytes.len() as u16;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        off
    }
    fn add_blob(&mut self, data: &[u8]) -> u16 {
        let off = self.bytes.len() as u16;
        let len = data.len();
        if len < 0x80 {
            self.bytes.push(len as u8);
        } else {
            self.bytes.push(0x80 | ((len >> 8) as u8));
            self.bytes.push((len & 0xff) as u8);
        }
        self.bytes.extend_from_slice(data);
        off
    }
    fn add_us(&mut self, s: &str) -> u32 {
        let off = self.bytes.len() as u32;
        let mut payload = Vec::new();
        let mut non_ascii = 0u8;
        for u in s.encode_utf16() {
            if u > 0x7f {
                non_ascii = 1;
            }
            payload.extend_from_slice(&u.to_le_bytes());
        }
        payload.push(non_ascii);
        self.add_blob(&payload);
        0x7000_0000 | off
    }
}

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn build_metadata(
    strings: &[u8],
    us: &[u8],
    guid: &[u8],
    blob: &[u8],
    table_stream: &[u8],
) -> Vec<u8> {
    let mut meta = Vec::new();
    push_u32(&mut meta, 0x424a_5342); // BSJB
    push_u16(&mut meta, 1);
    push_u16(&mut meta, 1);
    push_u32(&mut meta, 0);
    let ver = b"v4.0.30319\0\0";
    push_u32(&mut meta, ver.len() as u32);
    meta.extend_from_slice(ver);
    push_u16(&mut meta, 0);
    let streams: [(&[u8], &[u8]); 5] = [
        (b"#~\0", table_stream),
        (b"#Strings\0", strings),
        (b"#US\0", us),
        (b"#GUID\0", guid),
        (b"#Blob\0", blob),
    ];
    push_u16(&mut meta, streams.len() as u16);

    let mut hdr_len = 0usize;
    for (name, _) in streams {
        hdr_len += 8 + name.len().next_multiple_of(4);
    }
    let mut cur = meta.len() + hdr_len;
    let mut body = Vec::new();
    for (name, data) in streams {
        push_u32(&mut meta, cur as u32);
        let padded = data.len().next_multiple_of(4);
        push_u32(&mut meta, padded as u32);
        meta.extend_from_slice(name);
        let rem = name.len().next_multiple_of(4) - name.len();
        meta.resize(meta.len() + rem, 0);
        body.extend_from_slice(data);
        body.resize(body.len() + (padded - data.len()), 0);
        cur += padded;
    }
    meta.extend_from_slice(&body);
    meta
}

fn fat_body(code: &[u8], max_stack: u16, init_locals: bool, local_sig: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(12 + code.len());
    let flags: u16 = 0x3003 | if init_locals { 0x10 } else { 0 };
    push_u16(&mut b, flags);
    push_u16(&mut b, max_stack);
    push_u32(&mut b, code.len() as u32);
    push_u32(&mut b, local_sig);
    b.extend_from_slice(code);
    b
}

fn fat_body_with_eh(
    code: &[u8],
    max_stack: u16,
    init_locals: bool,
    local_sig: u32,
    clauses: &[(u16, u16, u8, u16, u8, u32)],
) -> Vec<u8> {
    let mut b = fat_body(code, max_stack, init_locals, local_sig);
    b[0] |= 0x08; // MoreSects
    let pad = b.len().next_multiple_of(4) - b.len();
    b.resize(b.len() + pad, 0);
    let sec_len = 4 + clauses.len() * 12;
    b.push(0x01); // EHTable
    b.push(sec_len as u8);
    b.push((sec_len >> 8) as u8);
    b.push(0);
    for &(flags, try_off, try_len, h_off, h_len, data) in clauses {
        push_u16(&mut b, flags);
        push_u16(&mut b, try_off);
        b.push(try_len);
        push_u16(&mut b, h_off);
        b.push(h_len);
        push_u32(&mut b, data);
    }
    b
}

struct TestMeta {
    meta: Vec<u8>,
    us_hello: u32,
    // TypeDef RIDs:
    // 1: <Module>
    // 2: Test.EmptyClass (0 methods, tests binary search across empty TypeDef)
    // 3: Test.Host (class extending System.Object)
    // 4: Test.StructA (struct extending System.ValueType)
    // 5: Test.StructB (struct extending System.ValueType)
    // 6: Test.MyEnum (enum extending System.Enum, value__: int32)
    // 7: Test.MyDelegate (delegate extending System.MulticastDelegate)
    // 8: Test.GenericBox`1 (class extending System.Object)
    // TypeRef RIDs:
    // 1: System.Object
    // 2: System.ValueType
    // 3: System.Enum
    // 4: System.MulticastDelegate
    // 5: System.Exception
    // 6: Ext.SomeValue (unresolved external struct/enum)
    // 7: Ext.List`1 (external generic class)
    // 8: Ext.OtherValue (unresolved external struct/enum)
    // MethodDef RIDs:
    // 1: Test.Host::Target() (void())
    // 2: Test.Host::TakeStructB(StructB) (void(StructB))
    // 3: Test.Host::VirtMethod() (instance void())
    // 4: Test.StructA::.ctor(int32)
    // 5: Test.StructA::GetVal() (instance int32())
    // 6: Test.MyDelegate::.ctor(object, native int)
    // 7: Test.Host::GenId<T>(T) -> T
    // StandAloneSig RIDs:
    // 1: LOCAL_SIG { int32 }
    // 2: LOCAL_SIG { StructA }
    // 3: LOCAL_SIG { object }
    // 4: LOCAL_SIG { float64 }
    // 5: LOCAL_SIG { int64 }
    // 6: LOCAL_SIG { native int }
    // 7: LOCAL_SIG { Ext.SomeValue }
    // 8: LOCAL_SIG { List<int32> }
    // 9: StandAloneMethodSig void() for calli
    // Field RIDs:
    // 1: Test.StructA::X (int32)
    // 2: Test.MyEnum::value__ (int32)
    // 3: Test.Host::StaticInt (static int32)
    // TypeSpec RIDs:
    // 1: List<int32> (0x15 0x12 TypeRef(7) 0x01 0x08)
    // 2: VALUETYPE Ext.SomeValue (0x11 TypeRef(6))
    // 3: int32& (0x10 0x08)
    // 4: int32* (0x0f 0x08)
    // 5: typedbyref (0x16)
    // MemberRef RIDs:
    // 1: List<int32>::.ctor() (parent TypeSpec(1))
    // 2: List<int32>::Add(!0) (parent TypeSpec(1))
    // MethodSpec RIDs:
    // 1: Test.Host::GenId<int32> (MethodDef(7), [0x0a, 0x01, 0x08])
    // 2: Test.Host::GenId<float64> (MethodDef(7), [0x0a, 0x01, 0x0d])
    sig_void: Vec<u8>,
    sig_ret_f64: Vec<u8>,
    sig_ret_i32: Vec<u8>,
    sig_param_nint_ret_byref: Vec<u8>,
    sig_param_struct_a_ret_void: Vec<u8>,
    sig_param_obj_ret_obj: Vec<u8>,
    sig_param_enum_ret_i32: Vec<u8>,
    sig_param_ext_ret_i32: Vec<u8>,
    sig_this_struct_a_ret_i32: Vec<u8>,
}

fn td_coded(rid: u32) -> u8 {
    (rid << 2) as u8
}
fn tr_coded(rid: u32) -> u8 {
    ((rid << 2) | 1) as u8
}

fn build_test_meta() -> TestMeta {
    let mut s = Heap::new();
    let s_mod = s.add_str("<Module>");
    let s_ns = s.add_str("Test");
    let s_sys = s.add_str("System");
    let s_ext = s.add_str("Ext");
    let s_empty = s.add_str("EmptyClass");
    let s_host = s.add_str("Host");
    let s_sa = s.add_str("StructA");
    let s_sb = s.add_str("StructB");
    let s_en = s.add_str("MyEnum");
    let s_del = s.add_str("MyDelegate");
    let s_gbox = s.add_str("GenericBox`1");
    let s_obj = s.add_str("Object");
    let s_vt = s.add_str("ValueType");
    let s_enum = s.add_str("Enum");
    let s_mdel = s.add_str("MulticastDelegate");
    let s_exc = s.add_str("Exception");
    let s_ev = s.add_str("SomeValue");
    let s_ov = s.add_str("OtherValue");
    let s_list = s.add_str("List`1");
    let s_fx = s.add_str("X");
    let s_val = s.add_str("value__");
    let s_si = s.add_str("StaticInt");
    let s_target = s.add_str("Target");
    let s_takesb = s.add_str("TakeStructB");
    let s_virt = s.add_str("VirtMethod");
    let s_ctor = s.add_str(".ctor");
    let s_getval = s.add_str("GetVal");
    let s_genid = s.add_str("GenId");
    let s_add = s.add_str("Add");

    let mut us = Heap::new();
    let us_hello = us.add_us("hello");
    let guid = [0x22u8; 16];

    let mut b = Heap::new();
    let sig_void = vec![0x00, 0x00, 0x01];
    let sig_ret_f64 = vec![0x00, 0x00, 0x0d];
    let sig_ret_i32 = vec![0x00, 0x00, 0x08];
    let sig_param_nint_ret_byref = vec![0x00, 0x01, 0x10, 0x08, 0x18];
    let sig_param_struct_a_ret_void = vec![0x00, 0x01, 0x01, 0x11, td_coded(4)];
    let sig_param_struct_b_ret_void = vec![0x00, 0x01, 0x01, 0x11, td_coded(5)];
    let sig_param_obj_ret_obj = vec![0x00, 0x01, 0x1c, 0x1c];
    let sig_param_enum_ret_i32 = vec![0x00, 0x01, 0x08, 0x11, td_coded(6)];
    let sig_param_ext_ret_i32 = vec![0x00, 0x01, 0x08, 0x11, tr_coded(6)];
    let sig_this_obj_ret_void = vec![0x20, 0x00, 0x01];
    let sig_this_struct_a_ret_i32 = vec![0x20, 0x00, 0x08];
    let sig_ctor_i32 = vec![0x20, 0x01, 0x01, 0x08];
    let sig_ctor_del = vec![0x20, 0x02, 0x01, 0x1c, 0x18];
    let sig_gen_id = vec![0x10, 0x01, 0x01, 0x1e, 0x00, 0x1e, 0x00];
    let sig_list_add = vec![0x20, 0x01, 0x01, 0x13, 0x00];

    let b_f_i32 = b.add_blob(&[0x06, 0x08]);
    let b_m_void = b.add_blob(&sig_void);
    let b_m_takesb = b.add_blob(&sig_param_struct_b_ret_void);
    let b_m_virt = b.add_blob(&sig_this_obj_ret_void);
    let b_m_sa_ctor = b.add_blob(&sig_ctor_i32);
    let b_m_sa_get = b.add_blob(&sig_this_struct_a_ret_i32);
    let b_m_del_ctor = b.add_blob(&sig_ctor_del);
    let b_m_gen_id = b.add_blob(&sig_gen_id);
    let b_m_list_add = b.add_blob(&sig_list_add);

    let b_loc_i32 = b.add_blob(&[0x07, 0x01, 0x08]);
    let b_loc_sa = b.add_blob(&[0x07, 0x01, 0x11, td_coded(4)]);
    let b_loc_obj = b.add_blob(&[0x07, 0x01, 0x1c]);
    let b_loc_f64 = b.add_blob(&[0x07, 0x01, 0x0d]);
    let b_loc_i64 = b.add_blob(&[0x07, 0x01, 0x0a]);
    let b_loc_nint = b.add_blob(&[0x07, 0x01, 0x18]);
    let b_loc_ext = b.add_blob(&[0x07, 0x01, 0x11, tr_coded(6)]);
    let b_loc_list = b.add_blob(&[0x07, 0x01, 0x15, 0x12, tr_coded(7), 0x01, 0x08]);
    let b_sa_calli = b.add_blob(&sig_void);

    let b_ts_list_i32 = b.add_blob(&[0x15, 0x12, tr_coded(7), 0x01, 0x08]);
    let b_ts_ext = b.add_blob(&[0x11, tr_coded(6)]);
    let b_ts_byref = b.add_blob(&[0x10, 0x08]);
    let b_ts_ptr = b.add_blob(&[0x0f, 0x08]);
    let b_ts_typedbyref = b.add_blob(&[0x16]);
    let b_ms_i32 = b.add_blob(&[0x0a, 0x01, 0x08]);
    let b_ms_f64 = b.add_blob(&[0x0a, 0x01, 0x0d]);

    // Tables present:
    // TypeRef(0x01), TypeDef(0x02), Field(0x04), MethodDef(0x06),
    // MemberRef(0x0a), StandAloneSig(0x11), TypeSpec(0x1b), MethodSpec(0x2b)
    let valid: u64 = (1 << 0x01)
        | (1 << 0x02)
        | (1 << 0x04)
        | (1 << 0x06)
        | (1 << 0x0a)
        | (1 << 0x11)
        | (1 << 0x1b)
        | (1 << 0x2b);

    let mut ts = Vec::new();
    push_u32(&mut ts, 0);
    ts.extend_from_slice(&[2, 0, 0, 0]); // major=2, minor=0, heap_sizes=0, reserved=0
    ts.extend_from_slice(&valid.to_le_bytes());
    ts.extend_from_slice(&0u64.to_le_bytes()); // sorted

    // Row counts
    push_u32(&mut ts, 8); // TypeRef
    push_u32(&mut ts, 8); // TypeDef
    push_u32(&mut ts, 3); // Field
    push_u32(&mut ts, 7); // MethodDef
    push_u32(&mut ts, 2); // MemberRef
    push_u32(&mut ts, 9); // StandAloneSig
    push_u32(&mut ts, 5); // TypeSpec
    push_u32(&mut ts, 2); // MethodSpec

    // TypeRef (6 bytes each: scope(2), name(2), ns(2))
    for (name, ns) in [
        (s_obj, s_sys),
        (s_vt, s_sys),
        (s_enum, s_sys),
        (s_mdel, s_sys),
        (s_exc, s_sys),
        (s_ev, s_ext),
        (s_list, s_ext),
        (s_ov, s_ext),
    ] {
        push_u16(&mut ts, 0); // nil scope
        push_u16(&mut ts, name);
        push_u16(&mut ts, ns);
    }

    // TypeDef (14 bytes each: flags(4), name(2), ns(2), extends(2), field_list(2), method_list(2))
    let typedefs: [(u32, u16, u16, u16, u16, u16); 8] = [
        (0, s_mod, 0, 0, 1, 1),
        (0, s_empty, s_ns, tr_coded(1) as u16, 1, 1), // 0 fields, 0 methods
        (0, s_host, s_ns, tr_coded(1) as u16, 1, 1), // Field 1 (wait: field 3 is StaticInt, adjust below!)
        (0x100, s_sa, s_ns, tr_coded(2) as u16, 1, 4), // StructA: Field 1, Methods 4..6
        (0x100, s_sb, s_ns, tr_coded(2) as u16, 2, 6), // StructB: no own methods
        (0x100, s_en, s_ns, tr_coded(3) as u16, 2, 6), // MyEnum: Field 2 (value__)
        (0, s_del, s_ns, tr_coded(4) as u16, 3, 6),  // MyDelegate: Method 6 (.ctor)
        (0, s_gbox, s_ns, tr_coded(1) as u16, 3, 7), // GenericBox`1: Method 7
    ];
    // Fix Host's field_list = 1 (Wait: keep StructA field 1, MyEnum field 2, Host static field 3)
    // Reorder field_list cleanly: Host uses field 3 (put Host after StructA/MyEnum or adjust).
    let _ = typedefs;
    let typedefs_fixed: [(u32, u16, u16, u16, u16, u16); 8] = [
        (0, s_mod, 0, 0, 1, 1),
        (0, s_empty, s_ns, tr_coded(1) as u16, 1, 1), // 0 fields, 0 methods
        (0, s_host, s_ns, tr_coded(1) as u16, 1, 1),  // field 1 (StaticInt), methods 1..4
        (0x100, s_sa, s_ns, tr_coded(2) as u16, 2, 4), // StructA: field 2 (X), methods 4..6
        (0x100, s_sb, s_ns, tr_coded(2) as u16, 3, 6), // StructB: 0 fields, 0 methods
        (0x100, s_en, s_ns, tr_coded(3) as u16, 3, 6), // MyEnum: field 3 (value__), 0 methods
        (0, s_del, s_ns, tr_coded(4) as u16, 4, 6),   // MyDelegate: method 6
        (0, s_gbox, s_ns, tr_coded(1) as u16, 4, 7),  // GenericBox`1: method 7
    ];
    for (flags, name, ns, ext, fl, ml) in typedefs_fixed {
        push_u32(&mut ts, flags);
        push_u16(&mut ts, name);
        push_u16(&mut ts, ns);
        push_u16(&mut ts, ext);
        push_u16(&mut ts, fl);
        push_u16(&mut ts, ml);
    }

    // Field (6 bytes each: flags(2), name(2), sig(2))
    for (flags, name, sig) in [
        (0x0010u16, s_si, b_f_i32),  // 1: Host::StaticInt (static)
        (0x0000u16, s_fx, b_f_i32),  // 2: StructA::X (instance)
        (0x0000u16, s_val, b_f_i32), // 3: MyEnum::value__ (instance)
    ] {
        push_u16(&mut ts, flags);
        push_u16(&mut ts, name);
        push_u16(&mut ts, sig);
    }

    // MethodDef (14 bytes each: rva(4), impl(2), flags(2), name(2), sig(2), param_list(2))
    for (name, sig) in [
        (s_target, b_m_void),
        (s_takesb, b_m_takesb),
        (s_virt, b_m_virt),
        (s_ctor, b_m_sa_ctor),
        (s_getval, b_m_sa_get),
        (s_ctor, b_m_del_ctor),
        (s_genid, b_m_gen_id),
    ] {
        push_u32(&mut ts, 0);
        push_u16(&mut ts, 0);
        push_u16(&mut ts, 0);
        push_u16(&mut ts, name);
        push_u16(&mut ts, sig);
        push_u16(&mut ts, 1);
    }

    // MemberRef (6 bytes each: parent(2), name(2), sig(2))
    // MemberRefParent tag: TypeSpec = 4 -> (rid << 3) | 4
    let ts1_parent = (1u16 << 3) | 4;
    push_u16(&mut ts, ts1_parent);
    push_u16(&mut ts, s_ctor);
    push_u16(&mut ts, b_m_virt); // void() hasthis
    push_u16(&mut ts, ts1_parent);
    push_u16(&mut ts, s_add);
    push_u16(&mut ts, b_m_list_add); // void(!0) hasthis

    // StandAloneSig (2 bytes each)
    for blob_idx in [
        b_loc_i32, b_loc_sa, b_loc_obj, b_loc_f64, b_loc_i64, b_loc_nint, b_loc_ext, b_loc_list,
        b_sa_calli,
    ] {
        push_u16(&mut ts, blob_idx);
    }

    // TypeSpec (2 bytes each)
    push_u16(&mut ts, b_ts_list_i32);
    push_u16(&mut ts, b_ts_ext);
    push_u16(&mut ts, b_ts_byref);
    push_u16(&mut ts, b_ts_ptr);
    push_u16(&mut ts, b_ts_typedbyref);

    // MethodSpec (4 bytes each: method(2), inst(2))
    // MethodDefOrRef tag: MethodDef = 0 -> (rid << 1)
    push_u16(&mut ts, 7 << 1);
    push_u16(&mut ts, b_ms_i32);
    push_u16(&mut ts, 7 << 1);
    push_u16(&mut ts, b_ms_f64);

    let meta = build_metadata(&s.bytes, &us.bytes, &guid, &b.bytes, &ts);
    TestMeta {
        meta,
        us_hello,
        sig_void,
        sig_ret_f64,
        sig_ret_i32,
        sig_param_nint_ret_byref,
        sig_param_struct_a_ret_void,
        sig_param_obj_ret_obj,
        sig_param_enum_ret_i32,
        sig_param_ext_ret_i32,
        sig_this_struct_a_ret_i32,
    }
}

fn verify(
    tm: &TestMeta,
    owner_td: Option<u32>,
    sig: &[u8],
    body_bytes: &[u8],
    mode: VerifyMode,
) -> varcha_core::Result<u16> {
    let md = Metadata::parse(&tm.meta)?;
    let body = MethodBody::parse(body_bytes)?;
    let need = body.verify_scratch()?;
    let mut scratch = vec![0u8; need];
    let map = md.verify_method_body(DEFAULT, owner_td, sig, body, mode, &mut scratch)?;
    Ok(map.maximum)
}

#[test]
fn dotnet10_runtime_sweep() {
    let dir = Path::new(DOTNET_DIR);
    if !dir.is_dir() {
        panic!("missing .NET 10.0.16 shared dir: {DOTNET_DIR}");
    }
    let profile = DEFAULT.with_options(STATIC_VIRTUAL);
    let mut total_bodies = 0usize;
    let mut total_valid_fail = 0usize;
    let mut total_verifiable_ok = 0usize;
    let mut total_verifiable_fail = 0usize;
    let mut scratch = Vec::new();

    for name in ASSEMBLIES {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let pe = PeImage::parse(&bytes).unwrap();
        let count = pe.metadata().table_rows(0x06);
        let mut asm_bodies = 0usize;
        let mut asm_valid_fail = 0usize;
        let mut asm_verif_ok = 0usize;
        let mut asm_verif_fail = 0usize;
        let mut max_scratch = 0usize;

        for rid in 1..=count {
            let Some(body) = pe.method_def_body(rid).unwrap() else {
                continue;
            };
            asm_bodies += 1;
            let need = body.verify_scratch().unwrap();
            if need > max_scratch {
                max_scratch = need;
            }
            if scratch.len() < need {
                scratch.resize(need, 0);
            }
            if pe
                .verify_method(profile, rid, VerifyMode::Valid, &mut scratch[..need])
                .is_err()
            {
                asm_valid_fail += 1;
            }
            if pe
                .verify_method(profile, rid, VerifyMode::Verifiable, &mut scratch[..need])
                .is_ok()
            {
                asm_verif_ok += 1;
            } else {
                asm_verif_fail += 1;
            }
        }
        eprintln!(
            "{name}: bodies={asm_bodies} valid_fail={asm_valid_fail} verif_ok={asm_verif_ok} verif_fail={asm_verif_fail} max_scratch={max_scratch}"
        );
        total_bodies += asm_bodies;
        total_valid_fail += asm_valid_fail;
        total_verifiable_ok += asm_verif_ok;
        total_verifiable_fail += asm_verif_fail;
    }
    eprintln!(
        "TOTAL: bodies={total_bodies} valid_fail={total_valid_fail} verif_ok={total_verifiable_ok} verif_fail={total_verifiable_fail}"
    );
    assert_eq!(total_valid_fail, 0);
    assert!(total_verifiable_ok > 30_000);
    assert!(total_verifiable_fail > 0);
}

#[test]
fn positive_verifiable_constructs() {
    let tm = build_test_meta();

    // Arithmetic on Int32, Int64, NativeInt, Float + conv.*
    let mut arith = vec![
        0x17, 0x18, 0x58, // 1 + 2 -> Int32
        0xd3, // conv.i -> NativeInt
        0x17, 0xd3, 0x58, // + conv.i(1) -> NativeInt
        0x6a, // conv.i8 -> Int64
        0x21,
    ];
    arith.extend_from_slice(&5i64.to_le_bytes());
    arith.extend_from_slice(&[0x58, 0x6c]); // add (Int64), conv.r8 (Float)
    arith.push(0x23);
    arith.extend_from_slice(&1.5f64.to_le_bytes());
    arith.extend_from_slice(&[0x58, 0x69, 0x2a]); // add (Float), conv.i4 (Int32), ret
    let body = fat_body(&arith, 4, true, 0);
    assert!(verify(&tm, Some(3), &tm.sig_ret_i32, &body, VerifyMode::Verifiable).is_ok());

    // Null + ObjRef branch merge
    let merge = [0x02, 0x2d, 0x03, 0x14, 0x2b, 0x01, 0x02, 0x2a];
    let body = fat_body(&merge, 2, true, 0);
    assert!(
        verify(
            &tm,
            Some(3),
            &tm.sig_param_obj_ret_obj,
            &body,
            VerifyMode::Verifiable
        )
        .is_ok()
    );

    // List<int> generic substitution (valid Add(int32) passes, Add(float64) fails)
    let list_ok = [
        0x73, 1, 0, 0, 0x0a, 0x0a, 0x06, 0x1f, 42, 0x6f, 2, 0, 0, 0x0a, 0x2a,
    ];
    let body = fat_body(&list_ok, 3, true, 0x1100_0008);
    assert!(verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Verifiable).is_ok());
    let mut list_bad = vec![0x73, 1, 0, 0, 0x0a, 0x0a, 0x06, 0x23];
    list_bad.extend_from_slice(&1.0f64.to_le_bytes());
    list_bad.extend_from_slice(&[0x6f, 2, 0, 0, 0x0a, 0x2a]);
    let body = fat_body(&list_bad, 3, true, 0x1100_0008);
    assert_eq!(
        verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Valid),
        Err(Error::Invalid)
    );

    // MethodSpec generic substitution: GenId<int32>(1) -> int32 passes, GenId<float64>(1.0) -> int32 fails
    let mspec_ok = [0x17, 0x28, 1, 0, 0, 0x2b, 0x2a];
    let body = fat_body(&mspec_ok, 2, true, 0);
    assert!(verify(&tm, Some(3), &tm.sig_ret_i32, &body, VerifyMode::Verifiable).is_ok());
    let mut mspec_bad = vec![0x23];
    mspec_bad.extend_from_slice(&1.0f64.to_le_bytes());
    mspec_bad.extend_from_slice(&[0x28, 2, 0, 0, 0x2b, 0x2a]);
    let body = fat_body(&mspec_bad, 2, true, 0);
    assert_eq!(
        verify(&tm, Some(3), &tm.sig_ret_i32, &body, VerifyMode::Valid),
        Err(Error::Invalid)
    );

    // Local enum underlying Int32 ops
    let enum_ok = [0x02, 0x17, 0x58, 0x2a];
    let body = fat_body(&enum_ok, 2, true, 0);
    assert!(
        verify(
            &tm,
            Some(3),
            &tm.sig_param_enum_ret_i32,
            &body,
            VerifyMode::Verifiable
        )
        .is_ok()
    );

    // Struct newobj & ByRef instance call (and owner arg 0 is ByRef for StructA)
    let struct_ok = [
        0x17, 0x73, 4, 0, 0, 0x06, 0x0a, 0x12, 0x00, 0x28, 5, 0, 0, 0x06, 0x2a,
    ];
    let body = fat_body(&struct_ok, 2, true, 0x1100_0002);
    assert!(verify(&tm, Some(3), &tm.sig_ret_i32, &body, VerifyMode::Verifiable).is_ok());
    // StructA::GetVal() itself reads ldarg.0 (ByRef) -> ldfld X
    let sa_get = [0x02, 0x7b, 2, 0, 0, 0x04, 0x2a];
    let body = fat_body(&sa_get, 2, true, 0);
    assert!(
        verify(
            &tm,
            Some(4),
            &tm.sig_this_struct_a_ret_i32,
            &body,
            VerifyMode::Verifiable
        )
        .is_ok()
    );

    // box / unbox.any
    let box_ok = [
        0x17, 0x8c, 4, 0, 0, 0x02, // wrong: int32 boxed as StructA
        0x2a,
    ];
    let body = fat_body(&box_ok, 2, true, 0);
    assert_eq!(
        verify(
            &tm,
            Some(3),
            &tm.sig_param_obj_ret_obj,
            &body,
            VerifyMode::Valid
        ),
        Err(Error::Invalid)
    );
    let box_sa = [
        0x02, 0x8c, 4, 0, 0, 0x02, 0xa5, 4, 0, 0, 0x02, 0x0a, 0x12, 0x00, 0x28, 5, 0, 0, 0x06, 0x2a,
    ];
    let body = fat_body(&box_sa, 2, true, 0x1100_0002);
    assert!(
        verify(
            &tm,
            Some(3),
            &[0x00, 0x01, 0x08, 0x11, td_coded(4)],
            &body,
            VerifyMode::Verifiable
        )
        .is_ok()
    );

    // Arrays: newarr, stelem.ref, ldelem.ref, stelem.i4, ldelem.i4, ldlen
    let arr_ok = [
        0x18, 0x8d, 1, 0, 0, 0x01, // newarr object[2]
        0x0a, 0x06, 0x16, 0x14, 0xa2, // stloc.0; ldloc.0; ldc.i4.0; ldnull; stelem.ref
        0x06, 0x16, 0x9a, 0x26, // ldloc.0; ldc.i4.0; ldelem.ref; pop
        0x06, 0x8e, 0x69, 0x2a, // ldloc.0; ldlen; conv.i4; ret
    ];
    let body = fat_body(&arr_ok, 4, true, 0x1100_0003);
    assert!(verify(&tm, Some(3), &tm.sig_ret_i32, &body, VerifyMode::Verifiable).is_ok());

    // Delegate creation: ldnull, ldftn, newobj MyDelegate::.ctor(object, native int)
    let del_ok = [
        0x14, 0xfe, 0x06, 1, 0, 0, 0x06, 0x73, 6, 0, 0, 0x06, 0x26, 0x2a,
    ];
    let body = fat_body(&del_ok, 2, true, 0);
    assert!(verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Verifiable).is_ok());

    // try / filter / catch / finally
    let eh_filter_code = [
        0xde, 0x07, // 00: leave.s 0x09 (try)
        0x26, 0x17, 0xfe, 0x11, // 02: pop, ldc.i4.1, endfilter (filter)
        0x26, 0xde, 0x00, // 06: pop, leave.s 0x09 (handler)
        0x2a, // 09: ret
    ];
    let body = fat_body_with_eh(
        &eh_filter_code,
        2,
        true,
        0,
        &[
            (1, 0, 2, 6, 3, 2), // Filter at 2, handler 6..9
        ],
    );
    assert!(verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Verifiable).is_ok());

    let eh_catch_finally = [
        0xde, 0x06, // 00: leave.s 0x08 (try)
        0x26, 0xde, 0x03, // 02: pop, leave.s 0x08 (catch)
        0x00, 0x00, // 05: nop, nop (finally pad)
        0xdc, // 07: endfinally
        0x2a, // 08: ret
    ];
    let body = fat_body_with_eh(
        &eh_catch_finally,
        2,
        true,
        0,
        &[
            (0, 0, 2, 2, 3, 0x0100_0005), // Catch System.Exception
            (2, 0, 5, 7, 1, 0),           // Finally
        ],
    );
    assert!(verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Verifiable).is_ok());

    // Synthetic max_stack = 65535 stays tightly bounded in verify_scratch().
    let huge_hdr = fat_body(&[0x17, 0x2a], u16::MAX, true, 0);
    let parsed = MethodBody::parse(&huge_hdr).unwrap();
    let need = parsed.verify_scratch().unwrap();
    assert!(need < 256, "unexpectedly large verify_scratch: {need}");
    let mut scratch = vec![0u8; need];
    assert_eq!(
        Metadata::parse(&tm.meta)
            .unwrap()
            .verify_method_body(
                DEFAULT,
                Some(3),
                &tm.sig_ret_i32,
                parsed,
                VerifyMode::Verifiable,
                &mut scratch[..need - 1]
            )
            .unwrap_err(),
        Error::Scratch(need)
    );
}

#[test]
fn invalid_cases_rejected_in_both_modes() {
    let tm = build_test_meta();
    let both_reject = |owner_td: Option<u32>, sig: &[u8], body: &[u8], label: &str| {
        assert_eq!(
            verify(&tm, owner_td, sig, body, VerifyMode::Valid),
            Err(Error::Invalid),
            "{label} should fail Valid"
        );
        assert_eq!(
            verify(&tm, owner_td, sig, body, VerifyMode::Verifiable),
            Err(Error::Invalid),
            "{label} should fail Verifiable"
        );
    };

    // 1. ldc.i4.1; ldc.r8 1.0; add
    let mut c1 = vec![0x17, 0x23];
    c1.extend_from_slice(&1.0f64.to_le_bytes());
    c1.extend_from_slice(&[0x58, 0x26, 0x2a]);
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c1, 2, true, 0),
        "int32 + float64",
    );

    // 2. ldstr "..."; stloc.0 where local 0 is int32
    let mut c2 = vec![0x72];
    c2.extend_from_slice(&tm.us_hello.to_le_bytes());
    c2.extend_from_slice(&[0x0a, 0x2a]);
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c2, 2, true, 0x1100_0001),
        "ldstr -> int32 local",
    );

    // 3. ldc.i4.1; ret in method returning float64
    let c3 = [0x17, 0x2a];
    both_reject(
        Some(3),
        &tm.sig_ret_f64,
        &fat_body(&c3, 2, true, 0),
        "int32 ret float64",
    );

    // 4. ldc.r4 1.0; brtrue.s ...
    let mut c4 = vec![0x22];
    c4.extend_from_slice(&1.0f32.to_le_bytes());
    c4.extend_from_slice(&[0x2d, 0x00, 0x2a]);
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c4, 2, true, 0),
        "float32 brtrue",
    );

    // 5. ldc.r8 1.0; switch (...)
    let mut c5 = vec![0x23];
    c5.extend_from_slice(&1.0f64.to_le_bytes());
    c5.extend_from_slice(&[0x45, 1, 0, 0, 0, 0, 0, 0, 0, 0x2a]);
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c5, 2, true, 0),
        "float64 switch",
    );

    // 6. StructA passed to parameter expecting StructB
    let c6 = [0x02, 0x28, 2, 0, 0, 0x06, 0x2a];
    both_reject(
        Some(3),
        &tm.sig_param_struct_a_ret_void,
        &fat_body(&c6, 2, true, 0),
        "StructA -> StructB",
    );

    // 7. Int32 passed to callvirt receiver expecting ObjRef
    let c7 = [0x17, 0x6f, 3, 0, 0, 0x06, 0x2a];
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c7, 2, true, 0),
        "Int32 callvirt receiver",
    );

    // 8. Mismatched CFG join: [Int32] and [Float] at height 1
    let mut c8 = vec![0x02, 0x2d, 0x03, 0x17, 0x2b, 0x09, 0x23];
    c8.extend_from_slice(&1.0f64.to_le_bytes());
    c8.extend_from_slice(&[0x26, 0x2a]);
    both_reject(
        Some(3),
        &[0x00, 0x01, 0x01, 0x08],
        &fat_body(&c8, 2, true, 0),
        "CFG join Int32/Float",
    );

    // 9a. ldelem.i4 with Float index
    let mut c9a = vec![0x14, 0x23];
    c9a.extend_from_slice(&1.0f64.to_le_bytes());
    c9a.extend_from_slice(&[0x94, 0x26, 0x2a]);
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c9a, 2, true, 0),
        "ldelem.i4 float index",
    );

    // 9b. ldelem.i4 with Int32 array operand
    let c9b = [0x17, 0x17, 0x94, 0x26, 0x2a];
    both_reject(
        Some(3),
        &tm.sig_void,
        &fat_body(&c9b, 2, true, 0),
        "ldelem.i4 int32 array",
    );
}

#[test]
fn valid_allows_unsafe_that_verifiable_rejects() {
    let tm = build_test_meta();

    let valid_only = |sig: &[u8], body: &[u8], label: &str| {
        assert!(
            verify(&tm, Some(3), sig, body, VerifyMode::Valid).is_ok(),
            "{label} should pass Valid"
        );
        assert_eq!(
            verify(&tm, Some(3), sig, body, VerifyMode::Verifiable),
            Err(Error::Invalid),
            "{label} should fail Verifiable"
        );
    };

    // init_locals == false with 1 local
    let b_noinit = fat_body(&[0x06, 0x2a], 2, false, 0x1100_0001);
    valid_only(&tm.sig_ret_i32, &b_noinit, "init_locals=false with 1 local");

    // init_locals == false with 0 locals passes both modes
    let b_noinit_zero = fat_body(&[0x2a], 2, false, 0);
    assert!(
        verify(
            &tm,
            Some(3),
            &tm.sig_void,
            &b_noinit_zero,
            VerifyMode::Verifiable
        )
        .is_ok()
    );

    // localloc
    let b_localloc = fat_body(&[0x1a, 0xfe, 0x0f, 0x26, 0x2a], 2, true, 0);
    valid_only(&tm.sig_void, &b_localloc, "localloc");

    // NativeInt returned as ByRef
    let b_nint_ret_byref = fat_body(&[0x02, 0x2a], 2, true, 0);
    valid_only(
        &tm.sig_param_nint_ret_byref,
        &b_nint_ret_byref,
        "NativeInt returned as ByRef",
    );

    // Indirect load through NativeInt
    let b_ldind_nint = fat_body(&[0x17, 0xd3, 0x4a, 0x2a], 2, true, 0);
    valid_only(&tm.sig_ret_i32, &b_ldind_nint, "ldind.i4 through NativeInt");

    // Unverifiable opcodes: cpblk, initblk, calli, jmp, mkrefany
    let b_cpblk = fat_body(
        &[0x17, 0xd3, 0x17, 0xd3, 0x1a, 0xfe, 0x17, 0x2a],
        3,
        true,
        0,
    );
    valid_only(&tm.sig_void, &b_cpblk, "cpblk");

    let b_initblk = fat_body(&[0x17, 0xd3, 0x16, 0x1a, 0xfe, 0x18, 0x2a], 3, true, 0);
    valid_only(&tm.sig_void, &b_initblk, "initblk");

    let b_calli = fat_body(&[0x17, 0xd3, 0x29, 9, 0, 0, 0x11, 0x2a], 2, true, 0);
    valid_only(&tm.sig_void, &b_calli, "calli");

    let b_jmp = fat_body(&[0x27, 1, 0, 0, 0x06], 0, true, 0);
    valid_only(&tm.sig_void, &b_jmp, "jmp");

    let b_mkrefany = fat_body(
        &[0x12, 0x00, 0xc6, 4, 0, 0, 0x02, 0x26, 0x2a],
        2,
        true,
        0x1100_0002,
    );
    valid_only(&tm.sig_void, &b_mkrefany, "mkrefany");

    // Pointer arithmetic: ByRef + int32
    let b_ptr_add = fat_body(&[0x12, 0x00, 0x17, 0x58, 0x26, 0x2a], 2, true, 0x1100_0001);
    valid_only(&tm.sig_void, &b_ptr_add, "ByRef + int32");

    // Unresolved external TypeRef value type treated as integer
    let b_ext_int = fat_body(&[0x02, 0x17, 0x58, 0x2a], 2, true, 0);
    valid_only(
        &tm.sig_param_ext_ret_i32,
        &b_ext_int,
        "ExternalValue + int32",
    );

    // Mono private opcode passes Valid under MONO, rejected under Verifiable
    let b_mono = fat_body(&[0xf0, 0x10, 0x00, 0x00, 0x00, 0x00, 0x2a], 2, true, 0);
    let md = Metadata::parse(&tm.meta).unwrap();
    let parsed = MethodBody::parse(&b_mono).unwrap();
    let need = parsed.verify_scratch().unwrap();
    let mut scratch = vec![0u8; need];
    assert!(
        md.verify_method_body(
            MONO,
            Some(3),
            &tm.sig_void,
            parsed,
            VerifyMode::Valid,
            &mut scratch
        )
        .is_ok()
    );
    assert_eq!(
        md.verify_method_body(
            MONO,
            Some(3),
            &tm.sig_void,
            parsed,
            VerifyMode::Verifiable,
            &mut scratch
        )
        .unwrap_err(),
        Error::Invalid
    );
}

#[test]
fn coreclr_differential_invalid_program_exception() {
    if !Path::new(DOTNET_BIN).is_file() {
        panic!("missing dotnet binary: {DOTNET_BIN}");
    }
    let tmp = std::env::temp_dir().join(format!("varcha_cil_verify_diff_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    std::fs::write(
        tmp.join("Diff.csproj"),
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <Optimize>true</Optimize>
  </PropertyGroup>
</Project>
"#,
    )
    .unwrap();

    std::fs::write(
        tmp.join("Program.cs"),
        r#"using System;
using System.Runtime.CompilerServices;

public struct StructA { public int X; }
public struct StructB { public int Y; }

public class Program
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void TakeB(StructB b) { }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public void Inst() { }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case1_IntPlusFloat()
    {
        double d = 1.0;
        int i = 1;
        Console.WriteLine(d + i + 2.0 + 3.0 + 4.0);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case2_StrToIntLocal()
    {
        int x = Environment.TickCount;
        int y = x + 1;
        Console.WriteLine("hi");
        Console.WriteLine(x + y);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static double Case3_IntRetFloat()
    {
        double a = 1.0;
        double b = 2.0;
        return a + b + 3.0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case4_FloatBranch()
    {
        float f = 1.0f;
        if (f != 0.0f) Console.WriteLine("nz");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case5_FloatSwitch()
    {
        double d = 1.0;
        int k = (int)d;
        switch (k) { case 0: Console.WriteLine(0); break; default: Console.WriteLine(1); break; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case6_StructAToB(StructA a)
    {
        StructB b = default;
        b.Y = a.X;
        TakeB(b);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case7_IntCallvirt()
    {
        Program p = new Program();
        p.Inst();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case8_BadJoin(int flag)
    {
        double v = flag != 0 ? 1.0 : 2.0;
        Console.WriteLine(v);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case9_LdelemFloatIdx()
    {
        int[] arr = new int[2];
        double d = 1.0;
        Console.WriteLine(arr[(int)d]);
    }

    public static int Main(string[] args)
    {
        int which = int.Parse(args[0]);
        if (which == 0) return 0;
        try
        {
            switch (which)
            {
                case 1: Case1_IntPlusFloat(); break;
                case 2: Case2_StrToIntLocal(); break;
                case 3: _ = Case3_IntRetFloat(); break;
                case 4: Case4_FloatBranch(); break;
                case 5: Case5_FloatSwitch(); break;
                case 6: Case6_StructAToB(default); break;
                case 7: Case7_IntCallvirt(); break;
                case 8: Case8_BadJoin(1); break;
                case 9: Case9_LdelemFloatIdx(); break;
            }
            return 2; // should have thrown InvalidProgramException
        }
        catch (InvalidProgramException)
        {
            return 0;
        }
    }
}
"#,
    )
    .unwrap();

    let status = Command::new(DOTNET_BIN)
        .args(["build", "-c", "Release", "--nologo", "-v", "q"])
        .current_dir(&tmp)
        .status()
        .unwrap();
    assert!(status.success(), "dotnet build failed");

    let dll_path = tmp.join("bin/Release/net10.0/Diff.dll");
    let mut dll = std::fs::read(&dll_path).unwrap();

    let (take_b_tok, inst_tok, us_hi_tok, patches) = {
        let pe = PeImage::parse(&dll).unwrap();
        let meta = pe.metadata();
        let find_method = |name: &str| -> (u32, u32) {
            for rid in 1..=meta.table_rows(0x06) {
                let md = meta.method_def(rid).unwrap();
                if md.name == name {
                    return (rid, md.rva);
                }
            }
            panic!("method not found: {name}");
        };
        let (take_b_rid, _) = find_method("TakeB");
        let (inst_rid, _) = find_method("Inst");
        // Find a valid #US string token from Case2_StrToIntLocal's ldstr instruction.
        let (c2_rid, _) = find_method("Case2_StrToIntLocal");
        let c2_body = pe.method_def_body(c2_rid).unwrap().unwrap();
        let mut us_tok = 0u32;
        let mut off = 0usize;
        while off < c2_body.code().len() {
            let (i, _) = varcha_cil::decode(
                DEFAULT,
                &c2_body.code()[off..],
                off as u64,
                varcha_core::State::default(),
                true,
            )
            .unwrap();
            if i.code == 0x72 {
                us_tok = varcha_cil::tokens(&i).unwrap().next().unwrap().value;
                break;
            }
            off += i.bytes.len();
        }
        assert_ne!(us_tok, 0);

        let mut c1 = vec![0x17, 0x23];
        c1.extend_from_slice(&1.0f64.to_le_bytes());
        c1.extend_from_slice(&[0x58, 0x26, 0x2a]);

        let mut c2 = vec![0x72];
        c2.extend_from_slice(&us_tok.to_le_bytes());
        c2.extend_from_slice(&[0x0a, 0x2a]);

        let c3 = vec![0x17, 0x2a];

        let mut c4 = vec![0x22];
        c4.extend_from_slice(&1.0f32.to_le_bytes());
        c4.extend_from_slice(&[0x2d, 0x00, 0x2a]);

        let mut c5 = vec![0x23];
        c5.extend_from_slice(&1.0f64.to_le_bytes());
        c5.extend_from_slice(&[0x45, 1, 0, 0, 0, 0, 0, 0, 0, 0x2a]);

        let mut c6 = vec![0x02, 0x28];
        c6.extend_from_slice(&(0x0600_0000 | take_b_rid).to_le_bytes());
        c6.push(0x2a);

        let mut c7 = vec![0x17, 0x6f];
        c7.extend_from_slice(&(0x0600_0000 | inst_rid).to_le_bytes());
        c7.push(0x2a);

        let mut c8 = vec![0x02, 0x2d, 0x03, 0x17, 0x2b, 0x09, 0x23];
        c8.extend_from_slice(&1.0f64.to_le_bytes());
        c8.extend_from_slice(&[0x26, 0x2a]);

        let mut c9 = vec![0x14, 0x23];
        c9.extend_from_slice(&1.0f64.to_le_bytes());
        c9.extend_from_slice(&[0x94, 0x26, 0x2a]);

        let specs: [(&str, Vec<u8>); 9] = [
            ("Case1_IntPlusFloat", c1),
            ("Case2_StrToIntLocal", c2),
            ("Case3_IntRetFloat", c3),
            ("Case4_FloatBranch", c4),
            ("Case5_FloatSwitch", c5),
            ("Case6_StructAToB", c6),
            ("Case7_IntCallvirt", c7),
            ("Case8_BadJoin", c8),
            ("Case9_LdelemFloatIdx", c9),
        ];

        let mut patches = Vec::new();
        for (name, new_il) in specs {
            let (rid, rva) = find_method(name);
            let body = pe.method_def_body(rid).unwrap().unwrap();
            let file_off = pe.rva_to_offset(rva).unwrap();
            let hdr_size = match body.header() {
                varcha_cil::method::Header::Tiny => 1usize,
                varcha_cil::method::Header::Fat { .. } => 12usize,
            };
            let orig_len = body.code().len();
            assert!(
                new_il.len() <= orig_len,
                "{name}: patched IL ({}) > original ({orig_len})",
                new_il.len()
            );
            patches.push((name, rid, file_off, hdr_size, orig_len, new_il));
        }
        (take_b_rid, inst_rid, us_tok, patches)
    };
    let _ = (take_b_tok, inst_tok, us_hi_tok);

    for (name, _rid, file_off, hdr_size, orig_len, new_il) in &patches {
        let code_off = file_off + hdr_size;
        dll[code_off..code_off + new_il.len()].copy_from_slice(new_il);
        for b in &mut dll[code_off + new_il.len()..code_off + orig_len] {
            *b = 0x00; // trailing nop padding (unreachable after ret)
        }
        let _ = name;
    }
    std::fs::write(&dll_path, &dll).unwrap();

    // Verify our analyzer rejects every single patched method in both modes.
    let pe = PeImage::parse(&dll).unwrap();
    let mut scratch = Vec::new();
    for (name, rid, _, _, _, _) in &patches {
        let body = pe.method_def_body(*rid).unwrap().unwrap();
        let need = body.verify_scratch().unwrap();
        if scratch.len() < need {
            scratch.resize(need, 0);
        }
        assert_eq!(
            pe.verify_method(DEFAULT, *rid, VerifyMode::Valid, &mut scratch[..need])
                .unwrap_err(),
            Error::Invalid,
            "expected Valid rejection for {name}"
        );
        assert_eq!(
            pe.verify_method(DEFAULT, *rid, VerifyMode::Verifiable, &mut scratch[..need])
                .unwrap_err(),
            Error::Invalid,
            "expected Verifiable rejection for {name}"
        );
    }

    // Confirm CoreCLR 10.0.16 throws InvalidProgramException for every case 1..=9 (and 0 succeeds).
    for case_id in 0..=9 {
        let out = Command::new(DOTNET_BIN)
            .arg(&dll_path)
            .arg(case_id.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "CoreCLR differential failed for case {case_id}: status={:?} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn eh_positive_and_valid_only_cases() {
    let tm = build_test_meta();
    let both_ok = |sig: &[u8], body: &[u8], label: &str| {
        assert!(
            verify(&tm, Some(3), sig, body, VerifyMode::Valid).is_ok(),
            "{label} should pass Valid"
        );
        assert!(
            verify(&tm, Some(3), sig, body, VerifyMode::Verifiable).is_ok(),
            "{label} should pass Verifiable"
        );
    };

    // rethrow inside a filter handler block
    let filter_rethrow = [
        0xde, 0x06, // 00: leave.s 08 (try 0..2)
        0x26, 0x17, 0xfe, 0x11, // 02: pop; ldc.i4.1; endfilter (filter 2..6)
        0xfe, 0x1a, // 06: rethrow (handler 6..8)
        0x2a, // 08: ret
    ];
    both_ok(
        &tm.sig_void,
        &fat_body_with_eh(&filter_rethrow, 2, true, 0, &[(1, 0, 2, 6, 2, 2)]),
        "rethrow in filter handler",
    );

    // rethrow inside a try nested inside a catch handler (ignoring inner try)
    let nested_try_rethrow = [
        0xde, 0x03, // 00: leave.s 05 (outer try 0..2)
        0xfe, 0x1a, // 02: rethrow (inner try 2..4, outer catch 2..5)
        0xdc, // 04: endfinally (inner finally 4..5)
        0x2a, // 05: ret
    ];
    both_ok(
        &tm.sig_void,
        &fat_body_with_eh(
            &nested_try_rethrow,
            2,
            true,
            0,
            &[
                (0, 0, 2, 2, 3, 0x0100_0005), // outer catch System.Exception
                (2, 2, 2, 4, 1, 0),           // inner finally
            ],
        ),
        "rethrow in try nested in catch",
    );

    // Multiple catch clauses sharing the exact same try span + entering try at its start
    let shared_try = [
        0x2b, 0x00, // 00: br.s 02 (enters try at start 02)
        0xde, 0x06, // 02: leave.s 0a (try 02..04)
        0x26, 0xde, 0x03, // 04: pop; leave.s 0a (catch 1: 04..07)
        0x26, 0xde, 0x00, // 07: pop; leave.s 0a (catch 2: 07..0a)
        0x2a, // 0a: ret
    ];
    both_ok(
        &tm.sig_void,
        &fat_body_with_eh(
            &shared_try,
            2,
            true,
            0,
            &[
                (0, 2, 2, 4, 3, 0x0100_0005), // System.Exception
                (0, 2, 2, 7, 3, 0x0100_0007), // Ext.List`1 (constructed ref seed)
            ],
        ),
        "shared try span with branch to try.start and constructed ref catch",
    );

    // Fault handler ending with endfinally
    let fault_ok = [
        0xde, 0x01, // 00: leave.s 03 (try 0..2)
        0xdc, // 02: endfinally (fault 2..3)
        0x2a, // 03: ret
    ];
    both_ok(
        &tm.sig_void,
        &fat_body_with_eh(&fault_ok, 1, true, 0, &[(4, 0, 2, 2, 1, 0)]),
        "fault handler with endfinally",
    );

    // Catch of a value type (StructA / Ext.SomeValue): allowed in Valid, rejected in Verifiable
    let catch_vt = [
        0xde, 0x03, // 00: leave.s 05
        0x26, 0xde, 0x00, // 02: pop; leave.s 05
        0x2a, // 05: ret
    ];
    for (tok, label) in [
        (0x0200_0004, "catch StructA"),
        (0x1b00_0002, "catch VALUETYPE Ext.SomeValue"),
    ] {
        let body = fat_body_with_eh(&catch_vt, 2, true, 0, &[(0, 0, 2, 2, 3, tok)]);
        assert!(
            verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Valid).is_ok(),
            "{label} should pass Valid"
        );
        assert_eq!(
            verify(&tm, Some(3), &tm.sig_void, &body, VerifyMode::Verifiable),
            Err(Error::Invalid),
            "{label} should fail Verifiable"
        );
    }

    // tail. call followed by ret outside all EH regions succeeds
    let tail_ok = [0xfe, 0x14, 0x28, 1, 0, 0, 0x06, 0x2a];
    both_ok(
        &tm.sig_void,
        &fat_body(&tail_ok, 0, true, 0),
        "tail outside EH",
    );
}

#[test]
fn eh_negative_cases_rejected() {
    let tm = build_test_meta();
    let both_reject = |body: &[u8], expected: Error, label: &str| {
        assert_eq!(
            verify(&tm, Some(3), &tm.sig_void, body, VerifyMode::Valid),
            Err(expected),
            "{label} should fail Valid"
        );
        assert_eq!(
            verify(&tm, Some(3), &tm.sig_void, body, VerifyMode::Verifiable),
            Err(expected),
            "{label} should fail Verifiable"
        );
    };

    // 1a. br.s jumping out of try without leave
    let br_out_try = [
        0x2b, 0x03, // 00: br.s 05 (try 0..2)
        0x26, 0xde, 0x00, // 02: pop; leave.s 05 (catch 2..5)
        0x2a, // 05: ret
    ];
    both_reject(
        &fat_body_with_eh(&br_out_try, 2, true, 0, &[(0, 0, 2, 2, 3, 0x0100_0005)]),
        Error::Invalid,
        "br.s out of try",
    );

    // 1b. switch jumping out of try without leave
    let sw_out_try = [
        0x16, // 00: ldc.i4.0 (try 0..10)
        0x45, 1, 0, 0, 0, 3, 0, 0, 0, // 01: switch -> 13 (0x0d)
        0x26, 0xde, 0x00, // 10: pop; leave.s 13 (catch 10..13)
        0x2a, // 13: ret
    ];
    both_reject(
        &fat_body_with_eh(&sw_out_try, 2, true, 0, &[(0, 0, 10, 10, 3, 0x0100_0005)]),
        Error::Invalid,
        "switch out of try",
    );

    // 2a. br.s jumping from outside into catch handler
    let br_into_catch = [
        0x14, // 00: ldnull
        0x2b, 0x02, // 01: br.s 05 (into catch)
        0xde, 0x03, // 03: leave.s 08 (try 3..5)
        0x26, 0xde, 0x00, // 05: pop; leave.s 08 (catch 5..8)
        0x2a, // 08: ret
    ];
    both_reject(
        &fat_body_with_eh(&br_into_catch, 2, true, 0, &[(0, 3, 2, 5, 3, 0x0100_0005)]),
        Error::Invalid,
        "br.s into catch",
    );

    // 2b. br.s jumping from outside into finally handler
    let br_into_finally = [
        0x2b, 0x02, // 00: br.s 04 (into finally)
        0xde, 0x01, // 02: leave.s 05 (try 2..4)
        0xdc, // 04: endfinally (finally 4..5)
        0x2a, // 05: ret
    ];
    both_reject(
        &fat_body_with_eh(&br_into_finally, 1, true, 0, &[(2, 2, 2, 4, 1, 0)]),
        Error::Invalid,
        "br.s into finally",
    );

    // 2c. br.s jumping from outside into the middle of try
    let br_mid_try = [
        0x2b, 0x01, // 00: br.s 03 (middle of try 2..5)
        0x00, // 02: nop (try.start)
        0xde, 0x03, // 03: leave.s 08
        0x26, 0xde, 0x00, // 05: pop; leave.s 08 (catch 5..8)
        0x2a, // 08: ret
    ];
    both_reject(
        &fat_body_with_eh(&br_mid_try, 2, true, 0, &[(0, 2, 3, 5, 3, 0x0100_0005)]),
        Error::Invalid,
        "br.s into middle of try",
    );

    // 3. Fallthrough off the end of try into catch handler
    let fallthrough_try = [
        0x14, // 00: ldnull (try 0..1)
        0x26, 0xde, 0x00, // 01: pop; leave.s 04 (catch 1..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &fallthrough_try,
            2,
            true,
            0,
            &[(0, 0, 1, 1, 3, 0x0100_0005)],
        ),
        Error::Invalid,
        "fallthrough from try into catch",
    );

    // 4a. ret directly inside try
    let ret_in_try = [
        0x2a, // 00: ret (try 0..1)
        0x26, 0xde, 0x00, // 01: pop; leave.s 04 (catch 1..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(&ret_in_try, 2, true, 0, &[(0, 0, 1, 1, 3, 0x0100_0005)]),
        Error::Invalid,
        "ret in try",
    );

    // 4b. ret directly inside finally
    let ret_in_finally = [
        0xde, 0x01, // 00: leave.s 03 (try 0..2)
        0x2a, // 02: ret (finally 2..3)
        0x2a, // 03: ret
    ];
    both_reject(
        &fat_body_with_eh(&ret_in_finally, 1, true, 0, &[(2, 0, 2, 2, 1, 0)]),
        Error::Invalid,
        "ret in finally",
    );

    // 4c. jmp directly inside try (rejected in both modes)
    let jmp_in_try = [
        0x27, 1, 0, 0, 0x06, // 00: jmp Target (try 0..5)
        0x26, 0xde, 0x00, // 05: pop; leave.s 08 (catch 5..8)
        0x2a, // 08: ret
    ];
    both_reject(
        &fat_body_with_eh(&jmp_in_try, 2, true, 0, &[(0, 0, 5, 5, 3, 0x0100_0005)]),
        Error::Invalid,
        "jmp in try",
    );

    // 4d. tail. call directly inside try
    let tail_in_try = [
        0xfe, 0x14, 0x28, 1, 0, 0, 0x06, 0x2a, // 00..08: tail. call Target; ret (try 0..8)
        0x26, 0xde, 0x00, // 08: pop; leave.s 11 (catch 8..11)
        0x2a, // 11: ret
    ];
    both_reject(
        &fat_body_with_eh(&tail_in_try, 2, true, 0, &[(0, 0, 8, 8, 3, 0x0100_0005)]),
        Error::Invalid,
        "tail. call in try",
    );

    // 5a. leave.s exiting finally handler
    let leave_finally = [
        0xde, 0x02, // 00: leave.s 04 (try 0..2)
        0xde, 0x00, // 02: leave.s 04 (finally 2..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(&leave_finally, 1, true, 0, &[(2, 0, 2, 2, 2, 0)]),
        Error::Invalid,
        "leave.s out of finally",
    );

    // 5b. leave.s exiting fault handler
    both_reject(
        &fat_body_with_eh(&leave_finally, 1, true, 0, &[(4, 0, 2, 2, 2, 0)]),
        Error::Invalid,
        "leave.s out of fault",
    );

    // 5c. leave.s exiting filter block
    let leave_filter = [
        0xde, 0x09, // 00: leave.s 0b (try 0..2)
        0xde, 0x07, // 02: leave.s 0b (filter 2..8)
        0x26, 0x17, 0xfe, 0x11, // 04: pop; ldc.i4.1; endfilter
        0x26, 0xde, 0x00, // 08: pop; leave.s 0b (handler 8..11)
        0x2a, // 0b: ret
    ];
    both_reject(
        &fat_body_with_eh(&leave_filter, 2, true, 0, &[(1, 0, 2, 8, 3, 2)]),
        Error::Invalid,
        "leave.s out of filter",
    );

    // 6a. endfinally outside finally/fault
    both_reject(
        &fat_body(&[0xdc, 0x2a], 1, true, 0),
        Error::Invalid,
        "endfinally outside handler",
    );

    // 6b. endfinally inside catch
    let endfinally_in_catch = [
        0xde, 0x02, // 00: leave.s 04 (try 0..2)
        0x26, 0xdc, // 02: pop; endfinally (catch 2..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &endfinally_in_catch,
            2,
            true,
            0,
            &[(0, 0, 2, 2, 2, 0x0100_0005)],
        ),
        Error::Invalid,
        "endfinally in catch",
    );

    // 6c. endfinally inside try nested in finally
    let endfinally_in_nested_try = [
        0xde, 0x06, // 00: leave.s 08 (outer try 0..2)
        0xdc, // 02: endfinally (inner try 2..3, outer finally 2..8)
        0x26, 0xde, 0x00, // 03: pop; leave.s 06 (inner catch 3..6)
        0x00, 0xdc, // 06: nop; endfinally
        0x2a, // 08: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &endfinally_in_nested_try,
            2,
            true,
            0,
            &[
                (2, 0, 2, 2, 6, 0),           // outer finally
                (0, 2, 1, 3, 3, 0x0100_0005), // inner catch
            ],
        ),
        Error::Invalid,
        "endfinally in try nested in finally",
    );

    // 6d. endfinally with non-empty stack
    let endfinally_nonempty = [
        0xde, 0x02, // 00: leave.s 04 (try 0..2)
        0x17, 0xdc, // 02: ldc.i4.1; endfinally (finally 2..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(&endfinally_nonempty, 2, true, 0, &[(2, 0, 2, 2, 2, 0)]),
        Error::Invalid,
        "endfinally with non-empty stack",
    );

    // 7a. rethrow outside any handler
    both_reject(
        &fat_body(&[0xfe, 0x1a, 0x2a], 1, true, 0),
        Error::Invalid,
        "rethrow outside handler",
    );

    // 7b. rethrow inside finally
    let rethrow_finally = [
        0xde, 0x02, // 00: leave.s 04 (try 0..2)
        0xfe, 0x1a, // 02: rethrow (finally 2..4)
        0x2a, // 04: ret
    ];
    both_reject(
        &fat_body_with_eh(&rethrow_finally, 1, true, 0, &[(2, 0, 2, 2, 2, 0)]),
        Error::Invalid,
        "rethrow in finally",
    );

    // 7c. rethrow inside finally nested inside catch
    let rethrow_inner_finally = [
        0xde, 0x05, // 00: leave.s 07 (outer try 0..2)
        0xde, 0x02, // 02: leave.s 06 (inner try 2..4, outer catch 2..7)
        0xfe, 0x1a, // 04: rethrow (inner finally 4..6)
        0x00, // 06: nop
        0x2a, // 07: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &rethrow_inner_finally,
            2,
            true,
            0,
            &[
                (0, 0, 2, 2, 5, 0x0100_0005), // outer catch
                (2, 2, 2, 4, 2, 0),           // inner finally
            ],
        ),
        Error::Invalid,
        "rethrow in finally nested in catch",
    );

    // 7d. rethrow inside filter block
    let rethrow_filter = [
        0xde, 0x08, // 00: leave.s 0a (try 0..2)
        0xfe, 0x1a, 0x17, 0xfe, 0x11, // 02: rethrow; ldc.i4.1; endfilter (filter 2..7)
        0x26, 0xde, 0x00, // 07: pop; leave.s 0a (handler 7..10)
        0x2a, // 0a: ret
    ];
    both_reject(
        &fat_body_with_eh(&rethrow_filter, 2, true, 0, &[(1, 0, 2, 7, 3, 2)]),
        Error::Invalid,
        "rethrow in filter block",
    );

    // 8a. endfilter outside filter block
    both_reject(
        &fat_body(&[0x17, 0xfe, 0x11, 0x2a], 1, true, 0),
        Error::Invalid,
        "endfilter outside filter",
    );

    // 8b. filter block not ending with endfilter
    let filter_no_end = [
        0xde, 0x05, // 00: leave.s 07 (try 0..2)
        0x26, 0x00, // 02: pop; nop (filter 2..4)
        0x26, 0xde, 0x00, // 04: pop; leave.s 07 (handler 4..7)
        0x2a, // 07: ret
    ];
    both_reject(
        &fat_body_with_eh(&filter_no_end, 2, true, 0, &[(1, 0, 2, 4, 3, 2)]),
        Error::Invalid,
        "filter not ending with endfilter",
    );

    // 8c. filter block with interior endfilter before handler start
    let filter_interior_end = [
        0xde, 0x08, // 00: leave.s 0a (try 0..2)
        0x26, 0x17, 0xfe, 0x11, 0x00, // 02: pop; ldc.i4.1; endfilter; nop (filter 2..7)
        0x26, 0xde, 0x00, // 07: pop; leave.s 0a (handler 7..10)
        0x2a, // 0a: ret
    ];
    both_reject(
        &fat_body_with_eh(&filter_interior_end, 2, true, 0, &[(1, 0, 2, 7, 3, 2)]),
        Error::Invalid,
        "filter with interior endfilter",
    );

    // 9a. Overlapping try and handler ranges
    let overlap_try_handler = [
        0xde, 0x04, // 00: leave.s 06 (try 0..3)
        0x00, // 02: nop
        0x26, 0xde, 0x00, // 03: pop; leave.s 06 (handler 2..6 overlaps 0..3)
        0x2a, // 06: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &overlap_try_handler,
            2,
            true,
            0,
            &[(0, 0, 3, 2, 4, 0x0100_0005)],
        ),
        Error::Invalid,
        "overlapping try and handler",
    );

    // 9b. Filter range overlapping protected try
    let filter_overlap_try = [
        0xde, 0x08, // 00: leave.s 0a (try 0..3)
        0x00, // 02: nop
        0x26, 0x17, 0xfe, 0x11, // 03: pop; ldc.i4.1; endfilter (filter 2..7 overlaps 0..3)
        0x26, 0xde, 0x00, // 07: pop; leave.s 0a
        0x2a, // 0a: ret
    ];
    both_reject(
        &fat_body_with_eh(&filter_overlap_try, 2, true, 0, &[(1, 0, 3, 7, 3, 2)]),
        Error::Invalid,
        "filter overlapping try",
    );

    // 9c. Partially overlapping try blocks (improper nesting)
    let partial_tries = [
        0x00, 0x00, // 00..02
        0xde, 0x07, // 02: leave.s 0b
        0x00, // 04: nop
        0x26, 0xde, 0x03, // 05: pop; leave.s 0b (catch 1: 5..8)
        0x26, 0xde, 0x00, // 08: pop; leave.s 0b (catch 2: 8..11)
        0x2a, // 0b: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &partial_tries,
            2,
            true,
            0,
            &[
                (0, 0, 4, 5, 3, 0x0100_0005), // try 0..4
                (0, 2, 3, 8, 3, 0x0100_0005), // try 2..5 (partially overlaps 0..4)
            ],
        ),
        Error::Invalid,
        "partially overlapping tries",
    );

    // 9d. Identical handler spans and Try == Handler
    let same_handler = [
        0xde, 0x03, // 00: leave.s 05
        0x26, 0xde, 0x00, // 02: pop; leave.s 05
        0x2a, // 05: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &same_handler,
            2,
            true,
            0,
            &[(0, 0, 2, 2, 3, 0x0100_0005), (0, 0, 2, 2, 3, 0x0100_0007)],
        ),
        Error::Invalid,
        "identical handler spans",
    );
    let try_eq_handler = [
        0xde, 0x05, // 00: leave.s 07
        0x26, 0xde, 0x02, // 02: pop; leave.s 07 (clause 0 handler 2..5 == clause 1 try 2..5)
        0xdc, 0x00, // 05: endfinally; nop (clause 1 handler 5..7)
        0x2a, // 07: ret
    ];
    both_reject(
        &fat_body_with_eh(
            &try_eq_handler,
            2,
            true,
            0,
            &[(0, 0, 2, 2, 3, 0x0100_0005), (2, 2, 3, 5, 2, 0)],
        ),
        Error::Invalid,
        "try equals handler",
    );

    // 9e. Catch with invalid non-type token, out-of-range RID, ByRef, Ptr, TypedByRef
    let simple_catch = [0xde, 0x03, 0x26, 0xde, 0x00, 0x2a];
    both_reject(
        &fat_body_with_eh(&simple_catch, 2, true, 0, &[(0, 0, 2, 2, 3, 0x0600_0001)]),
        Error::Invalid,
        "catch non-type MethodDef token",
    );
    both_reject(
        &fat_body_with_eh(&simple_catch, 2, true, 0, &[(0, 0, 2, 2, 3, 0x0100_0099)]),
        Error::Range,
        "catch out-of-range TypeRef token",
    );
    for (tok, label) in [
        (0x1b00_0003, "catch ByRef"),
        (0x1b00_0004, "catch Ptr"),
        (0x1b00_0005, "catch TypedByRef"),
    ] {
        both_reject(
            &fat_body_with_eh(&simple_catch, 2, true, 0, &[(0, 0, 2, 2, 3, tok)]),
            Error::Invalid,
            label,
        );
    }
}

#[test]
fn coreclr_eh_differential_invalid_program_exception() {
    if !Path::new(DOTNET_BIN).is_file() {
        panic!("missing dotnet binary: {DOTNET_BIN}");
    }
    let tmp =
        std::env::temp_dir().join(format!("varcha_cil_eh_verify_diff_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    std::fs::write(
        tmp.join("DiffEh.csproj"),
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <Optimize>true</Optimize>
  </PropertyGroup>
</Project>
"#,
    )
    .unwrap();

    std::fs::write(
        tmp.join("Program.cs"),
        r#"using System;
using System.Runtime.CompilerServices;

public class Program
{
    public static volatile int Sink;

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case1_BrOutOfTry()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case2_BrIntoCatch()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case3_BrIntoFinally()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        finally { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case4_FallthroughTryToCatch()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case5_RetInTry()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case6_RetInFinally()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        finally { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case7_LeaveOutOfFinally()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        finally { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case8_EndfinallyOutside()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case9_EndfinallyNonEmptyStack()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        finally { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case10_RethrowOutside()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case11_EndfilterOutside()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case12_FilterNoEndfilter()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception e) when (e.Message.Length > 0) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case13_OverlappingTryHandler()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case14_PartialOverlapTries()
    {
        try { try { Sink = 1; Sink = 2; } catch (Exception) { Sink = 3; } }
        catch (Exception) { Sink = 4; Sink = 5; }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Case15_InvalidCatchToken()
    {
        try { Sink = 1; Sink = 2; Sink = 3; Sink = 4; }
        catch (Exception) { Sink = 5; Sink = 6; }
    }

    public static int Main(string[] args)
    {
        int which = int.Parse(args[0]);
        if (which == 0) return 0;
        try
        {
            switch (which)
            {
                case 1: Case1_BrOutOfTry(); break;
                case 2: Case2_BrIntoCatch(); break;
                case 3: Case3_BrIntoFinally(); break;
                case 4: Case4_FallthroughTryToCatch(); break;
                case 5: Case5_RetInTry(); break;
                case 6: Case6_RetInFinally(); break;
                case 7: Case7_LeaveOutOfFinally(); break;
                case 8: Case8_EndfinallyOutside(); break;
                case 9: Case9_EndfinallyNonEmptyStack(); break;
                case 10: Case10_RethrowOutside(); break;
                case 11: Case11_EndfilterOutside(); break;
                case 12: Case12_FilterNoEndfilter(); break;
                case 13: Case13_OverlappingTryHandler(); break;
                case 14: Case14_PartialOverlapTries(); break;
                case 15: Case15_InvalidCatchToken(); break;
            }
            return 2;
        }
        catch (InvalidProgramException)
        {
            return 0;
        }
    }
}
"#,
    )
    .unwrap();

    let status = Command::new(DOTNET_BIN)
        .args(["build", "-c", "Release", "--nologo", "-v", "q"])
        .current_dir(&tmp)
        .status()
        .unwrap();
    assert!(status.success(), "dotnet build failed");

    let dll_path = tmp.join("bin/Release/net10.0/DiffEh.dll");
    let mut dll = std::fs::read(&dll_path).unwrap();

    let specs = {
        let pe = PeImage::parse(&dll).unwrap();
        let meta = pe.metadata();
        let find_method = |name: &str| -> (u32, u32) {
            for rid in 1..=meta.table_rows(0x06) {
                let md = meta.method_def(rid).unwrap();
                if md.name == name {
                    return (rid, md.rva);
                }
            }
            panic!("method not found: {name}");
        };
        let (c1_rid, _) = find_method("Case1_BrOutOfTry");
        let c1_body = pe.method_def_body(c1_rid).unwrap().unwrap();
        let exc_tok = match c1_body.clauses().next().unwrap().kind {
            varcha_cil::method::Handler::Catch(t) => t,
            other => panic!("expected Catch clause, got {other:?}"),
        };
        let bad_method_tok = 0x0600_0000 | c1_rid;

        type EhClauseSpec = (u16, u16, u8, u16, u8, u32);
        let cases: Vec<(&str, Vec<u8>, Vec<EhClauseSpec>)> = vec![
            (
                "Case1_BrOutOfTry",
                vec![0x2b, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 0, 2, 2, 3, exc_tok)],
            ),
            (
                "Case2_BrIntoCatch",
                vec![0x14, 0x2b, 0x02, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 3, 2, 5, 3, exc_tok)],
            ),
            (
                "Case3_BrIntoFinally",
                vec![0x2b, 0x02, 0xde, 0x01, 0xdc, 0x2a],
                vec![(2, 2, 2, 4, 1, 0)],
            ),
            (
                "Case4_FallthroughTryToCatch",
                vec![0x14, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 0, 1, 1, 3, exc_tok)],
            ),
            (
                "Case5_RetInTry",
                vec![0x2a, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 0, 1, 1, 3, exc_tok)],
            ),
            (
                "Case6_RetInFinally",
                vec![0xde, 0x01, 0x2a, 0x2a],
                vec![(2, 0, 2, 2, 1, 0)],
            ),
            (
                "Case7_LeaveOutOfFinally",
                vec![0xde, 0x02, 0xde, 0x00, 0x2a],
                vec![(2, 0, 2, 2, 2, 0)],
            ),
            (
                "Case8_EndfinallyOutside",
                vec![0xdc, 0x2a, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 2, 2, 4, 3, exc_tok)],
            ),
            (
                "Case9_EndfinallyNonEmptyStack",
                vec![0xde, 0x02, 0x17, 0xdc, 0x2a],
                vec![(2, 0, 2, 2, 2, 0)],
            ),
            (
                "Case10_RethrowOutside",
                vec![0xfe, 0x1a, 0x2a, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 3, 2, 5, 3, exc_tok)],
            ),
            (
                "Case11_EndfilterOutside",
                vec![0x17, 0xfe, 0x11, 0x2a, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 4, 2, 6, 3, exc_tok)],
            ),
            (
                "Case12_FilterNoEndfilter",
                vec![0xde, 0x05, 0x26, 0x00, 0x26, 0xde, 0x00, 0x2a],
                vec![(1, 0, 2, 4, 3, 2)],
            ),
            (
                "Case13_OverlappingTryHandler",
                vec![0xde, 0x04, 0x00, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 0, 3, 2, 4, exc_tok)],
            ),
            (
                "Case14_PartialOverlapTries",
                vec![
                    0x00, 0x00, 0xde, 0x07, 0x00, 0x26, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a,
                ],
                vec![(0, 0, 4, 5, 3, exc_tok), (0, 2, 3, 8, 3, exc_tok)],
            ),
            (
                "Case15_InvalidCatchToken",
                vec![0xde, 0x03, 0x26, 0xde, 0x00, 0x2a],
                vec![(0, 0, 2, 2, 3, bad_method_tok)],
            ),
        ];

        let mut out = Vec::new();
        for (name, new_il, clauses) in cases {
            let (rid, rva) = find_method(name);
            let body = pe.method_def_body(rid).unwrap().unwrap();
            let file_off = pe.rva_to_offset(rva).unwrap();
            let hdr_size = match body.header() {
                varcha_cil::method::Header::Tiny => 1usize,
                varcha_cil::method::Header::Fat { .. } => 12usize,
            };
            let orig_len = body.code().len();
            assert!(
                new_il.len() <= orig_len,
                "{name}: patched IL ({}) > original ({orig_len})",
                new_il.len()
            );
            let sec = body.sections().next().expect("expected EH section");
            let sec_off =
                file_off + (sec.bytes().as_ptr() as usize - body.bytes().as_ptr() as usize);
            assert_eq!(
                sec.clauses().len(),
                clauses.len(),
                "{name}: clause count mismatch"
            );
            out.push((
                name,
                rid,
                file_off + hdr_size,
                orig_len,
                new_il,
                sec_off,
                sec.is_fat(),
                clauses,
            ));
        }
        out
    };

    for (_name, _rid, code_off, orig_len, new_il, sec_off, is_fat, clauses) in &specs {
        dll[*code_off..*code_off + new_il.len()].copy_from_slice(new_il);
        for b in &mut dll[*code_off + new_il.len()..*code_off + *orig_len] {
            *b = 0x00;
        }
        for (idx, &(flags, t_off, t_len, h_off, h_len, data)) in clauses.iter().enumerate() {
            if *is_fat {
                let off = sec_off + 4 + idx * 24;
                dll[off..off + 4].copy_from_slice(&(flags as u32).to_le_bytes());
                dll[off + 4..off + 8].copy_from_slice(&(t_off as u32).to_le_bytes());
                dll[off + 8..off + 12].copy_from_slice(&(t_len as u32).to_le_bytes());
                dll[off + 12..off + 16].copy_from_slice(&(h_off as u32).to_le_bytes());
                dll[off + 16..off + 20].copy_from_slice(&(h_len as u32).to_le_bytes());
                dll[off + 20..off + 24].copy_from_slice(&data.to_le_bytes());
            } else {
                let off = sec_off + 4 + idx * 12;
                dll[off..off + 2].copy_from_slice(&flags.to_le_bytes());
                dll[off + 2..off + 4].copy_from_slice(&t_off.to_le_bytes());
                dll[off + 4] = t_len;
                dll[off + 5..off + 7].copy_from_slice(&h_off.to_le_bytes());
                dll[off + 7] = h_len;
                dll[off + 8..off + 12].copy_from_slice(&data.to_le_bytes());
            }
        }
    }
    std::fs::write(&dll_path, &dll).unwrap();

    let pe = PeImage::parse(&dll).unwrap();
    let mut scratch = Vec::new();
    for (name, rid, _, _, _, _, _, _) in &specs {
        let body = pe.method_def_body(*rid).unwrap().unwrap();
        let need = body.verify_scratch().unwrap();
        if scratch.len() < need {
            scratch.resize(need, 0);
        }
        assert_eq!(
            pe.verify_method(DEFAULT, *rid, VerifyMode::Valid, &mut scratch[..need])
                .unwrap_err(),
            Error::Invalid,
            "expected Valid rejection for {name}"
        );
        assert_eq!(
            pe.verify_method(DEFAULT, *rid, VerifyMode::Verifiable, &mut scratch[..need])
                .unwrap_err(),
            Error::Invalid,
            "expected Verifiable rejection for {name}"
        );
    }

    for case_id in 0..=specs.len() {
        let out = Command::new(DOTNET_BIN)
            .arg(&dll_path)
            .arg(case_id.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "CoreCLR EH differential failed for case {case_id}: status={:?} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rejects_malformed_owner_signatures_consistently() {
    let body = MethodBody::parse(&[0x06, 0x2a]).unwrap(); // tiny: ret
    let mut scratch = vec![0u8; body.verify_scratch().unwrap()];
    for (bad_sig, expected) in [
        (&[0x00, 0x08, 0x01][..], Error::Truncated),
        (&[0x00, 0x00, 0x01, 0x00][..], Error::Invalid),
        (&[0x04, 0x07, 0x01][..], Error::Truncated),
    ] {
        let mut pe = build_minimal_pe_with_sig(bad_sig, &[0x06, 0x2a]);
        let img = PeImage::parse(&pe).unwrap();
        let analyze_err = img.analyze_method(DEFAULT, 1, &mut scratch).unwrap_err();
        assert_eq!(analyze_err, expected);
        for mode in [VerifyMode::Valid, VerifyMode::Verifiable] {
            let verify_err = img
                .verify_method(DEFAULT, 1, mode, &mut scratch)
                .unwrap_err();
            assert_eq!(verify_err, expected, "mode {mode:?} sig {bad_sig:02x?}");
        }
        pe.clear();
    }
}

fn build_minimal_pe_with_sig(sig: &[u8], method_bytes: &[u8]) -> Vec<u8> {
    let strings = b"\x00Test.dll\x00Program\x00Demo\x00Main\x00";
    let (s_mod, s_prog, s_ns, s_main) = (1u16, 10u16, 18u16, 23u16);
    let mut blob = vec![0u8, sig.len() as u8];
    blob.extend_from_slice(sig);
    let valid = (1u64 << 0x00) | (1u64 << 0x02) | (1u64 << 0x06);
    let mut tables = Vec::new();
    tables.extend_from_slice(&0u32.to_le_bytes());
    tables.extend_from_slice(&[2, 0, 0, 1]);
    tables.extend_from_slice(&valid.to_le_bytes());
    tables.extend_from_slice(&0u64.to_le_bytes());
    for count in [1u32, 1, 1] {
        tables.extend_from_slice(&count.to_le_bytes());
    }
    for v in [0u16, s_mod, 1, 0, 0] {
        tables.extend_from_slice(&v.to_le_bytes());
    }
    tables.extend_from_slice(&0u32.to_le_bytes());
    for v in [s_prog, s_ns, 0u16, 1, 1] {
        tables.extend_from_slice(&v.to_le_bytes());
    }
    let method_rva = 0x2050u32;
    tables.extend_from_slice(&method_rva.to_le_bytes());
    for v in [0u16, 0, s_main, 1u16, 1] {
        tables.extend_from_slice(&v.to_le_bytes());
    }
    while !tables.len().is_multiple_of(4) {
        tables.push(0);
    }
    let pad4 = |b: &[u8]| {
        let mut v = b.to_vec();
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    };
    let streams: [(&[u8], Vec<u8>); 5] = [
        (b"#~\0\0", pad4(&tables)),
        (b"#Strings\0\0\0\0", pad4(strings)),
        (b"#US\0", pad4(&[0])),
        (b"#GUID\0\0\0", vec![0; 16]),
        (b"#Blob\0\0\0", pad4(&blob)),
    ];
    let mut meta = Vec::new();
    meta.extend_from_slice(&0x424a_5342u32.to_le_bytes());
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&1u16.to_le_bytes());
    meta.extend_from_slice(&0u32.to_le_bytes());
    meta.extend_from_slice(&12u32.to_le_bytes());
    meta.extend_from_slice(b"v4.0.30319\0\0");
    meta.extend_from_slice(&0u16.to_le_bytes());
    meta.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut cur = meta.len() + streams.iter().map(|(n, _)| 8 + n.len()).sum::<usize>();
    let mut body = Vec::new();
    for (name, data) in &streams {
        meta.extend_from_slice(&(cur as u32).to_le_bytes());
        meta.extend_from_slice(&(data.len() as u32).to_le_bytes());
        meta.extend_from_slice(name);
        body.extend_from_slice(data);
        cur += data.len();
    }
    meta.extend_from_slice(&body);
    let text_va = 0x2000u32;
    let text_raw = 0x200usize;
    let meta_rva = method_rva + ((method_bytes.len() as u32 + 3) & !3);
    let mut text = vec![0u8; (meta_rva - text_va) as usize + meta.len()];
    text[0..4].copy_from_slice(&72u32.to_le_bytes());
    text[4..6].copy_from_slice(&2u16.to_le_bytes());
    text[6..8].copy_from_slice(&5u16.to_le_bytes());
    text[8..12].copy_from_slice(&meta_rva.to_le_bytes());
    text[12..16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    text[16..20].copy_from_slice(&1u32.to_le_bytes());
    text[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    text[(method_rva - text_va) as usize..(method_rva - text_va) as usize + method_bytes.len()]
        .copy_from_slice(method_bytes);
    text[(meta_rva - text_va) as usize..].copy_from_slice(&meta);
    let raw_size = (text.len() + 0x1ff) & !0x1ff;
    text.resize(raw_size, 0);
    let mut pe = vec![0u8; text_raw];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x80 + 20..0x80 + 22].copy_from_slice(&0xe0u16.to_le_bytes());
    let opt = 0x80 + 24;
    pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
    pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    pe[opt + 96 + 14 * 8..opt + 96 + 14 * 8 + 4].copy_from_slice(&text_va.to_le_bytes());
    pe[opt + 96 + 14 * 8 + 4..opt + 96 + 14 * 8 + 8].copy_from_slice(&72u32.to_le_bytes());
    let sec = opt + 0xe0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&text_va.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&(text_raw as u32).to_le_bytes());
    pe.extend_from_slice(&text);
    pe
}
