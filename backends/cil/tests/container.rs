use std::path::Path;
use varcha_cil::container::{Metadata, PeImage};
use varcha_cil::{
    DEFAULT, LocalSignature, STATIC_VIRTUAL, Signature, Token, TokenKind, parse_method_spec_arity,
    validate_field_signature, validate_type_spec,
};
use varcha_core::Error;

struct Heap {
    bytes: Vec<u8>,
}

impl Heap {
    fn new_strings() -> Self {
        Self { bytes: vec![0] }
    }
    fn add_str(&mut self, s: &str) -> u16 {
        let off = self.bytes.len() as u16;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        off
    }
    fn new_blob() -> Self {
        Self { bytes: vec![0] }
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
    table_name: &[u8],
) -> Vec<u8> {
    let mut meta = Vec::new();
    push_u32(&mut meta, 0x424a_5342); // BSJB
    push_u16(&mut meta, 1);
    push_u16(&mut meta, 1);
    push_u32(&mut meta, 0);
    let ver = b"v4.0.30319\0\0";
    push_u32(&mut meta, ver.len() as u32);
    meta.extend_from_slice(ver);
    push_u16(&mut meta, 0); // Flags
    let streams: [(&[u8], &[u8]); 5] = [
        (table_name, table_stream),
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

fn wrap_pe32(meta: &[u8], code_rva_body: &[u8], entry_point: u32) -> Vec<u8> {
    let text_va = 0x2000u32;
    let text_raw = 0x200u32;
    let cli_rva = text_va;
    let method_rva = text_va + 0x50; // 4-byte aligned
    let meta_rva = method_rva + (code_rva_body.len().next_multiple_of(4) as u32);

    let mut text = vec![0u8; (meta_rva - text_va) as usize + meta.len()];
    // CLI header (72 bytes)
    text[0..4].copy_from_slice(&72u32.to_le_bytes()); // cb
    text[4..6].copy_from_slice(&2u16.to_le_bytes()); // major
    text[6..8].copy_from_slice(&5u16.to_le_bytes()); // minor
    text[8..12].copy_from_slice(&meta_rva.to_le_bytes());
    text[12..16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    text[16..20].copy_from_slice(&1u32.to_le_bytes()); // ILONLY
    text[20..24].copy_from_slice(&entry_point.to_le_bytes());

    let m_off = (method_rva - text_va) as usize;
    text[m_off..m_off + code_rva_body.len()].copy_from_slice(code_rva_body);
    let md_off = (meta_rva - text_va) as usize;
    text[md_off..md_off + meta.len()].copy_from_slice(meta);

    let raw_size = (text.len().next_multiple_of(0x200)) as u32;
    text.resize(raw_size as usize, 0);

    let mut pe = vec![0u8; text_raw as usize];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe_off = 0x80usize;
    pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    // COFF header
    pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x014cu16.to_le_bytes()); // i386
    pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    pe[pe_off + 20..pe_off + 22].copy_from_slice(&0xe0u16.to_le_bytes()); // opt hdr size (224)
    // Optional header PE32
    let opt = pe_off + 24;
    pe[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
    pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    let dir14 = opt + 96 + 14 * 8;
    pe[dir14..dir14 + 4].copy_from_slice(&cli_rva.to_le_bytes());
    pe[dir14 + 4..dir14 + 8].copy_from_slice(&72u32.to_le_bytes());
    // Section header
    let sec = opt + 0xe0;
    pe[sec..sec + 5].copy_from_slice(b".text");
    pe[sec + 8..sec + 12].copy_from_slice(&(text.len() as u32).to_le_bytes());
    pe[sec + 12..sec + 16].copy_from_slice(&text_va.to_le_bytes());
    pe[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
    pe[sec + 20..sec + 24].copy_from_slice(&text_raw.to_le_bytes());

    pe.extend_from_slice(&text);
    pe
}

struct Fixture {
    pe: Vec<u8>,
    meta: Vec<u8>,
    us_hello: u32,
    method_rva: u32,
}

fn sample_fixture() -> Fixture {
    let mut strings = Heap::new_strings();
    let s_mod = strings.add_str("Test.dll");
    let s_obj = strings.add_str("Object");
    let s_sys = strings.add_str("System");
    let s_prog = strings.add_str("Program");
    let s_ns = strings.add_str("Demo");
    let s_field = strings.add_str("Count");
    let s_main = strings.add_str("Main");
    let s_gen = strings.add_str("Id");
    let s_abs = strings.add_str("Abstract");
    let s_ref_field = strings.add_str("ExtField");
    let s_ref_meth = strings.add_str("ExtGen");

    let mut us = Heap::new_blob();
    let us_hello = us.add_us("hi");

    let guid = [0x11u8; 16];

    let mut blob = Heap::new_blob();
    let b_field_i4 = blob.add_blob(&[0x06, 0x08]); // FIELD int32
    let b_main_sig = blob.add_blob(&[0x00, 0x00, 0x01]); // DEFAULT 0 params -> void
    let b_gen_sig = blob.add_blob(&[0x10, 0x01, 0x01, 0x01, 0x1e, 0x00]); // GENERIC(1) DEFAULT 1(MVAR 0) -> void
    let b_bad_gen_sig = blob.add_blob(&[0x00, 0x00, 0x01]); // non-generic void()
    let b_local_i4 = blob.add_blob(&[0x07, 0x01, 0x08]); // LOCAL_SIG(1): int32
    let b_call_sig = blob.add_blob(&[0x00, 0x01, 0x08, 0x08]); // DEFAULT 1(int32) -> int32
    let b_type_spec = blob.add_blob(&[0x1d, 0x08]); // int32[]
    let b_mspec_ok = blob.add_blob(&[0x0a, 0x01, 0x08]); // GENERICINST(1): int32
    let b_mspec_bad = blob.add_blob(&[0x0a, 0x02, 0x08, 0x08]); // GENERICINST(2)

    // Tables present: Module(0x00), TypeRef(0x01), TypeDef(0x02), Field(0x04),
    // MethodDef(0x06), MemberRef(0x0a), StandAloneSig(0x11), TypeSpec(0x1b), MethodSpec(0x2b)
    let valid: u64 = (1 << 0x00)
        | (1 << 0x01)
        | (1 << 0x02)
        | (1 << 0x04)
        | (1 << 0x06)
        | (1 << 0x0a)
        | (1 << 0x11)
        | (1 << 0x1b)
        | (1 << 0x2b);
    let mut t = Vec::new();
    push_u32(&mut t, 0); // reserved
    t.extend_from_slice(&[2, 0, 0, 1]); // v2.0, HeapSizes=0 (2-byte), reserved=1
    t.extend_from_slice(&valid.to_le_bytes());
    t.extend_from_slice(&0u64.to_le_bytes()); // Sorted
    // Row counts:
    for count in [1u32, 1, 1, 1, 3, 2, 2, 1, 3] {
        push_u32(&mut t, count);
    }
    // 0x00 Module: gen(2), name(2), mvid(2), encid(2), encbaseid(2)
    push_u16(&mut t, 0);
    push_u16(&mut t, s_mod);
    push_u16(&mut t, 1);
    push_u16(&mut t, 0);
    push_u16(&mut t, 0);
    // 0x01 TypeRef: scope(2, tag 0=Module), name(2), ns(2)
    push_u16(&mut t, 1 << 2);
    push_u16(&mut t, s_obj);
    push_u16(&mut t, s_sys);
    // 0x02 TypeDef: flags(4), name(2), ns(2), extends(2, TypeRef rid 1 => (1<<2)|1), field_list(2), method_list(2)
    push_u32(&mut t, 1);
    push_u16(&mut t, s_prog);
    push_u16(&mut t, s_ns);
    push_u16(&mut t, (1 << 2) | 1);
    push_u16(&mut t, 1);
    push_u16(&mut t, 1);
    // 0x04 Field: flags(2), name(2), sig(2)
    push_u16(&mut t, 0x0016);
    push_u16(&mut t, s_field);
    push_u16(&mut t, b_field_i4);
    // 0x06 MethodDef (3 rows): rva(4), impl_flags(2), flags(2), name(2), sig(2), param_list(2)
    let method_rva = 0x2050u32;
    // Row 1: Main (IL body at method_rva)
    push_u32(&mut t, method_rva);
    push_u16(&mut t, 0);
    push_u16(&mut t, 0x0096);
    push_u16(&mut t, s_main);
    push_u16(&mut t, b_main_sig);
    push_u16(&mut t, 1);
    // Row 2: Id<T>(T) (abstract, rva=0)
    push_u32(&mut t, 0);
    push_u16(&mut t, 0);
    push_u16(&mut t, 0x0096);
    push_u16(&mut t, s_gen);
    push_u16(&mut t, b_gen_sig);
    push_u16(&mut t, 1);
    // Row 3: Abstract (non-IL impl_flags=3)
    push_u32(&mut t, method_rva);
    push_u16(&mut t, 3);
    push_u16(&mut t, 0x0096);
    push_u16(&mut t, s_abs);
    push_u16(&mut t, b_bad_gen_sig);
    push_u16(&mut t, 1);
    // 0x0a MemberRef (2 rows): parent(2, TypeRef rid 1 => (1<<3)|1), name(2), sig(2)
    push_u16(&mut t, (1 << 3) | 1);
    push_u16(&mut t, s_ref_field);
    push_u16(&mut t, b_field_i4);
    push_u16(&mut t, (1 << 3) | 1);
    push_u16(&mut t, s_ref_meth);
    push_u16(&mut t, b_gen_sig);
    // 0x11 StandAloneSig (2 rows): local, call
    push_u16(&mut t, b_local_i4);
    push_u16(&mut t, b_call_sig);
    // 0x1b TypeSpec (1 row)
    push_u16(&mut t, b_type_spec);
    // 0x2b MethodSpec (3 rows): method(2, MethodDefOrRef tag 0=MethodDef, 1=MemberRef), inst(2)
    push_u16(&mut t, 2 << 1); // MethodDef 2 (Id<T>), arity 1
    push_u16(&mut t, b_mspec_ok);
    push_u16(&mut t, (2 << 1) | 1); // MemberRef 2 (ExtGen<T>), arity 2 mismatch
    push_u16(&mut t, b_mspec_bad);
    push_u16(&mut t, 3 << 1); // MethodDef 3 (non-generic), arity 1 mismatch
    push_u16(&mut t, b_mspec_ok);

    // Fat method body for Main:
    // max_stack = 2, init_locals = true, local_sig = 0x1100_0001 (1 local int32)
    // code: ldc.i4.7, stloc.0, ldloc.0, call 0x2b000001 (Id<int>), ldstr us_hello, pop, ret
    let mut code = vec![
        0x1d, // ldc.i4.7
        0x0a, // stloc.0
        0x06, // ldloc.0
        0x28, 0x01, 0x00, 0x00, 0x2b, // call MethodSpec 1
        0x72,
    ];
    code.extend_from_slice(&us_hello.to_le_bytes());
    code.push(0x26); // pop
    code.push(0x2a); // ret

    let mut body = vec![0x13, 0x30];
    push_u16(&mut body, 2);
    push_u32(&mut body, code.len() as u32);
    push_u32(&mut body, 0x1100_0001);
    body.extend_from_slice(&code);

    let meta = build_metadata(&strings.bytes, &us.bytes, &guid, &blob.bytes, &t, b"#~\0");
    let pe = wrap_pe32(&meta, &body, 0x0600_0001);
    Fixture {
        pe,
        meta,
        us_hello,
        method_rva,
    }
}

#[test]
fn offline_pe_metadata_signatures_and_analysis() {
    let f = sample_fixture();
    let img = PeImage::parse(&f.pe).unwrap();
    assert!(!img.is_pe32_plus());
    assert_eq!(img.cli_flags(), 1);
    assert_eq!(img.entry_point_token(), 0x0600_0001);
    assert_eq!(img.rva_to_offset(f.method_rva).unwrap(), 0x250);
    assert!(img.method_body(f.method_rva).is_ok());
    let mut unaligned_pe = f.pe.clone();
    let m_off = img.rva_to_offset(f.method_rva).unwrap();
    let body_copy = unaligned_pe[m_off..m_off + 24].to_vec();
    unaligned_pe[m_off + 1..m_off + 25].copy_from_slice(&body_copy);
    let unaligned_img = PeImage::parse(&unaligned_pe).unwrap();
    assert_eq!(
        unaligned_img.method_body(f.method_rva + 1).unwrap_err(),
        Error::Alignment
    );
    assert!(img.method_def_body(2).unwrap().is_none());
    assert!(img.method_def_body(3).unwrap().is_none());

    let md = img.metadata();
    assert_eq!(md.table_rows(0x06), 3);
    assert_eq!(md.guid(0).unwrap_err(), Error::Range);
    assert_eq!(md.guid(1).unwrap(), [0x11; 16]);
    assert_eq!(md.guid(2).unwrap_err(), Error::Range);
    assert_eq!(md.user_string(f.us_hello).unwrap(), b"h\0i\0\0");
    assert_eq!(
        md.user_string(f.us_hello & 0x00ff_ffff).unwrap(),
        b"h\0i\0\0"
    );
    assert_eq!(md.user_string(0x0600_0001).unwrap_err(), Error::Invalid);

    let tr = md.type_ref(1).unwrap();
    assert_eq!(
        (tr.resolution_scope, tr.name, tr.namespace),
        (0x0000_0001, "Object", "System")
    );
    let td = md.type_def(1).unwrap();
    assert_eq!(
        (
            td.name,
            td.namespace,
            td.extends,
            td.field_list,
            td.method_list
        ),
        ("Program", "Demo", 0x0100_0001, 1, 1)
    );
    assert_eq!(md.field_def(1).unwrap().name, "Count");
    assert_eq!(md.method_def(1).unwrap().name, "Main");
    assert_eq!(md.member_ref(1).unwrap().parent, 0x0100_0001);
    assert_eq!(md.method_spec(1).unwrap().method, 0x0600_0002);
    assert_eq!(md.stand_alone_sig(1).unwrap(), &[0x07, 0x01, 0x08]);
    assert_eq!(md.type_spec(1).unwrap(), &[0x1d, 0x08]);
    assert_eq!(md.method_def(0).unwrap_err(), Error::Range);
    assert_eq!(md.method_def(4).unwrap_err(), Error::Range);

    // Token validation: valid + swapped MemberRef/StandAloneSig + bad MethodSpec.
    assert!(
        md.validate_token(Token::new(TokenKind::Field, 0x0a00_0001).unwrap())
            .is_ok()
    );
    assert!(
        md.validate_token(Token::new(TokenKind::Handle, 0x0a00_0001).unwrap())
            .is_ok()
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::Method, 0x0a00_0001).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert!(
        md.validate_token(Token::new(TokenKind::Method, 0x0a00_0002).unwrap())
            .is_ok()
    );
    assert!(
        md.validate_token(Token::new(TokenKind::Handle, 0x0a00_0002).unwrap())
            .is_ok()
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::Field, 0x0a00_0002).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert!(
        md.validate_token(Token::new(TokenKind::LocalSignature, 0x1100_0001).unwrap())
            .is_ok()
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::Signature, 0x1100_0001).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert!(
        md.validate_token(Token::new(TokenKind::Signature, 0x1100_0002).unwrap())
            .is_ok()
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::LocalSignature, 0x1100_0002).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert!(
        md.validate_token(Token::new(TokenKind::Method, 0x2b00_0001).unwrap())
            .is_ok()
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::Method, 0x2b00_0002).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        md.validate_token(Token::new(TokenKind::Method, 0x2b00_0003).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        md.resolve_call_signature(Token::new(TokenKind::Method, 0x2b00_0001).unwrap())
            .unwrap(),
        Signature {
            parameters: 1,
            has_this: false,
            explicit_this: false,
            returns_value: false,
        }
    );
    assert_eq!(
        md.resolve_call_signature(Token::new(TokenKind::Method, 0x2b00_0002).unwrap())
            .unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        md.resolve_call_signature(Token::new(TokenKind::Method, 0x0a00_0001).unwrap())
            .unwrap_err(),
        Error::Invalid
    );

    assert_eq!(
        md.token_name(Token::new(TokenKind::Method, 0x2b00_0001).unwrap()),
        Some("Id")
    );
    assert_eq!(
        md.token_name(Token::new(TokenKind::Type, 0x0100_0001).unwrap()),
        Some("Object")
    );
    assert_eq!(
        md.token_name(Token::new(TokenKind::Type, 0x0200_0001).unwrap()),
        Some("Program")
    );
    assert_eq!(
        md.token_name(Token::new(TokenKind::Field, 0x0400_0001).unwrap()),
        Some("Count")
    );

    #[cfg(feature = "format")]
    {
        let body = img.method_def_body(1).unwrap().unwrap();
        let (call_ins, _) =
            varcha_cil::decode(DEFAULT, &body.code()[3..], 3, Default::default(), true).unwrap();
        let mut out = String::new();
        let mut printer =
            varcha_core::printing::Printer::plain(&mut out, varcha_core::Syntax::Default);
        varcha_cil::render_with_tokens(&call_ins, &mut printer, |t| md.token_name(t)).unwrap();
        assert_eq!(out, "call Id");
    }

    #[cfg(feature = "info")]
    {
        let body = img.method_def_body(1).unwrap().unwrap();
        let mut scratch = vec![0; body.stack_scratch().unwrap()];
        let map = img
            .analyze_method(DEFAULT, 1, &mut scratch)
            .unwrap()
            .unwrap();
        assert_eq!(map.maximum, 1);
    }

    // Reject uncompressed `#-` stream without `#~`.
    let uncompressed = build_metadata(&[0], &[0], &[], &[0], &[0; 24], b"#-\0");
    assert_eq!(
        Metadata::parse(&uncompressed).unwrap_err(),
        Error::Unsupported
    );
    // Reject truncated/invalid metadata.
    assert!(Metadata::parse(&f.meta[..8]).is_err());
    assert_eq!(
        Metadata::parse(b"NOPE012345678901").unwrap_err(),
        Error::Invalid
    );
    // Reject nonzero FieldPtr (0x03).
    let mut ptr_t = vec![0u8; 4];
    ptr_t.extend_from_slice(&[2, 0, 0, 1]);
    ptr_t.extend_from_slice(&(1u64 << 3).to_le_bytes());
    ptr_t.extend_from_slice(&0u64.to_le_bytes());
    ptr_t.extend_from_slice(&1u32.to_le_bytes());
    ptr_t.extend_from_slice(&[0; 2]);
    let ptr_meta = build_metadata(&[0], &[0], &[], &[0], &ptr_t, b"#~\0");
    assert_eq!(Metadata::parse(&ptr_meta).unwrap_err(), Error::Unsupported);
    // Reject unknown table bit 0x2f with nonzero rows.
    let mut unk_t = vec![0u8; 4];
    unk_t.extend_from_slice(&[2, 0, 0, 1]);
    unk_t.extend_from_slice(&(1u64 << 0x2f).to_le_bytes());
    unk_t.extend_from_slice(&0u64.to_le_bytes());
    unk_t.extend_from_slice(&1u32.to_le_bytes());
    let unk_meta = build_metadata(&[0], &[0], &[], &[0], &unk_t, b"#~\0");
    assert_eq!(Metadata::parse(&unk_meta).unwrap_err(), Error::Unsupported);
    // Reject duplicate known stream name.
    let dup_meta = build_metadata(&[0], &[0], &[], &[0], &[0; 24], b"#Strings\0");
    assert_eq!(Metadata::parse(&dup_meta).unwrap_err(), Error::Invalid);
    // Reject malformed `#US` payload whose length is even (missing terminal byte parity).
    let bad_us = [0x00u8, 0x02, b'a', 0x00];
    let bad_us_meta = build_metadata(
        &[0],
        &bad_us,
        &[],
        &[0],
        &{
            let mut s = vec![0u8; 4];
            s.extend_from_slice(&[2, 0, 0, 1]);
            s.extend_from_slice(&0u64.to_le_bytes());
            s.extend_from_slice(&0u64.to_le_bytes());
            s
        },
        b"#~\0",
    );
    assert_eq!(
        Metadata::parse(&bad_us_meta)
            .unwrap()
            .user_string(0x7000_0001)
            .unwrap_err(),
        Error::Invalid
    );
}

#[test]
fn signature_validators_cover_edge_cases() {
    // LocalSignature: PINNED before/interleaved with custom modifiers, BYREF, TYPEDBYREF.
    assert_eq!(LocalSignature::parse(&[0x07, 0x00]).unwrap().count, 0);
    assert_eq!(
        LocalSignature::parse(&[
            0x07, 0x04, 0x45, 0x10, 0x08, // pinned int32&
            0x20, 0x05, 0x45, 0x1f, 0x09, 0x10, 0x20, 0x05,
            0x08, // modopt pinned modreq int32& modopt
            0x16, // typedbyref
            0x0e, // string
        ])
        .unwrap()
        .count,
        4
    );
    assert_eq!(
        Signature::parse_local_count(&[0x07, 0x01, 0x08]).unwrap(),
        1
    );
    // Duplicate PINNED, VOID, trailing byte, wrong calling convention.
    assert_eq!(
        LocalSignature::parse(&[0x07, 0x01, 0x45, 0x45, 0x08]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        LocalSignature::parse(&[0x07, 0x01, 0x01]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        LocalSignature::parse(&[0x07, 0x01, 0x08, 0x00]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        LocalSignature::parse(&[0x06, 0x08]).unwrap_err(),
        Error::Invalid
    );

    // Field signatures (including .NET ref field).
    assert!(validate_field_signature(&[0x06, 0x08]).is_ok());
    assert!(validate_field_signature(&[0x06, 0x20, 0x05, 0x10, 0x1f, 0x09, 0x08]).is_ok());
    assert_eq!(
        validate_field_signature(&[0x06, 0x01]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        validate_field_signature(&[0x06, 0x08, 0x00]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        validate_field_signature(&[0x07, 0x00]).unwrap_err(),
        Error::Invalid
    );

    // TypeSpec.
    assert!(validate_type_spec(&[0x1d, 0x08]).is_ok());
    assert!(validate_type_spec(&[0x15, 0x12, 0x05, 0x01, 0x08]).is_ok());
    assert_eq!(validate_type_spec(&[0x01]).unwrap_err(), Error::Invalid);
    assert_eq!(
        validate_type_spec(&[0x08, 0x08]).unwrap_err(),
        Error::Invalid
    );

    // MethodSpec arity.
    assert_eq!(
        parse_method_spec_arity(&[0x0a, 0x02, 0x08, 0x0e]).unwrap(),
        2
    );
    assert_eq!(
        parse_method_spec_arity(&[0x0a, 0x00]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        parse_method_spec_arity(&[0x0a, 0x01, 0x08, 0x00]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        parse_method_spec_arity(&[0x06, 0x01, 0x08]).unwrap_err(),
        Error::Invalid
    );
}

#[test]
fn dotnet10_shared_runtime_assemblies() {
    let dir = std::env::var_os("DOTNET_SHARED")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new("/home/claude/projects/refs/dotnet-10/shared/Microsoft.NETCore.App/10.0.16")
                .to_path_buf()
        });
    if !dir.is_dir() {
        eprintln!(
            "skipping dotnet10_shared_runtime_assemblies: {} absent",
            dir.display()
        );
        return;
    }
    let assemblies = [
        "System.Private.CoreLib.dll",
        "System.Linq.dll",
        "System.Collections.dll",
        "System.Collections.Immutable.dll",
        "System.Text.RegularExpressions.dll",
        "System.Runtime.dll",
        "Microsoft.CSharp.dll",
    ];
    let profile = DEFAULT.with_options(STATIC_VIRTUAL);
    #[cfg(feature = "info")]
    let mut scratch = Vec::new();
    let mut total_methods = 0usize;
    let mut total_bodies = 0usize;
    let mut total_locals = 0usize;
    let mut total_tokens = 0usize;
    let mut total_analyzed = 0usize;
    #[cfg(not(feature = "info"))]
    let _ = &mut total_analyzed;
    let start = std::time::Instant::now();
    for name in assemblies {
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let img = PeImage::parse(&bytes).unwrap();
        let md = img.metadata();
        let method_rows = md.table_rows(0x06);
        for rid in 1..=method_rows {
            total_methods += 1;
            let Some(body) = img.method_def_body(rid).unwrap() else {
                continue;
            };
            total_bodies += 1;
            if let varcha_cil::method::Header::Fat {
                local_signature, ..
            } = body.header()
                && local_signature != 0
            {
                let _ = md.resolve_local_count(local_signature).unwrap();
                total_locals += 1;
            }
            total_tokens += body
                .visit_tokens(profile, |t| md.validate_token(t))
                .unwrap_or_else(|e| panic!("{name} MethodDef {rid}: token failed: {e:?}"));
            #[cfg(feature = "info")]
            {
                let need = body.stack_scratch().unwrap();
                if scratch.len() < need {
                    scratch.resize(need, 0);
                }
                let res = img
                    .analyze_method(profile, rid, &mut scratch)
                    .unwrap_or_else(|e| panic!("{name} MethodDef {rid}: analyze failed: {e:?}"));
                assert!(res.is_some());
                total_analyzed += 1;
            }
        }
    }
    eprintln!(
        "dotnet10 scan ({} assemblies) in {:?}: methods={total_methods} bodies={total_bodies} local_sigs={total_locals} tokens={total_tokens} analyzed={total_analyzed}",
        assemblies.len(),
        start.elapsed()
    );
    assert!(total_bodies > 10_000);
}
