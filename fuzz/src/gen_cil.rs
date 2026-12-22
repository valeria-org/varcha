//! CIL/Mono instruction, stream, signature, MethodBody, and PE/Metadata generators.
use crate::rng::Rng;
use std::path::Path;
use std::sync::OnceLock;
use varcha::cil::container::PeImage;
use varcha::{State, cil};

const CORELIB_PATH: &str = "/home/claude/projects/refs/dotnet-10/shared/Microsoft.NETCore.App/10.0.16/System.Private.CoreLib.dll";

const MAX_INST_SLICES: usize = 16_384;
const MAX_BODIES: usize = 4_096;
const MAX_BLOBS: usize = 4_096;
const MAX_BODY_LEN: usize = 2_048;

pub struct CoreLib {
    pub inst_slices: Vec<Vec<u8>>,
    pub bodies: Vec<Vec<u8>>,
    pub method_sigs: Vec<Vec<u8>>,
    pub local_sigs: Vec<Vec<u8>>,
    pub field_sigs: Vec<Vec<u8>>,
    pub type_specs: Vec<Vec<u8>>,
    pub pe_prefix: Vec<u8>,
}

static CORELIB: OnceLock<Option<CoreLib>> = OnceLock::new();
static PE_TEMPLATE: OnceLock<PeTemplate> = OnceLock::new();

pub struct PeTemplate {
    /// Bytes up to the start of the replaceable method body.
    pub prefix: Vec<u8>,
    pub text_raw: usize,
    pub sec_off: usize,
    pub method_rid: u32,
    pub full_pe: Vec<u8>,
}

pub fn corelib() -> Option<&'static CoreLib> {
    CORELIB.get_or_init(load_corelib).as_ref()
}

pub fn pe_template() -> &'static PeTemplate {
    PE_TEMPLATE.get_or_init(build_pe_template)
}

fn load_corelib() -> Option<CoreLib> {
    let path = Path::new(CORELIB_PATH);
    let data = std::fs::read(path).ok()?;
    let pe = PeImage::parse(&data).ok()?;
    let md = pe.metadata();

    let mut inst_slices = Vec::new();
    let mut bodies = Vec::new();
    let mut method_sigs = Vec::new();
    let mut local_sigs = Vec::new();
    let mut field_sigs = Vec::new();
    let mut type_specs = Vec::new();

    let method_rows = md.table_rows(0x06);
    let stride = (method_rows / 4096).max(1);
    for rid in (1..=method_rows).step_by(stride as usize) {
        if let Ok(m) = md.method_def(rid)
            && method_sigs.len() < MAX_BLOBS
            && !m.signature.is_empty()
        {
            method_sigs.push(m.signature.to_vec());
        }
        if let Ok(Some(body)) = pe.method_def_body(rid) {
            if bodies.len() < MAX_BODIES && body.bytes().len() <= MAX_BODY_LEN {
                bodies.push(body.bytes().to_vec());
            }
            if let cil::method::Header::Fat {
                local_signature, ..
            } = body.header()
                && local_signature != 0
                && local_sigs.len() < MAX_BLOBS
                && let Ok(blob) = md.stand_alone_sig(local_signature & 0x00ff_ffff)
            {
                local_sigs.push(blob.to_vec());
            }
            if inst_slices.len() < MAX_INST_SLICES {
                let code = body.code();
                let mut off = 0usize;
                let mut taken = 0usize;
                while off < code.len() && taken < 6 && inst_slices.len() < MAX_INST_SLICES {
                    match varcha::step(
                        cil::DEFAULT,
                        &code[off..],
                        off as u64,
                        State::default(),
                        true,
                    ) {
                        Ok((i, _)) => {
                            let end = (off + i.bytes.len() + 8).min(code.len());
                            if end - off <= 64 {
                                inst_slices.push(code[off..end].to_vec());
                            }
                            off += i.bytes.len();
                            taken += 1;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }

    let field_rows = md.table_rows(0x04);
    let f_stride = (field_rows / 2048).max(1);
    for rid in (1..=field_rows).step_by(f_stride as usize) {
        if field_sigs.len() >= MAX_BLOBS {
            break;
        }
        if let Ok(f) = md.field_def(rid)
            && !f.signature.is_empty()
        {
            field_sigs.push(f.signature.to_vec());
        }
    }

    let ts_rows = md.table_rows(0x1b);
    let ts_stride = (ts_rows / 2048).max(1);
    for rid in (1..=ts_rows).step_by(ts_stride as usize) {
        if type_specs.len() >= MAX_BLOBS {
            break;
        }
        if let Ok(blob) = md.type_spec(rid)
            && !blob.is_empty()
        {
            type_specs.push(blob.to_vec());
        }
    }

    // Keep a small slice of the real PE header + initial sections for mutation.
    let pe_prefix = data[..data.len().min(65_536)].to_vec();
    Some(CoreLib {
        inst_slices,
        bodies,
        method_sigs,
        local_sigs,
        field_sigs,
        type_specs,
        pe_prefix,
    })
}

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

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

/// Build a valid PE32 image whose metadata lives before a replaceable method
/// body at `method_rva` (so any mutated body bytes can be spliced onto the end
/// without touching metadata offsets).
fn build_pe_template() -> PeTemplate {
    let mut s = Heap::new();
    let s_mod = s.add_str("Fuzz.dll");
    let s_ns = s.add_str("Test");
    let s_sys = s.add_str("System");
    let s_host = s.add_str("Host");
    let s_sa = s.add_str("StructA");
    let s_obj = s.add_str("Object");
    let s_vt = s.add_str("ValueType");
    let s_exc = s.add_str("Exception");
    let s_fx = s.add_str("X");
    let s_si = s.add_str("StaticInt");
    let s_m1 = s.add_str("Fuzzed");
    let s_m2 = s.add_str("Helper");
    let s_m3 = s.add_str("Inst");
    let s_ctor = s.add_str(".ctor");

    let mut us = Heap::new();
    let _ = us.add_us("hello");
    let guid = [0x33u8; 16];

    let td_coded = |rid: u16| rid << 2;
    let tr_coded = |rid: u16| (rid << 2) | 1;

    let mut b = Heap::new();
    let b_f_i32 = b.add_blob(&[0x06, 0x08]);
    let b_m_void = b.add_blob(&[0x00, 0x00, 0x01]);
    let b_m_i32_i32 = b.add_blob(&[0x00, 0x01, 0x08, 0x08]);
    let b_m_this_void = b.add_blob(&[0x20, 0x00, 0x01]);
    let b_loc_i32 = b.add_blob(&[0x07, 0x01, 0x08]);
    let b_loc_sa = b.add_blob(&[0x07, 0x01, 0x11, td_coded(3) as u8]);
    let b_loc_obj = b.add_blob(&[0x07, 0x01, 0x1c]);
    let b_loc_i64_f64 = b.add_blob(&[0x07, 0x02, 0x0a, 0x0d]);
    let b_sa_calli = b.add_blob(&[0x00, 0x00, 0x01]);
    let b_ts_i32_arr = b.add_blob(&[0x1d, 0x08]);
    let b_ms_i32 = b.add_blob(&[0x0a, 0x01, 0x08]);

    let text_va = 0x2000u32;
    let text_raw = 0x200usize;
    let meta_rva = text_va + 0x50;

    // Build table stream with placeholder RVA first to know exact metadata length.
    let make_meta = |method_rva: u32| -> Vec<u8> {
        let valid: u64 = (1 << 0x00)
            | (1 << 0x01)
            | (1 << 0x02)
            | (1 << 0x04)
            | (1 << 0x06)
            | (1 << 0x0a)
            | (1 << 0x11)
            | (1 << 0x1b)
            | (1 << 0x2b);
        let mut ts = Vec::new();
        push_u32(&mut ts, 0);
        ts.extend_from_slice(&[2, 0, 0, 0]);
        ts.extend_from_slice(&valid.to_le_bytes());
        ts.extend_from_slice(&0u64.to_le_bytes());
        push_u32(&mut ts, 1); // Module
        push_u32(&mut ts, 3); // TypeRef
        push_u32(&mut ts, 3); // TypeDef
        push_u32(&mut ts, 2); // Field
        push_u32(&mut ts, 3); // MethodDef
        push_u32(&mut ts, 1); // MemberRef
        push_u32(&mut ts, 5); // StandAloneSig
        push_u32(&mut ts, 1); // TypeSpec
        push_u32(&mut ts, 1); // MethodSpec

        // Module (generation(2), name(2), mvid(2), encid(2), encbaseid(2))
        push_u16(&mut ts, 0);
        push_u16(&mut ts, s_mod);
        push_u16(&mut ts, 1);
        push_u16(&mut ts, 0);
        push_u16(&mut ts, 0);

        // TypeRef
        for name in [s_obj, s_vt, s_exc] {
            push_u16(&mut ts, 0);
            push_u16(&mut ts, name);
            push_u16(&mut ts, s_sys);
        }

        // TypeDef: <Module>, Test.Host, Test.StructA
        for (flags, name, ns, ext, fl, ml) in [
            (0u32, s_mod, 0, 0, 1, 1),
            (0u32, s_host, s_ns, tr_coded(1), 1, 1),
            (0x100u32, s_sa, s_ns, tr_coded(2), 2, 4),
        ] {
            push_u32(&mut ts, flags);
            push_u16(&mut ts, name);
            push_u16(&mut ts, ns);
            push_u16(&mut ts, ext);
            push_u16(&mut ts, fl);
            push_u16(&mut ts, ml);
        }

        // Field
        for (flags, name, sig) in [(0x0010u16, s_si, b_f_i32), (0x0000u16, s_fx, b_f_i32)] {
            push_u16(&mut ts, flags);
            push_u16(&mut ts, name);
            push_u16(&mut ts, sig);
        }

        // MethodDef
        for (rva, flags, name, sig) in [
            (method_rva, 0x0010u16, s_m1, b_m_void),
            (0u32, 0x0010u16, s_m2, b_m_i32_i32),
            (0u32, 0x0000u16, s_m3, b_m_this_void),
        ] {
            push_u32(&mut ts, rva);
            push_u16(&mut ts, 0);
            push_u16(&mut ts, flags);
            push_u16(&mut ts, name);
            push_u16(&mut ts, sig);
            push_u16(&mut ts, 1);
        }

        // MemberRef (parent TypeRef(1) -> (1 << 3) | 1 = 9)
        push_u16(&mut ts, 9);
        push_u16(&mut ts, s_ctor);
        push_u16(&mut ts, b_m_this_void);

        // StandAloneSig
        for idx in [b_loc_i32, b_loc_sa, b_loc_obj, b_loc_i64_f64, b_sa_calli] {
            push_u16(&mut ts, idx);
        }
        // TypeSpec
        push_u16(&mut ts, b_ts_i32_arr);
        // MethodSpec
        push_u16(&mut ts, 2 << 1);
        push_u16(&mut ts, b_ms_i32);

        build_metadata(&s.bytes, &us.bytes, &guid, &b.bytes, &ts)
    };

    let meta0 = make_meta(0);
    let method_rel = 0x50 + meta0.len().next_multiple_of(4);
    let method_rva = text_va + method_rel as u32;
    let meta = make_meta(method_rva);
    debug_assert_eq!(meta.len(), meta0.len());

    let mut prefix = vec![0u8; text_raw + method_rel];
    prefix[0..2].copy_from_slice(b"MZ");
    prefix[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe_off = 0x80usize;
    prefix[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    prefix[pe_off + 4..pe_off + 6].copy_from_slice(&0x014cu16.to_le_bytes());
    prefix[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
    prefix[pe_off + 20..pe_off + 22].copy_from_slice(&0xe0u16.to_le_bytes());
    let opt = pe_off + 24;
    prefix[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes());
    prefix[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    let dir14 = opt + 96 + 14 * 8;
    prefix[dir14..dir14 + 4].copy_from_slice(&text_va.to_le_bytes());
    prefix[dir14 + 4..dir14 + 8].copy_from_slice(&72u32.to_le_bytes());
    let sec_off = opt + 0xe0;
    prefix[sec_off..sec_off + 5].copy_from_slice(b".text");
    prefix[sec_off + 12..sec_off + 16].copy_from_slice(&text_va.to_le_bytes());
    prefix[sec_off + 20..sec_off + 24].copy_from_slice(&(text_raw as u32).to_le_bytes());

    // CLI header at text_raw.
    prefix[text_raw..text_raw + 4].copy_from_slice(&72u32.to_le_bytes());
    prefix[text_raw + 4..text_raw + 6].copy_from_slice(&2u16.to_le_bytes());
    prefix[text_raw + 6..text_raw + 8].copy_from_slice(&5u16.to_le_bytes());
    prefix[text_raw + 8..text_raw + 12].copy_from_slice(&meta_rva.to_le_bytes());
    prefix[text_raw + 12..text_raw + 16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    prefix[text_raw + 16..text_raw + 20].copy_from_slice(&1u32.to_le_bytes());
    prefix[text_raw + 20..text_raw + 24].copy_from_slice(&0x0600_0001u32.to_le_bytes());

    // Metadata bytes at text_raw + 0x50.
    prefix[text_raw + 0x50..text_raw + 0x50 + meta.len()].copy_from_slice(&meta);

    let full_pe = patch_method_raw(&prefix, text_raw, sec_off, &[0x06, 0x2a]);
    PeTemplate {
        prefix,
        text_raw,
        sec_off,
        method_rid: 1,
        full_pe,
    }
}

fn patch_method_raw(prefix: &[u8], text_raw: usize, sec_off: usize, body: &[u8]) -> Vec<u8> {
    let mut pe = Vec::with_capacity((prefix.len() + body.len()).next_multiple_of(0x200));
    pe.extend_from_slice(prefix);
    pe.extend_from_slice(body);
    let text_len = pe.len() - text_raw;
    let raw_size = text_len.next_multiple_of(0x200);
    pe.resize(text_raw + raw_size, 0);
    pe[sec_off + 8..sec_off + 12].copy_from_slice(&(text_len as u32).to_le_bytes());
    pe[sec_off + 16..sec_off + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
    pe
}

pub fn patch_method_body(tpl: &PeTemplate, body: &[u8]) -> Vec<u8> {
    patch_method_raw(&tpl.prefix, tpl.text_raw, tpl.sec_off, body)
}

pub fn random(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(1, 8) {
        rng.range(0, 4)
    } else {
        rng.range(1, 32)
    };
    let mut b = vec![0u8; len];
    rng.fill(&mut b);
    b
}

fn push_prefix(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(7) {
        0 => {
            out.extend_from_slice(&[0xfe, 0x12]);
            let v = if rng.chance(3, 4) {
                *rng.pick(&[1u8, 2, 4])
            } else {
                *rng.pick(&[0u8, 3, 5, 8, 255])
            };
            out.push(v);
        }
        1 => out.extend_from_slice(&[0xfe, 0x13]),
        2 => out.extend_from_slice(&[0xfe, 0x14]),
        3 => {
            out.extend_from_slice(&[0xfe, 0x16]);
            out.extend_from_slice(&pick_token(rng).to_le_bytes());
        }
        4 => {
            out.extend_from_slice(&[0xfe, 0x19]);
            let v = if rng.chance(3, 4) {
                rng.range(1, 7) as u8
            } else {
                *rng.pick(&[0u8, 8, 15, 255])
            };
            out.push(v);
        }
        5 => out.extend_from_slice(&[0xfe, 0x1e]),
        _ => {
            // Occasionally emit a malformed prefix byte to exercise rejection.
            out.push(0xfe);
            if rng.chance(3, 4) {
                out.push(*rng.pick(&[0x12u8, 0x13, 0x14, 0x16, 0x19, 0x1e, 0x1f, 0xff]));
            }
        }
    }
}

fn pick_token(rng: &mut Rng) -> u32 {
    if rng.chance(3, 4) {
        let table = *rng.pick(&[0x01u32, 0x02, 0x04, 0x06, 0x0a, 0x11, 0x1b, 0x2b, 0x70]);
        let rid = *rng.pick(&[1u32, 2, 3, 4, 5, 0x00ff_ffff]);
        (table << 24) | rid
    } else {
        rng.next_u32()
    }
}

fn push_structured_inst(rng: &mut Rng, out: &mut Vec<u8>) {
    let prefix_count = if rng.chance(1, 3) { rng.range(1, 6) } else { 0 };
    for _ in 0..prefix_count {
        push_prefix(rng, out);
    }
    match rng.below(10) {
        // Explicit short/long branches with boundary displacements.
        0 => {
            let op = *rng.pick(&[
                0x2bu8, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                0xde,
            ]);
            out.push(op);
            let d = *rng.pick(&[0i8, -1, 1, -2, 2, i8::MIN, i8::MAX]);
            out.push(d as u8);
        }
        1 => {
            let op = *rng.pick(&[
                0x38u8, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44,
                0xdd,
            ]);
            out.push(op);
            let d = *rng.pick(&[0i32, -1, 1, -5, 5, i32::MIN, i32::MAX]);
            out.extend_from_slice(&d.to_le_bytes());
        }
        // Switch (0..=24 arms, plus occasional huge count).
        2 => {
            out.push(0x45);
            if rng.chance(1, 12) {
                let huge = *rng.pick(&[u32::MAX, 0x4000_0000, 0x1000_0000, 0x0001_0000]);
                out.extend_from_slice(&huge.to_le_bytes());
            } else {
                let n = rng.range(0, 24) as u32;
                out.extend_from_slice(&n.to_le_bytes());
                for _ in 0..n {
                    let d = if rng.chance(1, 4) {
                        *rng.pick(&[0i32, -1, 1, i32::MIN, i32::MAX])
                    } else {
                        rng.next_u32() as i32
                    };
                    out.extend_from_slice(&d.to_le_bytes());
                }
            }
        }
        // 0xfe 0x00..=0xff.
        3 => {
            out.push(0xfe);
            let sub = rng.byte();
            out.push(sub);
            append_tail(rng, out);
        }
        // Mono 0xf0 0x00..=0xff.
        4 => {
            out.push(0xf0);
            out.push(rng.byte());
            append_tail(rng, out);
        }
        // Token-bearing opcodes.
        5 => {
            let op = *rng.pick(&[
                0x27u8, 0x28, 0x29, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x79, 0x7b, 0x7c,
                0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x8c, 0x8d, 0x8f, 0xa3, 0xa4, 0xa5, 0xc2, 0xc6, 0xd0,
            ]);
            out.push(op);
            out.extend_from_slice(&pick_token(rng).to_le_bytes());
        }
        // Single-byte 0x00..=0xff with boundary immediates.
        _ => {
            let op = rng.byte();
            out.push(op);
            append_tail(rng, out);
        }
    }
}

fn append_tail(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(5) {
        0 => {}
        1 => out.push(*rng.pick(&[0u8, 1, 0x7f, 0x80, 0xff])),
        2 => out.extend_from_slice(&(*rng.pick(&[0u16, 1, 0x7fff, 0x8000, 0xffff])).to_le_bytes()),
        3 => out.extend_from_slice(&pick_token(rng).to_le_bytes()),
        _ => {
            let n = rng.range(1, 10);
            for _ in 0..n {
                out.push(rng.byte());
            }
        }
    }
}

pub fn structured(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    push_structured_inst(rng, &mut out);
    if rng.chance(1, 8) && !out.is_empty() {
        let n = rng.range(1, out.len());
        out.truncate(n);
    }
    out
}

pub fn corpus(rng: &mut Rng) -> Vec<u8> {
    let Some(cl) = corelib() else {
        return structured(rng);
    };
    if cl.inst_slices.is_empty() {
        return structured(rng);
    }
    let mut out = rng.pick(&cl.inst_slices).clone();
    mutate_bytes(rng, &mut out);
    out
}

pub fn sequence(profile: varcha::Profile, rng: &mut Rng, use_corpus: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    let want = rng.range(2, 8);
    let mut tries = 0;
    let mut count = 0;
    while count < want && tries < 4 * want {
        tries += 1;
        let cand = if use_corpus && rng.chance(1, 3) {
            corpus(rng)
        } else if rng.chance(1, 4) {
            random(rng)
        } else {
            structured(rng)
        };
        match varcha::step(profile, &cand, buf.len() as u64, State::default(), true) {
            Ok((i, _)) => {
                buf.extend_from_slice(i.bytes);
                count += 1;
            }
            Err(_) if !cand.is_empty() && rng.chance(1, 5) => {
                let n = rng.range(1, cand.len());
                buf.extend_from_slice(&cand[..n]);
                break;
            }
            Err(_) => {}
        }
    }
    if rng.chance(1, 4) {
        let tail = random(rng);
        if !tail.is_empty() {
            let n = rng.range(1, tail.len().min(3));
            buf.extend_from_slice(&tail[..n]);
        }
    }
    buf
}

pub fn mutate_bytes(rng: &mut Rng, buf: &mut Vec<u8>) {
    let edits = if rng.chance(1, 8) { 0 } else { rng.range(1, 4) };
    for _ in 0..edits {
        match rng.below(6) {
            0 | 1 if !buf.is_empty() => {
                let i = rng.below(buf.len() as u64) as usize;
                buf[i] ^= 1 << rng.below(8);
            }
            2 if !buf.is_empty() => {
                let i = rng.below(buf.len() as u64) as usize;
                buf[i] = *rng.pick(&[0u8, 1, 2, 3, 4, 0x7f, 0x80, 0xfe, 0xff]);
            }
            3 if buf.len() < 4096 => {
                let i = rng.below((buf.len() + 1) as u64) as usize;
                buf.insert(i, rng.byte());
            }
            4 if buf.len() > 1 => {
                let i = rng.below(buf.len() as u64) as usize;
                buf.remove(i);
            }
            5 if buf.len() > 1 => {
                let n = rng.range(1, buf.len());
                buf.truncate(n);
            }
            _ => {
                buf.push(rng.byte());
            }
        }
    }
}

pub fn signature_blob(rng: &mut Rng, kind: u8) -> Vec<u8> {
    let mut b = match (corelib(), rng.chance(1, 2)) {
        (Some(cl), true) => match kind {
            0 if !cl.method_sigs.is_empty() => rng.pick(&cl.method_sigs).clone(),
            1 if !cl.local_sigs.is_empty() => rng.pick(&cl.local_sigs).clone(),
            2 if !cl.field_sigs.is_empty() => rng.pick(&cl.field_sigs).clone(),
            3 if !cl.type_specs.is_empty() => rng.pick(&cl.type_specs).clone(),
            _ => synth_sig(rng, kind),
        },
        _ => synth_sig(rng, kind),
    };
    mutate_bytes(rng, &mut b);
    b
}

fn synth_sig(rng: &mut Rng, kind: u8) -> Vec<u8> {
    let elem = *rng.pick(&[
        0x02u8, 0x03, 0x05, 0x08, 0x0a, 0x0c, 0x0d, 0x0e, 0x16, 0x18, 0x19, 0x1c,
    ]);
    match kind {
        0 => {
            let cc = *rng.pick(&[0x00u8, 0x01, 0x05, 0x09, 0x20, 0x30, 0x40]);
            let mut v = vec![cc];
            if cc & 0x10 != 0 {
                v.push(1 + rng.below(4) as u8);
            }
            let np = rng.below(5) as u8;
            v.push(np);
            v.push(if rng.chance(1, 3) { 0x01 } else { elem });
            for _ in 0..np {
                if rng.chance(1, 6) {
                    v.push(0x10); // byref
                }
                v.push(elem);
            }
            v
        }
        1 => {
            let n = rng.below(5) as u8;
            let mut v = vec![0x07, n];
            for _ in 0..n {
                if rng.chance(1, 5) {
                    v.push(0x45); // pinned
                }
                v.push(elem);
            }
            v
        }
        2 => {
            let mut v = vec![0x06];
            if rng.chance(1, 6) {
                v.extend_from_slice(&[0x20, 0x05]); // modopt TypeRef(1)
            }
            if rng.chance(1, 6) {
                v.push(0x10); // byref
            }
            v.push(elem);
            v
        }
        3 => match rng.below(3) {
            0 => vec![0x15, 0x12, 0x05, 0x01, elem],
            1 => vec![0x1d, elem],
            _ => vec![0x14, elem, 0x02, 0x01, 0x04, 0x00],
        },
        _ => {
            let n = 1 + rng.below(4) as u8;
            let mut v = vec![0x0a, n];
            v.resize(2 + n as usize, elem);
            v
        }
    }
}

/// Produce a small valid or mutated MethodBody blob (tiny, fat, or with EH clauses).
pub fn method_body_blob(rng: &mut Rng) -> Vec<u8> {
    let mut b = match rng.below(5) {
        0 => {
            if let Some(cl) = corelib()
                && !cl.bodies.is_empty()
            {
                rng.pick(&cl.bodies).clone()
            } else {
                synth_method_body(rng)
            }
        }
        1..=3 => synth_method_body(rng),
        _ => random(rng),
    };
    if rng.chance(3, 4) {
        mutate_bytes(rng, &mut b);
    }
    b
}

fn synth_method_body(rng: &mut Rng) -> Vec<u8> {
    let mut code = Vec::new();
    match rng.below(4) {
        // Simple valid tiny/fat body for the PE template (MethodDef 1: static void()).
        0 => {
            match rng.below(5) {
                0 => code.extend_from_slice(&[0x2a]),             // ret
                1 => code.extend_from_slice(&[0x16, 0x26, 0x2a]), // ldc.i4.0; pop; ret
                2 => code.extend_from_slice(&[0x16, 0x0a, 0x06, 0x26, 0x2a]), // ldc.i4.0; stloc.0; ldloc.0; pop; ret
                3 => code.extend_from_slice(&[0x16, 0x28, 0x02, 0x00, 0x00, 0x06, 0x26, 0x2a]), // call Helper; pop; ret
                _ => code.extend_from_slice(&[0x14, 0x2d, 0x00, 0x2a]), // ldnull; brtrue.s +0; ret
            }
        }
        1 => {
            let n = rng.range(1, 5);
            for _ in 0..n {
                push_structured_inst(rng, &mut code);
            }
            if code.is_empty() || code.len() > 256 {
                code.truncate(code.len().min(64));
            }
        }
        2 => {
            // Valid-ish instructions with branch/ret.
            let ops = [
                0x00u8, 0x06, 0x0a, 0x14, 0x16, 0x17, 0x25, 0x26, 0x2a, 0x58, 0x59, 0xd6,
            ];
            let n = rng.range(1, 10);
            for _ in 0..n {
                code.push(*rng.pick(&ops));
            }
            code.push(0x2a);
        }
        _ => {
            code = vec![0x16, 0x0a, 0xde, 0x03, 0x26, 0xde, 0x00, 0x2a];
        }
    }
    match rng.below(4) {
        0 if code.len() < 64 => {
            let mut body = Vec::with_capacity(1 + code.len());
            body.push(((code.len() as u8) << 2) | 2);
            body.extend_from_slice(&code);
            body
        }
        1 | 2 => {
            let init = rng.chance(1, 2);
            let max_stack = *rng.pick(&[0u16, 1, 2, 4, 8, 16, 65535]);
            let local_sig = *rng.pick(&[0u32, 0x1100_0001, 0x1100_0002, 0x1100_0003, 0x1100_0004]);
            let flags: u16 = 0x3003 | if init { 0x10 } else { 0 };
            let mut body = Vec::with_capacity(12 + code.len());
            push_u16(&mut body, flags);
            push_u16(&mut body, max_stack);
            push_u32(&mut body, code.len() as u32);
            push_u32(&mut body, local_sig);
            body.extend_from_slice(&code);
            body
        }
        _ => {
            // Fat body with small or fat EH section.
            let fat_eh = rng.chance(1, 3);
            let flags: u16 = 0x300b | if rng.chance(1, 2) { 0x10 } else { 0 };
            let max_stack = *rng.pick(&[1u16, 2, 4, 8]);
            let local_sig = *rng.pick(&[0u32, 0x1100_0001]);
            let mut body = Vec::with_capacity(12 + code.len() + 32);
            push_u16(&mut body, flags);
            push_u16(&mut body, max_stack);
            push_u32(&mut body, code.len() as u32);
            push_u32(&mut body, local_sig);
            body.extend_from_slice(&code);
            let pad = body.len().next_multiple_of(4) - body.len();
            body.resize(body.len() + pad, 0);
            let c_len = code.len().max(1) as u32;
            let try_len = (c_len / 2).max(1).min(c_len);
            let h_off = try_len.min(c_len - 1);
            let h_len = (c_len - h_off).max(1);
            let kind = *rng.pick(&[0u32, 1, 2, 4]);
            let data = if kind == 0 {
                0x0100_0003 // System.Exception
            } else {
                0
            };
            if fat_eh {
                let sec_len = 4u32 + 24;
                push_u32(&mut body, 0x41 | (sec_len << 8));
                push_u32(&mut body, kind);
                push_u32(&mut body, 0);
                push_u32(&mut body, try_len);
                push_u32(&mut body, h_off);
                push_u32(&mut body, h_len);
                push_u32(&mut body, data);
            } else {
                let sec_len = 4u32 + 12;
                push_u32(&mut body, 0x01 | (sec_len << 8));
                push_u16(&mut body, kind as u16);
                push_u16(&mut body, 0);
                body.push(try_len.min(255) as u8);
                push_u16(&mut body, h_off.min(u16::MAX as u32) as u16);
                body.push(h_len.min(255) as u8);
                push_u32(&mut body, data);
            }
            body
        }
    }
}

pub fn mutated_pe(rng: &mut Rng) -> (Vec<u8>, u32) {
    let tpl = pe_template();
    match rng.below(3) {
        // Patch a synthesized or mutated method body into the valid PE template.
        0 | 1 => {
            let body = if rng.chance(1, 2) {
                synth_method_body(rng)
            } else {
                method_body_blob(rng)
            };
            (patch_method_body(tpl, &body), tpl.method_rid)
        }
        // Directly mutate the PE header / metadata bytes (or a CoreLib slice).
        _ => {
            let mut pe = if let Some(cl) = corelib()
                && rng.chance(1, 3)
            {
                cl.pe_prefix.clone()
            } else {
                tpl.full_pe.clone()
            };
            mutate_bytes(rng, &mut pe);
            (pe, tpl.method_rid)
        }
    }
}
