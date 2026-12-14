//! Paired AMD64 compact measurements. Revisions share the loop body.
//! The complete compiler stream is checked before any timing.
use std::{env, fs, hint::black_box, path::Path, time::Instant};

macro_rules! revision {
    ($name:ident,$backend:ident) => {
        mod $name {
            use super::*;
            use $backend as x;
            #[inline(never)]
            pub fn pass<const SCAN:bool>(decoder:&x::CompactDecoder,data:&[u8])->(usize,u64) {
                let mut pos=0;
                let mut sum=0u64;
                let mut count=0usize;
                while pos<data.len() {
                    let (len, code, available) = if SCAN {
                        let s=decoder.summary_at(&data[pos..],pos as u64,pos,true).unwrap();
                        (s.len,s.code,s.available)
                    } else {
                        let v=decoder.decode(&data[pos..],pos as u64,true).unwrap();
                        black_box(&v);
                        (v.len(),v.code(),v.is_available())
                    };
                    count+=1;
                    pos+=len;
                    sum=sum.wrapping_add((pos as u64 ^ u64::from(code)) + u64::from(available));
                }
                (count,sum)
            }
            pub fn run<const SCAN:bool>(profile:&str,name:&str,data:&[u8],widths:&[u8],round:usize,operations:usize)->(usize,u64,usize){
                let p=if profile=="default"{x::DEFAULT}else{x::processor(profile).unwrap().profile(64).unwrap()};
                let d=x::CompactDecoder::new(p).unwrap();
                let mut missing=0;
                let mut end=0;
                for &width in widths {
                    let v=d.decode(&data[end..],end as u64,true).unwrap();
                    assert_eq!(v.len(),width as usize);
                    missing+=usize::from(!v.is_available());
                    end+=v.len();
                }
                assert_eq!(end,data.len());
                let (count,sum)=pass::<SCAN>(&d,data);
                assert_eq!(count,widths.len());
                let passes=operations.div_ceil(count);
                if passes!=0 {
                    let mut check=0u64;
                    let begin=Instant::now();
                    for _ in 0..passes {
                        let result=black_box(pass::<SCAN>(black_box(&d),black_box(data)));
                        check=check.wrapping_add(result.1);
                    }
                    let ns=begin.elapsed().as_nanos();
                    assert_eq!(check,sum.wrapping_mul(passes as u64));
                    let stage=if SCAN {"summary"}else{"compact"};
                    let engine=stringify!($name);
                    let nspi=ns as f64/(count*passes) as f64;
                    println!("{name},{profile},{stage},{engine},{round},{count},{missing},{sum},{passes},{ns},{nspi:.4}");
                }
                (count,sum,missing)
            }
        }
    };
}

revision!(before, archived_x86);
revision!(after, current_x86);

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let rounds: usize = args[0].parse().unwrap();
    let minimum: usize = args[1].parse().unwrap();
    assert!(args.len() >= 4 && args.len().is_multiple_of(2));
    println!(
        "stream,profile,stage,revision,round,instructions,unavailable,checksum,passes,elapsed_ns,ns_per_instruction"
    );
    let mut inputs = Vec::new();
    for pair in args[2..].chunks_exact(2) {
        let name = Path::new(&pair[0]).file_stem().unwrap().to_str().unwrap();
        let data = fs::read(&pair[0]).unwrap();
        let widths = fs::read(&pair[1]).unwrap();
        assert!(!data.is_empty() && widths.iter().all(|w| (1..=15).contains(w)));
        for profile in ["default", "intel-i9-13900-p", "amd-ryzen-9-3900x"] {
            let expected = before::run::<false>(profile, name, &data, &widths, 0, 0);
            for check in [after::run::<false>, after::run::<true>, before::run::<true>] {
                assert_eq!(check(profile, name, &data, &widths, 0, 0), expected);
            }
            if cfg!(vector_profiles) || profile == "default" || name == "avx" || name == "evex" {
                inputs.push((profile, name, data.clone(), widths.clone(), expected));
            }
        }
    }
    for round in 0..rounds {
        for j in 0..inputs.len() {
            let (profile, name, data, widths, expected) = &inputs[(j + round) % inputs.len()];
            let mut tests = [
                before::run::<false>,
                after::run::<false>,
                before::run::<true>,
                after::run::<true>,
            ];
            if round % 2 == 1 {
                tests.reverse();
            }
            if round % 4 >= 2 {
                tests.rotate_left(2);
            }
            for call in tests {
                assert_eq!(call(profile, name, data, widths, round, minimum), *expected);
            }
        }
    }
}
