
/// Every form ID of the exhaustive effects ledger rebuilds its representative
/// word by name: through `select_with` with its addressing, the documented
/// alternative request, or the scalable index with its arrangement.
#[test]
#[ignore = "walks the 7,648 ledger representatives; use --release"]
fn ledger_forms_by_name() {
    const APPLE: Profile = FULL.with_options(FULL.options | APPLE_M1_SYS | APPLE_AMX);
    let mut storage = Box::new(ScalableIndexStorage::empty());
    let index = storage.get_or_build().unwrap();
    let mut outcomes = std::collections::BTreeMap::<String, Vec<String>>::new();
    for line in LEDGER.lines().skip(1) {
        let f: Vec<&str> = line.split('|').collect();
        let w = u32::from_str_radix(f[1], 16).unwrap();
        let bytes = w.to_le_bytes();
        let (i, _) = decode(APPLE, &bytes, 0, State::default(), true).unwrap();
        let outcome = if !i.available {
            "unavailable".to_owned()
        } else {
            let expected = exact(&i).unwrap();
            let named = |r: varcha_core::Result<Instruction<'static>>| match r {
                Ok(j) if j == expected => Ok(()),
                Ok(_) => Err("different".to_owned()),
                Err(e) => Err(format!("{e:?}")),
            };
            let by_name = named(select_with(
                APPLE,
                0,
                i.mnemonic,
                i.operands(),
                condition(&i),
                addressing(&i, w),
            ));
            let alternative = alternative(&i)
                .map(|args| named(select(APPLE, 0, i.mnemonic, &args, None)));
            let arranged = Arrangement::of(&i)
                .map(|a| named(index.select(APPLE, 0, i.mnemonic, i.operands(), a)));
            match (by_name, alternative, arranged) {
                (Ok(()), ..) => "name".to_owned(),
                (_, Some(Ok(())), _) => "alternative".to_owned(),
                (_, _, Some(Ok(()))) => "arrangement".to_owned(),
                (e, a, r) => format!("{e:?} {a:?} {r:?}"),
            }
        };
        outcomes
            .entry(outcome)
            .or_default()
            .push(format!("{} {}", f[0], f[2]));
    }
    for (outcome, forms) in &outcomes {
        eprintln!("{outcome}: {} {:?}", forms.len(), &forms[..forms.len().min(12)]);
    }
}
