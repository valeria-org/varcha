//! Known and unknown privilege inputs. No instruction execution.
use varcha_x86::*;

fn query(raw: &[u8], cpl: Option<u8>, state: PrivilegeState) -> Diagnostics {
    let i = decode_fields(DEFAULT, raw, 0, true).unwrap().0;
    let base = diagnostics(&i, cpl).unwrap();
    assert_eq!(
        diagnostics_with(&i, cpl, PrivilegeState::default()),
        Ok(base)
    );
    diagnostics_with(&i, cpl, state).unwrap()
}

#[test]
fn conditional_privilege() {
    use Exception::*;
    let ud = Some(InvalidOpcode);
    let gp = Some(GeneralProtection);
    let missing = PrivilegeState::default();
    for cpl in [None, Some(0), Some(1), Some(2), Some(3)] {
        let user = matches!(cpl, Some(1..=3));
        for mode in [None, Some(false), Some(true)] {
            let state = PrivilegeState {
                monitor_user: mode,
                ..missing
            };
            for sel in [0xc8, 0xc9] {
                let d = query(&[15, 1, sel], cpl, state);
                assert_eq!(d.requires_ring0, mode == Some(false));
                assert_eq!(
                    d.fault,
                    if user && mode == Some(false) {
                        ud
                    } else {
                        None
                    }
                );
            }
            for sel in [0xfa, 0xfb] {
                let bytes = [15, 1, sel];
                assert_eq!(query(&bytes, cpl, state), query(&bytes, cpl, missing));
            }
            for control in [None, Some(false), Some(true)] {
                let state = PrivilegeState {
                    in_smm: mode,
                    rsm_cpl0_only: control,
                    ..missing
                };
                let d = query(&[15, 0xaa], cpl, state);
                assert_eq!(d.requires_ring0, control == Some(true));
                assert_eq!(
                    d.fault,
                    match mode {
                        Some(false) => ud,
                        Some(true) if user && control == Some(true) => gp,
                        _ => None,
                    }
                );
            }
        }
        let d = query(&[15, 1, 0xc0], cpl, missing);
        assert!(d.requires_ring0);
        assert_eq!(d.fault, if user { ud } else { None });
        use VmxState::*;
        for vmx in [Unknown, Outside, Root, NonRoot, RootCompatibility] {
            let state = PrivilegeState { vmx, ..missing };
            let d = query(&[15, 1, 0xc1], cpl, state);
            assert_eq!(d.requires_ring0, vmx == Root);
            assert_eq!(
                d.fault,
                match vmx {
                    Outside | RootCompatibility => ud,
                    Root if user => gp,
                    _ => None,
                }
            );
            assert_eq!(query(&[0xf0, 15, 1, 0xc1], cpl, state).fault, ud);
        }
    }
}

#[test]
fn disabled_monitor_does_not_infer_execution() {
    let p = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi & !MONITOR);
    let i = decode_fields(p, &[15, 1, 0xc8], 0, true).unwrap().0;
    assert!(!i.available);
    let state = PrivilegeState {
        monitor_user: Some(false),
        ..Default::default()
    };
    let d = diagnostics_with(&i, Some(3), state).unwrap();
    assert!(d.requires_ring0);
    assert_eq!(d.fault, None);
    assert_eq!(
        diagnostics_with(&i, Some(4), state),
        Err(varcha_core::Error::Operand)
    );
}
