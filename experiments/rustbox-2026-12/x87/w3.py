EDITS = [
(""") -> Result<(Instruction<'_>, Fields)> {
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    let mut slot = None;
    let (i, fields) = expanded(profile, bytes, ip, final_input, &mut slot)?;
    Ok((*i, fields))
}""",
""") -> Result<(Instruction<'_>, Fields)> {
    if let Some(head) = compact::apart(&profile, bytes) {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    let mut slot = None;
    let (i, fields) = expanded(profile, bytes, ip, final_input, &mut slot)?;
    Ok((*i, fields))
}"""),
(""") -> Result<(Instruction<'_>, State)> {
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    let mut slot = None;""",
""") -> Result<(Instruction<'_>, State)> {
    if let Some(head) = compact::apart(&profile, bytes) {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    let mut slot = None;"""),
]
