EDITS = [
("""    t[0x62] = VECTOR;
    t[0xc4] = VECTOR;
    t[0xc5] = VECTOR;""",
"""    t[0x62] = VECTOR;
    t[0xc4] = VECTOR;
    t[0xc5] = VECTOR;
    // A lead 66 leaves with them: its entry is a miss, and the vector and
    // operand-size heads after the plain head read it.
    t[0x66] = VECTOR;"""),
]
