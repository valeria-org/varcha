EDITS = [
("""    let stack = matches!(slots[0], Stack) || matches!(slots[1], Stack);""",
"""    let stack = matches!(slots[0], Stack) || matches!(slots[1], Stack) || matches!(slots[2], Stack);"""),
]
