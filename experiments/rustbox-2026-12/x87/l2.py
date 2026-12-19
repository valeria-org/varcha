EDITS = [
("""    if legacy:
        sources.update({16: [legacy.resolve()], 32: [legacy.resolve()]})
""",
"""    if legacy:
        sources.update({16: [legacy.resolve()], 32: [legacy.resolve()]})
        # The generator also writes the long-mode x87 stream.
        sources.setdefault(64, []).append(legacy.resolve())
"""),
("""        folder = next((f for f in sources[bits] if (f / f"{name}.bin").exists()), sources[bits][0])
        binary = folder / f"{name}.bin"
""",
"""        folder = next((f for f in sources[bits] if (f / f"{name}.bin").exists()), sources[bits][0])
        binary = folder / f"{name}.bin"
        if not amd64 and not binary.exists():
            # Without --amd64, the 64-bit streams are the generated ones.
            continue
"""),
]
