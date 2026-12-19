EDITS = [
("""        for kind in (*sources, "address", "arithmetic", "branch"):
            data = (OUT / f"{kind}{bits}.bin").read_bytes()
            require(data, kind)
            print(f"{kind}{bits}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")
""",
"""        for kind in (*sources, "address", "arithmetic", "branch"):
            data = (OUT / f"{kind}{bits}.bin").read_bytes()
            require(data, kind)
            print(f"{kind}{bits}  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")
    if paired:
        # The long-mode x87 stream: the same source for x86-64 without SSE,
        # so that every float and double operation is an x87 escape.
        key = OUT / "floating64"
        obj = key.with_suffix(".o")
        sp.run(["clang", "--target=x86_64-unknown-none-elf", "-m64", "-mno-sse", "-O2",
                "-ffreestanding", "-fno-pic", "-fno-jump-tables", "-fno-align-functions",
                "-c", HERE.parent / "comparison/vector.c", "-o", obj], check=True)
        sp.run(["llvm-objcopy", "--only-section=.text", "-O", "binary", obj, key.with_suffix(".bin")],
               check=True)
        data = key.with_suffix(".bin").read_bytes()
        require(data, "floating64")
        print(f"floating64  {len(data)} bytes  SHA-256 {sha256(data).hexdigest()}")
"""),
]
