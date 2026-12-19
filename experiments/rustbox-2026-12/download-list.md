# Downloads awaiting the user's yes (prepared 15 December 2026; nothing downloaded)

## 1. A1: LLVM MC test trees at a8d64261bc4d45209be621bd01a4349aa99e50dd
llvm-project commit of 13 December 2026. A1 needs two directories and no AArch64 tree:
- llvm/test/MC/X86: 666 files, 16,830,841 bytes
- llvm/test/MC/Disassembler/X86: 190 files, 1,752,981 bytes
- Total: 856 files, 18.6 MB on disk (sizes from the GitHub tree listing at that commit)

Source: https://github.com/llvm/llvm-project

Method: a shallow, partial, sparse fetch of that one commit. The command order was tested against a local repository.

    git init llvm-mc-a8d64261 && cd llvm-mc-a8d64261
    git remote add origin https://github.com/llvm/llvm-project.git
    git sparse-checkout set --no-cone /llvm/test/MC/X86/ /llvm/test/MC/Disassembler/X86/
    git fetch --depth 1 --filter=blob:none origin a8d64261bc4d45209be621bd01a4349aa99e50dd
    git checkout FETCH_HEAD

Transfer: the commit's 17,392 tree objects (9.9 MB before compression) and the 856 files (18.6 MB before compression). That is at most 28.5 MB before compression, and less over the network. Git checks every object against the commit hash.

Alternative: fetch the 856 files one by one from raw.githubusercontent.com (18.6 MB) and check each against the blob hash in the tree listing.

## 2. Optional: the Windows standard library for the pinned Rust 1.100.1
`rustup target add x86_64-pc-windows-msvc`, which is rust-std-1.100.1-x86_64-pc-windows-msvc.tar.xz from static.rust-lang.org: 23,408,020 bytes. The `-gnu` target is 28,129,876 bytes.

The Windows cross-check does not need it. It already passes with the installed Rust 1.99.0 and 1.97.1, the minimum supported version, which carry both Windows targets. With it, the check would also run on the pinned compiler.

(E3's g++-aarch64-linux-gnu and AArch64 Python were withdrawn on 15 December: E3 is deferred.)
