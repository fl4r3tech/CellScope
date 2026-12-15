# Licenses for the test corpus

`tests/corpus/bin/rust-hello-world-release.elf` is the release build of rust-ps3's
hello-world example. `tests/corpus/bin/psl1ght-sys-threadtest.elf` is PSL1GHT's
`samples/sys/threadtest`. `MANIFEST.json` gives the source, commit, toolchain and
checksum of each, and lists every part inside it with its license. The notices are
here.

| Notice | Covers | License |
|---|---|---|
| `LICENSE-rust-ps3-MIT.txt`, `LICENSE-rust-ps3-APACHE.txt` | rust-ps3 and the example | MIT or Apache-2.0 |
| `LICENSE-rust-MIT.txt`, `LICENSE-rust-APACHE.txt` | Rust's `core` and `alloc` | MIT or Apache-2.0 |
| `LICENSE-compiler-builtins.txt` | `compiler_builtins` | MIT and Apache-2.0 with the LLVM exception |
| `LICENSE-talc.txt` | `talc` 5.1.0, the memory allocator | MIT |
| `LICENSE-lock_api-MIT.txt`, `LICENSE-lock_api-APACHE.txt` | `lock_api` 0.4.14 | MIT or Apache-2.0 |
| `LICENSE-PSL1GHT.txt` | PSL1GHT and its samples | MIT |
| `COPYING-newlib-1.20.0.txt` | newlib 1.20.0, the C library | a collection of BSD-style licenses |

The PSL1GHT program was built with GCC 13.2.0 and shows no libgcc symbols. libgcc's
license (GPL v3 with the GCC Runtime Library Exception) asks for no notice in
programs GCC builds.
