# Berkeley SoftFloat 3e provenance

- Author's official source archive: https://www.jhauser.us/arithmetic/SoftFloat-3e.zip
- Release: 3e, 2018-01-20, per https://www.jhauser.us/arithmetic/SoftFloat.html
- SHA-256 of the downloaded archive: `21130ce885d35c1fe73fc1e1bf2244178167e05c6747cad5f450cc991714c746`.
- License: Berkeley BSD 3-clause terms, retained in `COPYING.txt` and original file headers. Binary redistributions must reproduce the terms and disclaimer.
- This directory contains 31 unchanged C source files selected as the transitive static-link dependency closure of f32/f64 add, sub, mul, div, sqrt and mulAdd, plus original required headers, `ARM-VFPv2-defaultNaN` specialization and the official x86_64 GCC platform header. `SHA256SUMS` records hashes of the copied files.
- Specialization uses canonical default NaNs; the local bridge explicitly requests tininess after rounding, and Rust serializes access to SoftFloat global rounding/exception state. The RISC-V adapter canonicalizes output NaNs and handles NaN-boxing outside the library.
- `build.rs` compiles this subset and the local bridge into Cargo's build directory on native x86_64 Linux and Windows MSVC. The Windows build uses the repository's `softfloat-msvc/platform.h`.
