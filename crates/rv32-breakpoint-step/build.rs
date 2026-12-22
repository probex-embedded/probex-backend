//! Build the vendored SoftFloat subset with the host C toolchain.
#[cfg(not(feature = "prototype"))]
fn main() {}

#[cfg(feature = "prototype")]
fn main() {
    use std::{env, fs, path::Path};

    let host = env::var("HOST").unwrap();
    let target = env::var("TARGET").unwrap();
    let msvc = target == "x86_64-pc-windows-msvc";
    assert!(
        host == target && (msvc || (target.starts_with("x86_64-") && target.contains("linux"))),
        "vendored SoftFloat requires native x86_64 Linux or Windows MSVC"
    );

    let root = Path::new("vendor/softfloat-3e");
    let mut build = cc::Build::new();
    if msvc {
        build.include("softfloat-msvc");
        println!("cargo:rerun-if-changed=softfloat-msvc/platform.h");
    }
    build
        .include(root.join("include"))
        .include(root.join("specialize"))
        .std("c11")
        .opt_level(2)
        .warnings(false)
        .define("SOFTFLOAT_FAST_INT64", None)
        .define("INLINE_LEVEL", "5")
        .define("SOFTFLOAT_FAST_DIV32TO16", None)
        .define("SOFTFLOAT_FAST_DIV64TO32", None)
        .file("softfloat_bridge.c");
    println!("cargo:rerun-if-changed=softfloat_bridge.c");
    println!("cargo:rerun-if-changed={}", root.display());
    for directory in ["source", "specialize"] {
        let mut sources: Vec<_> = fs::read_dir(root.join(directory))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "c"))
            .collect();
        sources.sort();
        build.files(sources);
    }
    build.compile("softfloat_runtime");
}
