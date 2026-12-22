// SPDX-License-Identifier: BSD-3-Clause
//! Local-only export of a durable Flash recovery record.

#[cfg(unix)]
fn main() {
    use std::path::Path;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 3 {
        eprintln!("Usage: flash-recovery-export SOURCE REVISION DESTINATION");
        std::process::exit(2);
    }
    let Some(revision) = args[1].to_str() else {
        eprintln!("Revision must be UTF-8");
        std::process::exit(2);
    };
    if let Err(error) = probex_core::export_flash_recovery_record(
        Path::new(&args[0]),
        revision,
        Path::new(&args[2]),
    ) {
        eprintln!("{error}");
        eprintln!("An export or private temporary file may remain; inspect the destination directory before retrying.");
        std::process::exit(1);
    }
    eprintln!("Record exported. Execution isolation is unchanged; the export may contain proprietary code.");
}

#[cfg(not(unix))]
fn main() {
    eprintln!("Export is unavailable on this platform: private file permissions are required.");
    std::process::exit(1);
}
