// SPDX-License-Identifier: BSD-3-Clause
use super::*;
use crate::{TransportError, TunnelTransport};

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "probe-flash-recovery-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct NoIo;
impl TunnelTransport for NoIo {
    fn exchange(&mut self, _: u8, _: &[u8]) -> Result<Vec<u8>, TransportError> {
        panic!("unexpected target I/O")
    }
    fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        panic!("unexpected target I/O")
    }
    fn exchange_deferred_response_with_status(
        &mut self,
        _: u8,
        _: &[Vec<u8>],
    ) -> Result<(Vec<u8>, u8), TransportError> {
        panic!("unexpected target I/O")
    }
    fn max_payload(&self) -> usize {
        8192
    }
    fn set_max_payload(&mut self, _: usize) {}
    fn set_session_nonce(&mut self, _: u32) {}
}
fn record() -> Record {
    let manifest = Manifest::from_json(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    Record {
        version: 1,
        profile: Profile::from(&manifest),
        phase: Phase::Stable,
        updated_unix_ms: 1,
        harts: vec![0],
        points: vec![0x80000002],
        capacity: 8192,
        sector_size: 4096,
        sectors: vec![Sector {
            address: 0x80000000,
            before: vec![0; 4096],
            after: vec![1; 4096],
            original: vec![2; 4096],
        }],
    }
}
#[test]
fn durable_roundtrip_corruption_and_removal() {
    let dir = Directory::new();
    let mut store = Store::open(&dir.0, "physical-port");
    assert!(!store.required);
    store.replace(Some(record())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let restored = Store::open(&dir.0, "physical-port");
    assert!(restored.required);
    assert_eq!(
        digest(restored.record.as_ref().unwrap()).unwrap(),
        digest(&record()).unwrap()
    );
    let raw = fs::read(&store.path).unwrap();
    assert!(raw.starts_with(BINARY_MAGIC));
    // Compact binary for a single 4 KiB sector (3 * 4096 bytes + small header)
    // must stay well under 14 KiB (legacy JSON was ~50+ KiB).
    assert!(raw.len() < 14 * 1024, "unexpected size: {}", raw.len());
    let mut corrupt = raw.clone();
    corrupt[raw.len() - 70] ^= 1;
    fs::write(&store.path, &corrupt).unwrap();
    assert!(Store::open(&dir.0, "physical-port")
        .load_error
        .unwrap()
        .contains("checksum"));
    // Legacy JSON envelope must remain readable.
    let legacy = serde_json::to_vec(&Envelope {
        checksum: digest(&record()).unwrap(),
        record: record(),
    })
    .unwrap();
    fs::write(&store.path, &legacy).unwrap();
    assert_eq!(
        digest(
            Store::open(&dir.0, "physical-port")
                .record
                .as_ref()
                .unwrap()
        )
        .unwrap(),
        digest(&record()).unwrap()
    );
    store.replace(Some(record())).unwrap();
    store.replace(None).unwrap();
    assert!(!store.path.exists());
    assert!(!Store::open(&dir.0, "physical-port").required);
}
#[test]
fn recovery_guards_run_before_target_io_and_refresh_revisions() {
    let dir = Directory::new();
    let mut store = Store::open(&dir.0, "port");
    store.replace(Some(record())).unwrap();
    let mut session = Session::new(Box::new(NoIo));
    session.set_flash_recovery_store(&dir.0, "port").unwrap();
    assert!(session
        .resume(0)
        .unwrap_err()
        .to_string()
        .contains("recovery"));
    assert!(session
        .step(0)
        .unwrap_err()
        .to_string()
        .contains("recovery"));
    assert!(session
        .restore_flash_breakpoints("stale", &[0], true)
        .unwrap_err()
        .to_string()
        .contains("changed"));
    let initial = session.flash_recovery_status();
    assert!(initial.required);
    assert!(!initial.profile_matches);
    assert!(session
        .restore_flash_breakpoints("stale", &[0], false)
        .unwrap_err()
        .to_string()
        .contains("changed"));
    assert!(session
        .restore_flash_breakpoints(initial.revision.as_ref().unwrap(), &[0], false)
        .unwrap_err()
        .to_string()
        .contains("configuration"));
    assert!(session
        .restore_flash_breakpoints(initial.revision.as_ref().unwrap(), &[0], true)
        .unwrap_err()
        .to_string()
        .contains("configuration"));
    let loader = super::super::flashloader::Loader::with_bundled_image(include_str!(
        "../../../../flashloader/unified/manifests/hpm5151.json"
    ))
    .unwrap();
    session.set_flash_loader(loader).unwrap();
    assert!(session.flash_recovery_status().profile_matches);
    let mut updated = record();
    updated.harts = vec![0, 1];
    store.replace(Some(updated)).unwrap();
    let latest = session.flash_recovery_status();
    assert_ne!(latest.revision, initial.revision);
    assert!(session
        .restore_flash_breakpoints(latest.revision.as_ref().unwrap(), &[0], false)
        .unwrap_err()
        .to_string()
        .contains("all saved harts"));
    store.replace(None).unwrap();
    assert!(session
        .flash_recovery_status()
        .error
        .unwrap()
        .contains("disappeared"));
    assert!(session.resume(0).is_err());
}
#[test]
fn validates_geometry_and_exact_sector_images() {
    let r = record();
    r.validate().unwrap();
    for image in [
        &r.sectors[0].before,
        &r.sectors[0].after,
        &r.sectors[0].original,
    ] {
        assert!(r.accepts(0x80000000, image));
    }
    let mut torn = r.sectors[0].after.clone();
    torn[7] = 0;
    assert!(!r.accepts(0x80000000, &torn));
    assert!(!r.accepts(0x80001000, &r.sectors[0].after));
    for change in 0..5 {
        let mut bad = r.clone();
        match change {
            0 => bad.sectors.push(bad.sectors[0].clone()),
            1 => bad.sectors[0].address += 2,
            2 => bad.sectors[0].original.pop().map(|_| ()).unwrap(),
            3 => bad.points[0] += 8192,
            _ => bad.sector_size = 300,
        };
        assert!(bad.validate().is_err());
    }
}
#[test]
fn preserves_foreign_code_and_cross_sector_instructions() {
    let mut points = BTreeMap::new();
    points.insert(
        0x80000ffe,
        FlashPoint {
            original: vec![0x13, 0, 0, 0],
            enabled: true,
        },
    );
    let mut sectors = vec![
        Sector {
            address: 0x80000000,
            before: vec![0xaa; 4096],
            after: vec![],
            original: vec![],
        },
        Sector {
            address: 0x80001000,
            before: vec![0xbb; 4096],
            after: vec![],
            original: vec![],
        },
    ];
    sectors[0].before[4094..].copy_from_slice(&[0x73, 0]);
    sectors[1].before[..2].copy_from_slice(&[0x10, 0]);
    originals(&mut sectors, &points, false);
    assert_eq!(&sectors[0].original[4094..], &[0x13, 0]);
    assert_eq!(&sectors[1].original[..2], &[0, 0]);
    assert!(sectors[0].original[..4094].iter().all(|b| *b == 0xaa));
    sectors[1].before[0] = 0xcc;
    originals(&mut sectors, &points, false);
    assert_eq!(sectors[0].original, sectors[0].before);
    assert_eq!(sectors[1].original, sectors[1].before);
}
#[test]
fn io_failure_keeps_execution_blocked() {
    let dir = Directory::new();
    let blocker = dir.0.join("file");
    fs::write(&blocker, b"file").unwrap();
    let mut store = Store::open(&blocker, "port");
    assert!(store.replace(Some(record())).is_err());
    assert!(store.required);
    assert!(fs::read_dir(&dir.0).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .ends_with(".tmp")));
}

#[test]
fn validate_patch_bytes_reconstructs_exact_ebreak_changes() {
    let mut r = record();
    let mut original = vec![0x13; 4096]; // nop/data fill
    original[2] = 0x85;
    original[3] = 0x00; // 16-bit c.addi ra, 1 at 0x80000002
    let mut after = original.clone();
    after[2..4].copy_from_slice(&[0x02, 0x90]); // c.ebreak
    r.points = vec![0x80000002];
    r.sectors[0].original = original.clone();
    r.sectors[0].before = original.clone();
    r.sectors[0].after = after.clone();
    r.validate_patch_bytes().unwrap();

    // Extraneous byte mutation outside owned points must fail.
    r.sectors[0].after[100] ^= 1;
    assert!(r.validate_patch_bytes().is_err());

    // Existing EBREAK in saved original must fail.
    r.sectors[0].after = after;
    r.sectors[0].original[2..4].copy_from_slice(&[0x02, 0x90]);
    assert!(r.validate_patch_bytes().is_err());

    // Overlapping 32-bit + 16-bit points must fail.
    let mut overlap = record();
    let mut orig = vec![0x00; 4096];
    orig[2..6].copy_from_slice(&[0x13, 0x00, 0x00, 0x00]); // 32-bit addi x0, x0, 0
    overlap.points = vec![0x80000002, 0x80000004];
    overlap.sectors[0].original = orig.clone();
    overlap.sectors[0].before = orig.clone();
    overlap.sectors[0].after = orig;
    assert!(overlap.validate_patch_bytes().is_err());
}

#[test]
fn unresolved_live_operation_exposes_the_same_reset_recovery_control() {
    let dir = Directory::new();
    let mut session = Session::new(Box::new(NoIo));
    session.set_flash_recovery_store(&dir.0, "port").unwrap();
    session
        .flash_store
        .as_mut()
        .unwrap()
        .replace(Some(record()))
        .unwrap();
    assert!(!session.flash_recovery_status().required);
    session.flash_runtime.execution_uncertain = true;
    assert!(session.flash_recovery_status().required);
    assert!(session.resume(0).is_err());
}

#[test]
fn cached_isolation_preserves_durable_record_and_never_refreshes_or_changes_gate() {
    let dir = Directory::new();
    let mut store = Store::open(&dir.0, "cached-port");
    store.replace(Some(record())).unwrap();
    let mut session = Session::new(Box::new(NoIo));
    session
        .set_flash_recovery_store(&dir.0, "cached-port")
        .unwrap();
    let before = session.execution_isolation_status();
    assert!(before.execution_blocked);
    assert!(before.durable_flash_record_present);
    assert!(before.durable_flash_recovery_required);
    assert_eq!(before.ram_context_loan, None);
    // Changing files outside the Session cannot change a cached diagnostic.
    // Only the legacy Flash status/explicit recovery flow refreshes the record.
    fs::write(&store.path, b"corrupt external revision").unwrap();
    for _ in 0..3 {
        assert_eq!(session.execution_isolation_status(), before);
        assert!(session.flash_store.as_ref().unwrap().load_error.is_none());
        assert_eq!(fs::read(&store.path).unwrap(), b"corrupt external revision");
    }
    // Even a live unresolved operation must not promote the durable gate during
    // a pure cached query (the old Flash status deliberately still does this).
    session.flash_store.as_mut().unwrap().required = false;
    session.flash_runtime.execution_uncertain = true;
    let status = session.execution_isolation_status();
    assert!(status.execution_blocked);
    assert!(status.durable_flash_record_present);
    assert!(!status.durable_flash_recovery_required);
    assert!(status.execution_uncertain);
    assert!(!session.flash_store.as_ref().unwrap().required);
    assert!(session.flash_store.as_ref().unwrap().load_error.is_none());
    assert!(session.check_flash_execution().is_err());
}

#[test]
fn recovery_refuses_global_reset_without_proof_all_harts_stay_halted() {
    for harts in [vec![0], vec![0, 1]] {
        for overwrite in [false, true] {
            let dir = Directory::new();
            let mut saved = record();
            saved.harts = harts.clone();
            let mut store = Store::open(&dir.0, "port");
            store.replace(Some(saved.clone())).unwrap();
            let mut session = Session::new(Box::new(NoIo));
            session.set_flash_recovery_store(&dir.0, "port").unwrap();
            session
                .set_flash_loader(
                    super::super::flashloader::Loader::with_bundled_image(include_str!(
                        "../../../../flashloader/unified/manifests/hpm5151.json"
                    ))
                    .unwrap(),
                )
                .unwrap();
            session.flash_runtime.execution_uncertain = true;
            session
                .flash_runtime
                .journal
                .push(rv32_breakpoint_step::SectorWrite {
                    address: 0x80000000,
                    before: vec![1; 4],
                    after: vec![2; 4],
                });
            let before = session.execution_isolation_status();
            let revision = digest(&saved).unwrap();
            let message = session
                .restore_flash_breakpoints(&revision, &harts, overwrite)
                .unwrap_err()
                .to_string();
            assert!(
                message.contains("global reset cannot keep all target harts halted"),
                "{message}"
            );
            assert_eq!(session.execution_isolation_status(), before);
            assert!(before.execution_blocked && before.durable_flash_recovery_required);
            assert_eq!(
                digest(&Store::read(&store.path).unwrap().unwrap()).unwrap(),
                revision
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn export_is_private_revision_checked_and_leaves_gate_and_source_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Directory::new();
    let mut store = Store::open(&dir.0, "port");
    store.replace(Some(record())).unwrap();
    let source = fs::read(&store.path).unwrap();
    let mut session = Session::new(Box::new(NoIo));
    session.set_flash_recovery_store(&dir.0, "port").unwrap();
    let before = session.execution_isolation_status();
    let revision = digest(&record()).unwrap();
    let output = dir.0.join("export.json");
    assert!(export_flash_recovery_record(&store.path, "stale", &output).is_err());
    assert!(!output.exists());
    export_flash_recovery_record(&store.path, &revision, &output).unwrap();
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        digest(&Store::read(&output).unwrap().unwrap()).unwrap(),
        revision
    );
    assert!(export_flash_recovery_record(&store.path, &revision, &output).is_err());
    assert!(export_flash_recovery_record(&store.path, &revision, &store.path).is_err());
    let link = dir.0.join("link.json");
    std::os::unix::fs::symlink(&store.path, &link).unwrap();
    assert!(export_flash_recovery_record(&store.path, &revision, &link).is_err());
    let dangling = dir.0.join("dangling.json");
    std::os::unix::fs::symlink(dir.0.join("absent"), &dangling).unwrap();
    assert!(export_flash_recovery_record(&store.path, &revision, &dangling).is_err());
    assert!(fs::symlink_metadata(&dangling)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::read_dir(&dir.0).unwrap().all(|entry| !entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".flash-recovery-export-")));
    assert_eq!(fs::read(&store.path).unwrap(), source);
    assert_eq!(session.execution_isolation_status(), before);
    fs::write(&store.path, b"corrupt").unwrap();
    let bad = dir.0.join("bad.json");
    assert!(export_flash_recovery_record(&store.path, &revision, &bad).is_err());
    assert!(!bad.exists());
}
