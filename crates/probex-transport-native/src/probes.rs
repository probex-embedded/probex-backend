// SPDX-License-Identifier: BSD-3-Clause

//! Finding a probe: the search, its cost, and how to pay it once.
//!
//! Split out of `usb.rs` when that file passed the length limit, and the seam is
//! a real one: this is *which device to talk to*, and `usb.rs` is *how to talk to
//! it*. They have different costs and different callers - a caller can resolve a
//! probe without ever opening a transport, and the daemon does exactly that so
//! that the search is paid once rather than once per attach.
//!
//! **The search is expensive**, and not because of anything here: see
//! [`UsbTransport::open_resolved`] for the measurement and the reason.

use std::path::PathBuf;

use nusb::MaybeFuture;

use probex_core::transport_wire::{LEGACY_PID, PID, VID};
use probex_core::{ProbeInfo, TransportError};

/// External byte-stream proxy carrying raw ProbeX V2.0 wire frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProxyEndpoint {
    Tcp(String),
    Unix(PathBuf),
}

impl ProxyEndpoint {
    pub(crate) fn parse(selector: &str) -> Option<Self> {
        let trimmed = selector.trim();
        if let Some(addr) = trimmed.strip_prefix("tcp://") {
            let addr = addr.trim();
            if !addr.is_empty() && !addr.chars().any(char::is_whitespace) && addr.contains(':') {
                return Some(Self::Tcp(addr.to_owned()));
            }
            return None;
        }
        if let Some(path) = trimmed.strip_prefix("unix://") {
            let path = path.trim();
            if !path.is_empty() {
                return Some(Self::Unix(PathBuf::from(path)));
            }
            return None;
        }
        None
    }

    pub(crate) fn uri(&self) -> String {
        match self {
            Self::Tcp(addr) => format!("tcp://{addr}"),
            Self::Unix(path) => format!("unix://{}", path.display()),
        }
    }

    pub(crate) fn bus_label(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::Unix(_) => "unix",
        }
    }
}

/// Resolve a stream-proxy URI (`tcp://host:port` or `unix:///path`) without USB scanning.
#[must_use]
pub fn resolve_proxy_probe(selector: &str) -> Option<ResolvedProbe> {
    ProxyEndpoint::parse(selector).map(|ep| ResolvedProbe(ResolvedTarget::Proxy(ep)))
}

fn is_probe_usb_id(vid: u16, pid: u16) -> bool {
    vid == VID && (pid == PID || pid == LEGACY_PID)
}

pub fn list_probes() -> Result<Vec<ProbeInfo>, TransportError> {
    let devices = nusb::list_devices()
        .wait()
        .map_err(|error| TransportError::Enumeration(error.to_string()))?;
    Ok(devices
        .filter(|device| is_probe_usb_id(device.vendor_id(), device.product_id()))
        .map(|device| ResolvedProbe(ResolvedTarget::Usb(device)).description())
        .collect())
}

/// The highest PID the probe's Boot ROM answers on.
///
/// **The Boot ROM's PID is below 100; running firmware uses `0x8003` or the
/// transitional `0xe001` PID.** Other `0x34b7` products are not probe firmware.
/// The extraction's tooling scans
/// `0x0001..0xFFFE`, and on a bench with another HPM board in that range it finds
/// the wrong device - measured: a CherryUSB CMSIS-DAP board at `0x8001` was
/// picked and firmware was written at it forty times. It failed forty times,
/// which was luck and not design.
pub const BOOT_ROM_PID_MAX: u16 = 99;

/// The Boot ROM PID, if the probe is in ISP mode.
///
/// `Ok(Some(pid))` when exactly one is present, `Ok(None)` when none is, and an
/// error when more than one is - because `rom_host` identifies a device by
/// `vid,pid` alone and cannot be told which of two identical ones to write to.
pub fn boot_rom_pid() -> Result<Option<u16>, TransportError> {
    let devices = nusb::list_devices()
        .wait()
        .map_err(|error| TransportError::Enumeration(error.to_string()))?;
    let mut found: Vec<u16> = devices
        .filter(|device| device.vendor_id() == VID && device.product_id() <= BOOT_ROM_PID_MAX)
        .map(|device| device.product_id())
        .collect();
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [] => Ok(None),
        [pid] => Ok(Some(*pid)),
        many => Err(TransportError::AutoScanAmbiguous {
            candidates: many
                .iter()
                .map(|pid| format!("{VID:04x}:{pid:04x}"))
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

/// Whether the probe is running its firmware again.
pub fn firmware_present() -> bool {
    list_probes()
        .map(|probes| !probes.is_empty())
        .unwrap_or(false)
}

#[derive(Clone)]
pub(crate) enum ResolvedTarget {
    Usb(nusb::DeviceInfo),
    Proxy(ProxyEndpoint),
}

/// A probe that has been found, so that opening it does not search again.
///
/// **Opaque on purpose.** What is inside is either `nusb`'s snapshot of a USB
/// device or a parsed stream-proxy endpoint (`tcp://` / `unix://`), and nothing
/// outside this module has any business reading it - what a caller does with a
/// `ResolvedProbe` is hand it back to `UsbTransport::open_resolved`.
#[derive(Clone)]
pub struct ResolvedProbe(ResolvedTarget);

impl ResolvedProbe {
    /// Inventory metadata from the same enumeration, without opening USB or
    /// searching again when the daemon also needs to remember this device.
    #[must_use]
    pub fn description(&self) -> ProbeInfo {
        match &self.0 {
            ResolvedTarget::Usb(device) => {
                let bus_id = device.bus_id().to_owned();
                let address = device.device_address();
                ProbeInfo {
                    id: format!("{bus_id}:{address}"),
                    label: device.product_string().unwrap_or("HPM Prober").to_owned(),
                    vendor_id: VID,
                    product_id: device.product_id(),
                    bus_id,
                    address,
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
                    port_path: device.port_chain().to_vec(),
                    #[cfg(not(any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )))]
                    port_path: Vec::new(),
                    speed: device.speed().map(|speed| format!("{speed:?}")),
                    manufacturer: device.manufacturer_string().map(str::to_owned),
                    product: device.product_string().map(str::to_owned),
                    serial_number: device.serial_number().map(str::to_owned),
                }
            }
            ResolvedTarget::Proxy(endpoint) => {
                let uri = endpoint.uri();
                ProbeInfo {
                    id: uri.clone(),
                    label: "ProbeX Stream Proxy".to_owned(),
                    vendor_id: 0,
                    product_id: 0,
                    bus_id: endpoint.bus_label().to_owned(),
                    address: 0,
                    port_path: Vec::new(),
                    speed: Some("Proxy".to_owned()),
                    manufacturer: None,
                    product: Some("ProbeX Stream Proxy".to_owned()),
                    serial_number: Some(uri),
                }
            }
        }
    }

    /// The resolved target, for the transport that opens it.
    pub(crate) fn target(&self) -> &ResolvedTarget {
        &self.0
    }

    /// `bus:address` for USB probes, or normalized proxy URI for stream proxies.
    #[must_use]
    pub fn id(&self) -> String {
        match &self.0 {
            ResolvedTarget::Usb(device) => {
                format!("{}:{}", device.bus_id(), device.device_address())
            }
            ResolvedTarget::Proxy(endpoint) => endpoint.uri(),
        }
    }

    /// Physical attachment identity, stable across address and RAM-firmware changes.
    /// This identifies the probe port or proxy endpoint, not the target board.
    pub fn recovery_identity(&self) -> String {
        match &self.0 {
            ResolvedTarget::Usb(device) => format!(
                "{:04x}:{}:{:?}",
                device.vendor_id(),
                device.bus_id(),
                device.port_chain()
            ),
            ResolvedTarget::Proxy(endpoint) => format!("proxy:{}", endpoint.uri()),
        }
    }
}

/// Every probe this host can see, resolved in **one** search.
///
/// The caller that needs to choose between them - "any" means "the only one",
/// and a daemon that picks has answered a question nobody asked - needs the whole
/// list, and it needs it without a second enumeration behind it.
pub fn resolve_all() -> Result<Vec<ResolvedProbe>, TransportError> {
    let devices = nusb::list_devices()
        .wait()
        .map_err(|error| TransportError::Enumeration(error.to_string()))?;
    Ok(devices
        .filter(|device| is_probe_usb_id(device.vendor_id(), device.product_id()))
        .map(|device| ResolvedProbe(ResolvedTarget::Usb(device)))
        .collect())
}

/// Find a probe and remember it, so the search is paid once.
///
/// Supports USB selectors (`any`, `BUS:ADDR`) as well as stream-proxy URIs
/// (`tcp://host:port`, `unix:///path`), which bypass USB enumeration entirely.
pub fn resolve_probe(probe_id: &str) -> Result<ResolvedProbe, TransportError> {
    if let Some(proxy) = resolve_proxy_probe(probe_id) {
        return Ok(proxy);
    }
    let info = nusb::list_devices()
        .wait()
        .map_err(|error| TransportError::Enumeration(error.to_string()))?
        .find(|device| {
            is_probe_usb_id(device.vendor_id(), device.product_id())
                && (probe_id == "any"
                    || format!("{}:{}", device.bus_id(), device.device_address()) == probe_id)
        })
        .ok_or_else(|| TransportError::NotFound(probe_id.to_owned()))?;
    Ok(ResolvedProbe(ResolvedTarget::Usb(info)))
}

pub fn auto_select_probe() -> Result<ProbeInfo, TransportError> {
    let probes = list_probes()?;
    match probes.as_slice() {
        [] => Err(TransportError::AutoScanNotFound),
        [probe] => Ok(probe.clone()),
        _ => Err(TransportError::AutoScanAmbiguous {
            candidates: probes
                .iter()
                .map(|probe| probe.id.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_probe_usb_id, resolve_probe, resolve_proxy_probe};

    #[test]
    fn accepts_current_and_legacy_probe_ids_only() {
        assert!(is_probe_usb_id(0x34b7, 0x8003));
        assert!(is_probe_usb_id(0x34b7, 0xe001));
        assert!(!is_probe_usb_id(0x34b7, 0x8001));
        assert!(!is_probe_usb_id(0x34b7, 0x0009));
        assert!(!is_probe_usb_id(0x1234, 0x8003));
    }

    #[test]
    fn resolves_tcp_and_unix_proxy_uris_without_usb() {
        let tcp = resolve_probe("tcp://127.0.0.1:7799").unwrap();
        assert_eq!(tcp.id(), "tcp://127.0.0.1:7799");
        assert_eq!(tcp.recovery_identity(), "proxy:tcp://127.0.0.1:7799");
        let desc = tcp.description();
        assert_eq!(desc.bus_id, "tcp");
        assert_eq!(desc.serial_number.as_deref(), Some("tcp://127.0.0.1:7799"));

        let unix = resolve_proxy_probe("unix:///tmp/probex.sock").unwrap();
        assert_eq!(unix.id(), "unix:///tmp/probex.sock");
        assert_eq!(unix.description().bus_id, "unix");

        assert!(resolve_proxy_probe("tcp://").is_none());
        assert!(resolve_proxy_probe("tcp://no-port").is_none());
        assert!(resolve_proxy_probe("tcp://127.0.0.1:7799 extra").is_none());
        assert!(resolve_proxy_probe("unix://").is_none());
        assert!(resolve_proxy_probe("any").is_none());
        assert!(resolve_proxy_probe("001:002").is_none());
    }
}
