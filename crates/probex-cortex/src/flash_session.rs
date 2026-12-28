// SPDX-License-Identifier: BSD-3-Clause
//! Acquire exclusive access to a shared Flash bus and preserve peer state.
use super::*;
use crate::flm::BusSession;
const HALTED: u32 = 1 << 17;
impl Arm<'_> {
    /// Restore the route on a short-lived debug adapter. The owning session
    /// must already have validated this bus during attach.
    pub fn bind_debug_bus(&mut self, bus: BusSession) -> Result<(), String> {
        if self.ap != bus.ap
            || !matches!(self.link, ArmLink::Swd)
            || self
                .dfp_ports
                .apv2
                .is_some_and(|base| base != bus.security_port)
        {
            return Err("Incompatible debug bus".into());
        }
        self.dfp_ports.apv2 = Some(bus.security_port);
        self.bus = Some(bus);
        Ok(())
    }

    pub fn select_bus(&mut self, id: u32, b: BusSession) -> Result<(), String> {
        if id != b.dp || !self.executor(b)? {
            return Err("Invalid loader debug route".into());
        }
        self.bus = Some(b);
        Ok(())
    }
    fn executor(&mut self, b: BusSession) -> Result<bool, String> {
        let [addr, mask, value] = b.signature;
        Ok(self.ap == b.ap
            && matches!(self.link, ArmLink::Swd)
            && self.dfp_ports.apv2 == Some(b.security_port)
            && self.word(addr)? & mask == value
            && self.word(b.core_id)? == b.ids[0])
    }
    pub(super) fn on_peer<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let bus = self.bus.ok_or("Missing peer route")?;
        if self.dfp_ports.apv2 != Some(bus.security_port) || bus.peer_port == bus.security_port {
            return Err("Invalid peer route".into());
        }
        self.dfp_ports.apv2 = Some(bus.peer_port);
        let result = op(self);
        self.dfp_ports.apv2 = Some(bus.security_port);
        result
    }
    fn peer_word(&mut self, address: u32) -> Result<u32, String> {
        self.on_peer(|peer| peer.word(address))
    }
    fn release_peer(&mut self, previous: u32) -> Result<(), String> {
        self.on_peer(|peer| {
            if peer.word(DHCSR)? & HALTED != 0 {
                peer.resume()?;
            }
            if previous & 1 == 0 {
                peer.write_word(DHCSR, 0xa05f_0000)?;
            }
            Ok(())
        })
    }

    pub(super) fn with_peer(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let b = self.bus.ok_or("Missing loader route")?;
        if !self.executor(b)? || self.peer_word(b.core_id)? != b.ids[1] {
            return Err("Expected loader executor and peer".into());
        }
        let previous = self.peer_word(DHCSR)?;
        if !needs_halt(previous)? {
            return op(self);
        }
        let result = self.on_peer(|peer| peer.halt()).and_then(|_| {
            if self.peer_word(DHCSR)? & HALTED == 0 {
                return Err("Could not halt peer".into());
            }
            op(self)
        });
        combine(result, self.release_peer(previous), "Restoring peer")
    }

    #[cfg(feature = "bundled-catalog")]
    pub(super) fn patch_domain(&mut self) -> Result<bool, String> {
        let pfr = self.word(0xe000ed44)?;
        if self.secure_patch {
            Ok(pfr == 0x210 && self.word(0xe000ee08)? & (1 << 16) != 0)
        } else {
            Ok(pfr == 0x200)
        }
    }
}

fn needs_halt(status: u32) -> Result<bool, String> {
    if status & HALTED != 0 {
        return Ok(false);
    }
    if status & ((1 << 19) | 0x2e) != 0 {
        return Err("Peer is locked up or under debug control".into());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_halted_peer_and_do_not_steal_pending_debug_requests() {
        for status in [0x00130003, 0x0113000b] {
            assert!(!needs_halt(status).unwrap());
        }
        for status in [0x00140000, 0x01100000, 0x01100001] {
            assert!(needs_halt(status).unwrap());
        }
        for status in [0x80000, 3, 5, 9] {
            assert!(needs_halt(status).is_err());
        }
    }
}
