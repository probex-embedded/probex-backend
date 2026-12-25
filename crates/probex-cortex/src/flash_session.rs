// SPDX-License-Identifier: BSD-3-Clause
//! Acquire exclusive access to a shared Flash bus and preserve peer state.
use super::*;
use crate::flm::BusSession;
const HALTED: u32 = 1 << 17;
impl Arm<'_> {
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
            && self.dfp_ports.apv2.is_none()
            && self.word(addr)? & mask == value
            && self.word(b.core_id)? == b.ids[0])
    }
    fn peer(&self) -> Result<u8, String> {
        self.bus.map(|b| b.peer).ok_or("Missing peer route".into())
    }
    fn peer_word(&mut self, address: u32) -> Result<u32, String> {
        let data = self
            .wire
            .arm_mem_read(self.clock, self.peer()?, address, 1)
            .map_err(error)?;
        Ok(u32::from_le_bytes(
            data.try_into().map_err(|_| "Short peer read")?,
        ))
    }

    fn release_peer(&mut self, previous: u32) -> Result<(), String> {
        // Cleanup must still run after cancellation. Do not change AP0 routing.
        if self.peer_word(DHCSR)? & HALTED != 0 {
            self.wire
                .arm_core_resume(self.clock, self.peer()?)
                .map_err(error)?;
        }
        if previous & 1 == 0 {
            self.wire
                .arm_mem_write(
                    self.clock,
                    self.peer()?,
                    DHCSR,
                    &0xa05f0000u32.to_le_bytes(),
                )
                .map_err(error)?;
        }
        if self.peer_word(DHCSR)? & (HALTED | 1) != previous & 1 {
            return Err("Peer did not return to its original debug state".into());
        }
        Ok(())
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
        let result = self
            .wire
            .arm_core_halt(self.clock, self.peer()?)
            .map_err(error)
            .and_then(|_| {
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
