// SPDX-License-Identifier: BSD-3-Clause
//! Closed set of audited drivers. Device descriptions never supply write operations.
use super::*;
use crate::debug_mcu::{Controller as Rules, SectorVariant};

#[path = "debug_ftfa.rs"]
mod ftfa;
#[path = "debug_page.rs"]
mod page;
#[path = "debug_sector.rs"]
mod sector;

#[derive(Clone, Copy)]
pub(super) enum Controller<'a> {
    Download,
    Ftfa(Range),
    Page(page::Controller),
    Sector(sector::Controller<'a>),
}

#[derive(PartialEq)]
pub(super) enum State {
    Download,
    Ftfa(ftfa::State),
    Page(page::State),
    Sector(sector::State),
}

impl<'a> Controller<'a> {
    pub fn new(rules: &Rules, loader: &'a Loader) -> Self {
        match rules {
            Rules::Ftfa { .. } => Self::Ftfa(loader.flash),
            Rules::Page(p) => Self::Page(page::Controller::new(p, loader.flash.size)),
            Rules::Sector(s) => Self::Sector(sector::Controller {
                variant: s.variant,
                loader,
            }),
        }
    }
    pub fn capture(self, arm: &mut Arm<'_>) -> Result<State, String> {
        match self {
            Self::Download => Ok(State::Download),
            Self::Ftfa(_) => ftfa::State::capture(arm).map(State::Ftfa),
            Self::Page(p) => p.capture(arm).map(State::Page),
            Self::Sector(s) => sector::State::capture(arm, s).map(State::Sector),
        }
    }
    pub fn check(self, state: &State, plan: &FlashPlan, base: u32) -> Result<(), String> {
        match (self, state) {
            (Self::Download, State::Download) => Ok(()),
            (Self::Ftfa(flash), State::Ftfa(_)) => ftfa::check(plan, flash, base),
            (Self::Page(p), State::Page(s)) => p.check(s, plan, base),
            (Self::Sector(v), State::Sector(s)) => s.check(v, plan),
            _ => Err("Controller snapshot mismatch".into()),
        }
    }
    // A timeout may leave SR/CR dirty. Never restore the application's
    // PC if the underlying Flash mapping or its protection changed.
    pub fn validate_environment(self, arm: &mut Arm<'_>, state: &State) -> Result<(), String> {
        match (self, state) {
            (Self::Download, State::Download) => Ok(()),
            (Self::Ftfa(_), State::Ftfa(_)) if self.capture(arm)? == *state => Ok(()),
            (Self::Page(p), State::Page(saved)) if p.can_restore(arm, saved)? => Ok(()),
            (Self::Sector(driver), State::Sector(saved))
                if sector::State::environment(arm, driver)? == *saved =>
            {
                Ok(())
            }
            _ => Err("Flash environment changed during debug FLM".into()),
        }
    }
    pub fn recover_timeout(
        self,
        arm: &mut Arm<'_>,
        state: &State,
        erase: bool,
        target: u32,
        reset: &Cell<bool>,
    ) -> Result<(), String> {
        match (self, state) {
            (Self::Page(p), State::Page(s)) => p.recover_timeout(arm, s, erase, target, reset),
            (Self::Sector(v), State::Sector(s)) => s.recover_timeout(arm, v, erase, target, reset),
            (Self::Ftfa(_), State::Ftfa(_)) => self.validate_environment(arm, state),
            _ => Err("Controller recovery mismatch".into()),
        }
    }
}
