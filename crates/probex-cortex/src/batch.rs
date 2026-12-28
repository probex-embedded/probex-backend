// SPDX-License-Identifier: BSD-3-Clause
//! One image, one debug session. No target access until all regions have plans.
use super::*;
use probex_core::flash_map::{self, Region};

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Binding {
    pub method: FlashMethod,
    pub physical_start: u32,
    /// Known Flash outside the routed image, including alternate views.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) work_exclusions: Vec<Range>,
    /// Other automatic algorithms skipped by image routing. Their windows
    /// may still intersect a sector after expansion to erase boundaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) erase_exclusions: Vec<Range>,
    pub ram: Option<Range>,
    pub stack_bytes: u32,
}

impl Binding {
    pub fn new(method: FlashMethod, settings: &Settings) -> Self {
        let physical_start = match &method {
            FlashMethod::Flm(_, bank) => bank.start,
            FlashMethod::Sequence(f) => f.region.start,
        };
        Self {
            method,
            physical_start,
            work_exclusions: Vec::new(),
            erase_exclusions: Vec::new(),
            ram: settings.ram,
            stack_bytes: settings.stack_bytes,
        }
    }
    pub fn configure(&self, settings: &mut Settings) {
        settings.ram = self.ram;
        settings.stack_bytes = self.stack_bytes;
    }
    pub(crate) fn window(&self) -> Result<Range, String> {
        match &self.method {
            FlashMethod::Flm(loader, bank) => {
                Range::new(bank.start, bank.size.unwrap_or(loader.flash.size))
            }
            FlashMethod::Sequence(f) => Range::new(f.region.start, f.region.size),
        }
    }
    pub fn region(&self) -> Result<Region, String> {
        let window = self.window()?;
        Range::new(self.physical_start, window.size)?;
        Ok(Region {
            window: u64::from(window.start)..window.end(),
            physical_start: self.physical_start.into(),
        })
    }
}

pub(super) enum Operation<'a> {
    Flm(&'a Loader, FlashPlan),
    Sequence(&'a DfpFlashRegion, Vec<dfp_flash::Sector>),
}

impl Operation<'_> {
    fn bus(&self) -> Option<crate::flm::BusSession> {
        match self {
            Self::Flm(loader, _) => loader.session,
            Self::Sequence(..) => None,
        }
    }
}

struct Task<'a> {
    image: Cow<'a, [Segment]>,
    settings: Settings,
    operation: Operation<'a>,
}

pub struct Prepared<'a> {
    tasks: Vec<Task<'a>>,
}

#[derive(Default)]
struct Parts {
    image: Vec<Segment>,
    erase: Vec<Range>,
}

pub fn prepare<'a>(
    bindings: &'a [Binding],
    image: &'a [Segment],
    erase: &[Range],
    settings: &Settings,
) -> Result<Prepared<'a>, String> {
    image::validate(image)?;
    let regions = bindings
        .iter()
        .map(Binding::region)
        .collect::<Result<Vec<_>, _>>()?;
    let mut parts = BTreeMap::<usize, Parts>::new();
    for (range, bytes) in image
        .iter()
        .map(|s| (s.region, Some(&s.bytes)))
        .chain(erase.iter().map(|&r| (r, None)))
    {
        Range::new(range.start, range.size)?;
        let start = u64::from(range.start);
        flash_map::split(&regions, start..range.end(), |i, span| {
            let part = parts.entry(i).or_default();
            let region = Range::new(span.start as u32, (span.end - span.start) as u32)?;
            if let Some(bytes) = bytes {
                if bindings.len() == 1 {
                    return Ok(());
                }
                part.image.push(Segment {
                    region,
                    bytes: bytes[(span.start - start) as usize..(span.end - start) as usize]
                        .to_vec(),
                });
            } else {
                part.erase.push(region);
            }
            Ok(())
        })?;
    }
    if parts.is_empty() {
        return Err("Image contains no Flash sectors".into());
    }
    flash_map::check_distinct(parts.keys().map(|&i| &regions[i]))?;
    let multi = parts.len() > 1;
    let mut tasks = Vec::new();
    let mut total = 0u64;
    for (
        i,
        Parts {
            image: pieces,
            erase,
        },
    ) in parts
    {
        // The common single-bank path can keep the original image borrowed.
        let image = if bindings.len() == 1 {
            Cow::Borrowed(image)
        } else {
            Cow::Owned(pieces)
        };
        let binding = &bindings[i];
        let mut local = settings.clone();
        binding.configure(&mut local);
        let operation = match &binding.method {
            FlashMethod::Flm(loader, bank) => {
                if multi && loader.fixed.is_some() {
                    return Err("A fixed-core Flashloader requires a separate session".into());
                }
                let plan = plan(loader, bank, &image, &erase, &local)?;
                total += plan.sectors.iter().map(|s| u64::from(s.size)).sum::<u64>();
                Operation::Flm(loader, plan)
            }
            FlashMethod::Sequence(flash) => {
                let sectors = dfp_flash::plan(flash, &image, &erase, &local)?;
                total += sectors
                    .iter()
                    .map(|s| u64::from(s.region.size))
                    .sum::<u64>();
                Operation::Sequence(flash, sectors)
            }
        };
        // An unambiguous byte can still require erasing a sector that
        // straddles another algorithm. Check the expanded ranges too.
        let check_sector = |sector: Range| {
            if binding
                .erase_exclusions
                .iter()
                .any(|other| other.overlaps(sector))
                || regions.iter().enumerate().any(|(other, r)| {
                    other != i
                        && r.window.start < sector.end()
                        && u64::from(sector.start) < r.window.end
                })
            {
                return Err(format!(
                    "Erase sector at {:#010x} overlaps another Flash algorithm",
                    sector.start
                ));
            }
            Ok(())
        };
        if bindings.len() > 1 || !binding.erase_exclusions.is_empty() {
            match &operation {
                Operation::Flm(_, p) => p.sectors.iter().copied().try_for_each(check_sector)?,
                Operation::Sequence(_, sectors) => sectors
                    .iter()
                    .map(|s| s.region)
                    .try_for_each(check_sector)?,
            }
        }
        if multi && total > MAX_WORK_BYTES {
            return Err("Combined Flash sectors exceed 64 MiB".into());
        }
        let work = match &operation {
            Operation::Flm(_, p) => Some(p.layout.ram),
            Operation::Sequence(..) => local.ram,
        };
        if let Some(ram) = work {
            if binding
                .work_exclusions
                .iter()
                .any(|window| ram.overlaps(*window))
                || regions
                    .iter()
                    .any(|r| r.window.start < ram.end() && u64::from(ram.start) < r.window.end)
            {
                return Err("Flashloader RAM overlaps Flash".into());
            }
        }
        tasks.push(Task {
            image,
            settings: local,
            operation,
        });
    }
    if tasks
        .windows(2)
        .any(|pair| pair[0].operation.bus() != pair[1].operation.bus())
    {
        return Err("Flash regions require different executor or peer routes".into());
    }
    tasks.sort_by_key(|task| match &task.operation {
        Operation::Flm(_, plan) => plan.sectors[0].start,
        Operation::Sequence(_, sectors) => sectors[0].region.start,
    });
    Ok(Prepared { tasks })
}

impl<'a> Prepared<'a> {
    pub(super) fn single(
        operation: Operation<'a>,
        image: &'a [Segment],
        settings: Settings,
    ) -> Self {
        Self {
            tasks: vec![Task {
                image: Cow::Borrowed(image),
                settings,
                operation,
            }],
        }
    }

    pub fn program<'w>(
        &self,
        wire: Box<dyn CortexWire + 'w>,
        mut report: impl FnMut(Progress),
        cancel: impl Fn() -> Result<(), String> + 'w,
    ) -> Result<(), String> {
        cancel()?;
        let settings = &self.tasks[0].settings;
        let memory_ap = match self.tasks[0].operation {
            Operation::Flm(loader, _) => loader.fixed.map(|f| f.memory_ap),
            _ => None,
        };
        report(Progress::Stage("Attach", 0, 1));
        let mut arm = Arm::from_wire(
            wire,
            settings.clock_hz,
            settings.link,
            settings.ap,
            memory_ap,
        );
        arm.set_cancel_check(cancel);
        arm.download = Some(Default::default());
        arm.set_dfp_inputs(settings.dfp_inputs.clone());
        let mut globals = None;
        let script = settings.script.as_ref();
        let result = (|| {
            let dpidr = arm.attach(script, &mut globals, &mut report)?;

            if let Some(audit) = secure_debug_audit(settings.security_state, script) {
                report(Progress::Message(audit));
            }
            self.program_attached(&mut arm, dpidr, &mut globals, &mut report)
        })();
        let result = arm.finish_download(result);
        arm.disconnect(script, &mut globals, &mut report, result)
    }

    pub fn program_attached(
        &self,
        arm: &mut Arm<'_>,
        dpidr: u32,
        globals: &mut Option<BTreeMap<String, i64>>,
        report: &mut dyn FnMut(Progress),
    ) -> Result<(), String> {
        let first = &self.tasks[0];
        let settings = &first.settings;
        let script = settings.script.as_ref();
        if self.tasks.len() == 1 {
            return match &first.operation {
                Operation::Flm(loader, plan) => arm.program_attached_flm(
                    loader,
                    plan,
                    &first.image,
                    settings,
                    dpidr,
                    FlashHooks {
                        script,
                        globals,
                        report,
                    },
                ),
                Operation::Sequence(flash, sectors) => dfp_flash::program_attached(
                    arm,
                    flash,
                    &first.image,
                    sectors,
                    settings,
                    globals,
                    report,
                ),
            };
        }
        arm.prepare_download_route(dpidr, first.operation.bus(), settings)?;
        arm.check_core(&settings.core)?;
        for task in &self.tasks {
            if let Operation::Flm(loader, plan) = &task.operation {
                arm.check_identity(loader, dpidr)?;
                arm.check_device_id(plan)?;
            }
        }
        arm.halt_for_download()?;
        arm.hook(script, "AfterHalt", globals, report)?;
        arm.with_download_session(script, globals, report, |arm, globals, report| {
            self.tasks.iter().enumerate().try_for_each(|(index, task)| {
                report(Progress::Message(format!(
                    "Flash region {}/{}",
                    index + 1,
                    self.tasks.len()
                )));
                arm.check_cancel()?;
                arm.dfp_algorithm = None;
                match &task.operation {
                    Operation::Flm(loader, plan) => arm.program_flm_work(
                        loader,
                        plan,
                        &task.image,
                        &task.settings,
                        FlashHooks {
                            script,
                            globals,
                            report,
                        },
                    ),
                    Operation::Sequence(flash, sectors) => dfp_flash::execute(
                        arm,
                        flash,
                        &task.image,
                        sectors,
                        &task.settings,
                        globals,
                        report,
                    ),
                }
                .map_err(|error| {
                    let start = match &task.operation {
                        Operation::Flm(_, p) => p.sectors[0].start,
                        Operation::Sequence(_, sectors) => sectors[0].region.start,
                    };
                    format!(
                        "Flash region {}/{} at {start:#010x} failed ({index} prior regions completed): {error}",
                        index + 1,
                        self.tasks.len()
                    )
                })
            })
        })
    }
}
