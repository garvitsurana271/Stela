//! Offline measurement (research, 2026-12-06): what one engine round trip
//! costs in the real engine on this host, against chained and native
//! transfers. Each program is a loop of 200k iterations whose body has one
//! instruction or transfer under test; ticks per iteration minus the
//! native ALU loop's is the cost of the thing under test, and the exit
//! counters say whether it went through the engine. Warm caches, one PE,
//! no devices: a floor for the boot's round trip, not the boot's own
//! number.
//!
//! Each case runs serialized and on a one-PE parallel hub (the boot's mode:
//! mail, power forwarding and the hub's flags on every return). Per case
//! and mode it prints TSC ticks, user-mode host instructions and user-mode
//! host cycles per iteration (the hardware counters through
//! `perf_event_open`, kernel excluded), as min / median / standard
//! deviation over [`rounds`] timed rounds; then, with step timing on and
//! the profile clock reading the instruction counter, the host
//! instructions per iteration each step-loop phase took.
//! Run: `cargo test -p stela-engine --features test-support --release --test roundtrip_bench -- --ignored --nocapture`
//! `ROUNDTRIP_CASES=spsel,impdef` keeps the cases whose names contain one
//! of the words, `ROUNDTRIP_MODES=parallel` one mode; `ROUNDTRIP_ITERATIONS`,
//! `ROUNDTRIP_ROUNDS` and `ROUNDTRIP_PHASE_ROUNDS` set the sizes.
#![cfg(all(
    feature = "test-support",
    feature = "std",
    target_arch = "x86_64",
    target_os = "linux"
))]
use anyhow::{Result, ensure};
use std::{cell::Cell, sync::Arc};
use stela_compiler::{GuestState, TargetCpu};
use stela_engine::machine::engine::{Hub, Kick, step_timing::Phase};
#[path = "support/store_host.rs"]
#[allow(dead_code, reason = "the benchmark uses only part of the host")]
mod store_host;
use store_host::{Mapping, machine};

/// Loop iterations of a round (`ROUNDTRIP_ITERATIONS` overrides).
fn iterations() -> u64 {
    env_or("ROUNDTRIP_ITERATIONS", 200_000)
}
/// Timed rounds per case and mode, after one that compiles
/// (`ROUNDTRIP_ROUNDS` overrides).
fn rounds() -> usize {
    env_or("ROUNDTRIP_ROUNDS", 15)
}
/// Timed rounds per case and mode with step timing on
/// (`ROUNDTRIP_PHASE_ROUNDS` overrides; 0 leaves the split out).
fn phase_rounds() -> usize {
    env_or("ROUNDTRIP_PHASE_ROUNDS", 3)
}

fn env_or<T: core::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn ticks() -> u64 {
    // SAFETY: RDTSC has no preconditions on x86-64.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// A user-mode hardware counter of this thread (`perf_event_open`).
struct Counter(i32);

/// `struct perf_event_attr` up to `PERF_ATTR_SIZE_VER5`.
#[repr(C)]
struct Attr {
    kind: u32,
    size: u32,
    config: u64,
    /// sample_period, sample_type, read_format, flags, then the rest.
    rest: [u64; 12],
}

impl Counter {
    const CYCLES: u64 = 0;
    const INSTRUCTIONS: u64 = 1;

    fn open(config: u64) -> Option<Self> {
        let mut attr = Attr {
            kind: 0, // PERF_TYPE_HARDWARE
            size: core::mem::size_of::<Attr>() as u32,
            config,
            rest: [0; 12],
        };
        // exclude_kernel, exclude_hv: the engine's own instructions only.
        attr.rest[3] = 1 << 5 | 1 << 6;
        // SAFETY: a valid attr for this thread on any CPU, no group, no flags.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const Attr,
                0,
                -1,
                -1,
                0,
            )
        };
        (fd >= 0).then(|| Self(fd as i32))
    }

    fn read(&self) -> u64 {
        read_fd(self.0)
    }
}

fn read_fd(fd: i32) -> u64 {
    let mut value = 0u64;
    // SAFETY: reads 8 bytes into a u64 from a counter fd this test owns.
    let read = unsafe { libc::read(fd, (&raw mut value).cast(), 8) };
    assert_eq!(read, 8, "read a perf counter");
    value
}

impl Drop for Counter {
    fn drop(&mut self) {
        // SAFETY: closes the fd this counter owns.
        unsafe { libc::close(self.0) };
    }
}

thread_local! {
    /// The instruction counter step timing's profile clock reads.
    static PROFILE_FD: Cell<i32> = const { Cell::new(-1) };
}

fn profile_instructions() -> u64 {
    read_fd(PROFILE_FD.with(Cell::get))
}

struct NoKick;
impl Kick for NoKick {
    fn kick(&self, _pe: usize) {}
}

/// `b.ne` back by `back` instructions.
fn bne_back(back: i32) -> u32 {
    0x5400_0001 | ((((-back) as u32) & 0x7ffff) << 5)
}

/// A loop: `body`, then `subs x9,x9,#1; b.ne start`.
fn looped(body: &[u32]) -> Vec<u32> {
    let mut words = body.to_vec();
    words.push(0xf100_0529); // subs x9,x9,#1
    words.push(bne_back(words.len() as i32));
    words
}

struct Case {
    name: &'static str,
    words: Vec<u32>,
    setup: fn(u64, u64, &mut GuestState),
    el1: bool,
}

fn cases() -> Vec<Case> {
    let nop = 0xd503_201f;
    let mut cases = vec![
        Case {
            name: "native: add (baseline)",
            words: looped(&[0x9100_0463]),
            setup: |_, _, _| {},
            el1: false,
        },
        // BR x17 to a fixed target 2 words on (an indirect jump that always hits).
        // adr x17, +8 ; br x17 ; nop(skipped) ; add
        Case {
            name: "indirect: br x17 (same target)",
            words: looped(&[0x1000_0051, 0xd61f_0220, nop, 0x9100_0463]),
            setup: |_, _, _| {},
            el1: false,
        },
        // BLR to a leaf that returns: a call/return pair per iteration.
        Case {
            name: "call+ret: blr x22 / ret",
            words: looped(&[0xd63f_02c0]),
            setup: |_, leaf, state| state.x[22] = leaf,
            el1: false,
        },
    ];
    // EL1 (the kernel's level, as XNU's hot system exits are).
    for (name, body) in [
        ("EL1 native: add (baseline)", vec![0x9100_0463_u32]),
        ("EL1 system: msr spsel, #0", vec![0xd500_40bf]),
        (
            "EL1 system: mrs/msr S3_4_C15_C0_4 (impdef)",
            vec![0xd53c_f083, 0xd51c_f083],
        ),
        ("EL1 system: tlbi vale1is, x0", vec![0xd508_83a0]),
        ("EL1 system: tlbi vmalle1 (whole flush)", vec![0xd508_871f]),
    ] {
        cases.push(Case {
            name,
            words: looped(&body),
            setup: |code, _, state| state.x[0] = (code + 0x40_0000) >> 12,
            el1: true,
        });
    }
    match std::env::var("ROUNDTRIP_CASES") {
        Ok(keep) if !keep.is_empty() => cases
            .into_iter()
            .filter(|case| keep.split(',').any(|word| case.name.contains(word)))
            .collect(),
        _ => cases,
    }
}

/// The modes to run: both, or the one `ROUNDTRIP_MODES` names.
fn modes() -> Vec<Mode> {
    let wanted = std::env::var("ROUNDTRIP_MODES").unwrap_or_default();
    [Mode::Serial, Mode::Parallel]
        .into_iter()
        .filter(|mode| wanted.is_empty() || wanted.split(',').any(|name| name == mode.name()))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Serial,
    /// A one-PE hub: the boot's parallel run loop.
    Parallel,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Serial => "serial",
            Self::Parallel => "parallel",
        }
    }
}

/// min, median, standard deviation.
fn spread(values: &mut [f64]) -> (f64, f64, f64) {
    values.sort_by(f64::total_cmp);
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let deviation = (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n).sqrt();
    (values[0], values[values.len() / 2], deviation)
}

struct Measured {
    ticks: Vec<f64>,
    instructions: Vec<f64>,
    cycles: Vec<f64>,
    /// Engine entries (blocks less chained transfers) per iteration.
    entries: f64,
    /// Step timing's profile-clock instructions per iteration by phase, in
    /// the round with the fewest instructions in all (step timing on only).
    phases: Option<[f64; Phase::COUNT]>,
}

fn measure(
    code: &Mapping,
    data: &Mapping,
    case: &Case,
    mode: Mode,
    timing: bool,
) -> Result<Measured> {
    let mut words = case.words.clone();
    let end = code.0 + 4 * words.len() as u64;
    let leaf = end + 4;
    // end: nop ; leaf: add x3,x3,#1 ; ret
    words.extend([0xd503_201f, 0x9100_0463, 0xd65f_03c0]);
    let mut machine = machine(code, data, &words, TargetCpu::detect())?;
    if case.el1 {
        machine.host.privileged(code.0, 4 * 4096);
        machine
            .cpu
            .set_pstate(stela_engine::machine::exception::Pstate {
                sp: false,
                daif: 0,
                ..stela_engine::machine::exception::Pstate::reset(1)
            });
    }
    if mode == Mode::Parallel {
        let hub: Arc<Hub> = Hub::new(1, NoKick);
        machine
            .enter_parallel(hub)
            .map_err(|error| anyhow::anyhow!("enter parallel: {error:?}"))?;
    }
    machine.set_breakpoints(&[machine.host.lower_synchronous(), end]);
    let profile = timing
        .then(|| Counter::open(Counter::INSTRUCTIONS))
        .flatten();
    if let Some(profile) = &profile {
        PROFILE_FD.with(|fd| fd.set(profile.0));
        machine.host.profile_clock = Some(profile_instructions);
    }
    machine.set_step_timing(timing);
    let instructions = Counter::open(Counter::INSTRUCTIONS);
    let cycles = Counter::open(Counter::CYCLES);
    let count = |counter: &Option<Counter>| counter.as_ref().map_or(0, Counter::read);
    let mut measured = Measured {
        ticks: vec![],
        instructions: vec![],
        cycles: vec![],
        entries: 0.0,
        phases: None,
    };
    let mut fewest = f64::MAX;
    // Each profile-clock read is a system call: the phase split takes few
    // rounds.
    let rounds = if timing { phase_rounds() } else { rounds() };
    for round in 0..=rounds {
        let mut state = GuestState::default();
        (case.setup)(code.0, leaf, &mut state);
        state.x[9] = iterations();
        machine.cpu.state = state;
        machine.cpu.pc = code.0;
        let blocks = machine.statistics.blocks;
        let chained = machine.statistics.chained;
        let phases = machine.step_timing().map(|timing| timing.phases);
        let (i0, c0) = (count(&instructions), count(&cycles));
        let started = ticks();
        machine.run(machine.statistics.blocks + 1_000_000_000);
        let took = ticks() - started;
        let (i1, c1) = (count(&instructions), count(&cycles));
        ensure!(
            machine.cpu.pc == end,
            "{} ended at {:#x}",
            case.name,
            machine.cpu.pc
        );
        if round == 0 {
            continue;
        }
        let per = |x: u64| x as f64 / iterations() as f64;
        measured.ticks.push(per(took));
        measured.instructions.push(per(i1 - i0));
        measured.cycles.push(per(c1 - c0));
        measured.entries =
            per((machine.statistics.blocks - blocks) - (machine.statistics.chained - chained));
        if let (Some(before), Some(after)) = (phases, machine.step_timing().map(|t| t.phases))
            && per(i1 - i0) < fewest
        {
            fewest = per(i1 - i0);
            let mut split = [0.0; Phase::COUNT];
            for (phase, slot) in split.iter_mut().enumerate() {
                *slot = per(after[phase].wrapping_sub(before[phase]));
            }
            measured.phases = Some(split);
        }
    }
    if profile.is_some() {
        PROFILE_FD.with(|fd| fd.set(-1));
    }
    Ok(measured)
}

#[test]
#[ignore = "manual: opt-in"]
fn engine_round_trip_in_ticks() -> Result<()> {
    let data = Mapping::new()?;
    let code = Mapping::new()?;
    let counted = Counter::open(Counter::INSTRUCTIONS);
    eprintln!(
        "pmu: user-mode instructions and cycles {}",
        if counted.is_some() {
            "counted"
        } else {
            "unavailable (perf_event_open refused): 0"
        }
    );
    if let Some(counter) = &counted {
        // One profile-clock read's own user-mode instructions, which each
        // phase charge carries.
        PROFILE_FD.with(|fd| fd.set(counter.0));
        let mut least = u64::MAX;
        for _ in 0..1000 {
            let a = profile_instructions();
            let b = profile_instructions();
            least = least.min(b - a);
        }
        PROFILE_FD.with(|fd| fd.set(-1));
        eprintln!("pmu: one profile-clock read = {least} user instructions");
    }
    eprintln!("tsc: ticks are TSC ticks (this host's TSC runs at its nominal clock)");
    eprintln!(
        "bench case [mode] | entries/iter | ticks/iter min/med/sd | instr/iter min/med/sd | cycles/iter min/med/sd ({} rounds of {})",
        rounds(),
        iterations()
    );
    for case in cases() {
        for mode in modes() {
            match measure(&code, &data, &case, mode, false) {
                Ok(mut m) => {
                    let (t, i, c) = (
                        spread(&mut m.ticks),
                        spread(&mut m.instructions),
                        spread(&mut m.cycles),
                    );
                    eprintln!(
                        "bench {} [{}] | {:.3} | {:.1}/{:.1}/{:.1} | {:.1}/{:.1}/{:.1} | {:.1}/{:.1}/{:.1}",
                        case.name,
                        mode.name(),
                        m.entries,
                        t.0,
                        t.1,
                        t.2,
                        i.0,
                        i.1,
                        i.2,
                        c.0,
                        c.1,
                        c.2
                    );
                }
                Err(error) => {
                    eprintln!("bench {} [{}] | failed: {error:#}", case.name, mode.name())
                }
            }
        }
    }
    eprintln!(
        "phases case [mode] | instr/iter by phase with step timing on: schedule devices fetch native exit | total"
    );
    for case in cases() {
        if !case.el1 || phase_rounds() == 0 {
            continue;
        }
        for mode in modes() {
            match measure(&code, &data, &case, mode, true) {
                Ok(mut m) => {
                    let (i, _, _) = spread(&mut m.instructions);
                    let p = m.phases.unwrap_or_default();
                    eprintln!(
                        "phases {} [{}] | {:.0} {:.0} {:.0} {:.0} {:.0} | {:.0}",
                        case.name,
                        mode.name(),
                        p[Phase::Schedule as usize],
                        p[Phase::Devices as usize],
                        p[Phase::Fetch as usize],
                        p[Phase::Native as usize],
                        p[Phase::Exit as usize],
                        i
                    );
                }
                Err(error) => {
                    eprintln!("phases {} [{}] | failed: {error:#}", case.name, mode.name())
                }
            }
        }
    }
    Ok(())
}
