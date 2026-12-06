//! The engine round trip's quick paths: a full step's schedule that finds
//! nothing to do answers without its pass.
#![cfg(all(
    feature = "test-support",
    feature = "std",
    target_arch = "x86_64",
    target_os = "linux"
))]
use anyhow::{Result, ensure};
use std::sync::Arc;
use stela_compiler::{GuestState, TargetCpu};
use stela_engine::machine::{
    Machine, NoDevices,
    engine::{Hub, Kick},
    exception::Pstate,
};
#[path = "support/store_host.rs"]
#[allow(dead_code, reason = "these tests use only part of the host")]
mod store_host;
use store_host::{Mapping, NativeHost, machine};

const ITERATIONS: u64 = 2000;
const MSR_SPSEL_0: u32 = 0xd500_40bf;

struct NoKick;
impl Kick for NoKick {
    fn kick(&self, _pe: usize) {}
}

/// `b.ne` back by `back` instructions.
fn bne_back(back: i32) -> u32 {
    0x5400_0001 | ((((-back) as u32) & 0x7ffff) << 5)
}

/// Run `body` then `subs x9,x9,#1; b.ne` [`ITERATIONS`] times at EL1,
/// on a one-PE parallel hub when `parallel`: every iteration's `body`
/// exits to the engine and a full step fetches the next block.
fn run_at_el1(body: u32, parallel: bool) -> Result<Machine<NativeHost, NoDevices>> {
    let (code, data) = (Mapping::new()?, Mapping::new()?);
    let words = [body, 0xf100_0529, bne_back(2), 0xd503_201f];
    let end = code.0 + 12;
    let mut machine = machine(&code, &data, &words, TargetCpu::detect())?;
    machine.host.privileged(code.0, 4 * 4096);
    machine.cpu.set_pstate(Pstate {
        sp: false,
        daif: 0,
        ..Pstate::reset(1)
    });
    if parallel {
        let hub: Arc<Hub> = Hub::new(1, NoKick);
        machine
            .enter_parallel(hub)
            .map_err(|error| anyhow::anyhow!("enter parallel: {error:?}"))?;
    }
    machine.set_breakpoints(&[machine.host.lower_synchronous(), end]);
    let mut state = GuestState::default();
    state.x[9] = ITERATIONS;
    machine.cpu.state = state;
    machine.cpu.pc = code.0;
    machine.run(0);
    ensure!(machine.cpu.pc == end, "ended at {:#x}", machine.cpu.pc);
    ensure!(machine.cpu.state.x[9] == 0, "x9 {}", machine.cpu.state.x[9]);
    Ok(machine)
}

/// A parallel PE whose every round trip is a System exit keeps its slice:
/// each full step's schedule answers at once, and the pass that ends a
/// slice or waits runs only for its first slice.
#[test]
fn a_parallel_pe_s_system_exits_keep_its_slice_without_a_schedule_pass() -> Result<()> {
    let machine = run_at_el1(MSR_SPSEL_0, true)?;
    let statistics = &machine.statistics;
    // One exit to the engine per iteration, each followed by a full step.
    ensure!(
        statistics.exit_kinds.iter().sum::<u64>() >= ITERATIONS,
        "{statistics:?}"
    );
    ensure!(statistics.schedule_passes <= 2, "{statistics:?}");
    Ok(())
}

/// The same round trips fit a host thread of [`SMALL_STACK`] bytes: the
/// quick answers set up no pass's frame. The schedule's pass and the
/// mail's reading take about 180 KiB each with what they inline; every
/// full step's schedule set both up, the mail's inside the schedule's,
/// and probed them a page at a time. One pass's frame alone, which a
/// run's first schedule takes, fits.
#[test]
fn a_parallel_pe_s_round_trips_fit_a_small_stack() -> Result<()> {
    std::thread::Builder::new()
        .stack_size(SMALL_STACK)
        .spawn(|| run_at_el1(MSR_SPSEL_0, true).map(|_| ()))?
        .join()
        .map_err(|_| anyhow::anyhow!("the round trips panicked"))?
}

/// The stack [`a_parallel_pe_s_round_trips_fit_a_small_stack`] runs on.
/// Measured on the test's release build: the round trips needed 340 KiB
/// with the quick answers (320 overflowed) and more than 640 KiB without
/// them (1 MiB passed).
const SMALL_STACK: usize = 480 << 10;
