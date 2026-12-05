//! Offline measurement (research, 2026-12-06): what one engine round trip
//! costs in the real engine on this host, against chained and native
//! transfers. Each program is a loop of 200k iterations whose body has one
//! instruction or transfer under test; ticks per iteration minus the
//! native ALU loop's is the cost of the thing under test, and the exit
//! counters say whether it went through the engine. Warm caches, one PE,
//! no profiling, no devices: a floor for the boot's round trip, not the
//! boot's own number.
//! Run: `cargo test -p stela-engine --features test-support --release --test roundtrip_bench -- --ignored --nocapture`
#![cfg(all(
    feature = "test-support",
    feature = "std",
    target_arch = "x86_64",
    target_os = "linux"
))]
use anyhow::{Result, ensure};
use stela_compiler::{GuestState, TargetCpu};
#[path = "support/store_host.rs"]
#[allow(dead_code, reason = "the benchmark uses only part of the host")]
mod store_host;
use store_host::{Mapping, machine};

const ITERATIONS: u64 = 200_000;

fn ticks() -> u64 {
    // SAFETY: RDTSC has no preconditions on x86-64.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// `b.ne` back by `back` instructions.
fn bne_back(back: i32) -> u32 {
    0x5400_0001 | ((((-back) as u32) & 0x7ffff) << 5)
}
/// `b` forward by `ahead` instructions.
fn b_ahead(ahead: i32) -> u32 {
    0x1400_0000 | ((ahead as u32) & 0x03ff_ffff)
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
        Case { name: "native: add (baseline)", words: looped(&[0x9100_0463]), setup: |_, _, _| {}, el1: false },
        Case { name: "native: 4x add", words: looped(&[0x9100_0463; 4]), setup: |_, _, _| {}, el1: false },
        // Direct branch to the next instruction: a block boundary each time.
        Case { name: "chained: b +1 (block boundary)", words: looped(&[b_ahead(1), 0x9100_0463]), setup: |_, _, _| {}, el1: false },
        // 8 block boundaries per iteration.
        Case {
            name: "chained: 8x b +1",
            words: looped(&[
                b_ahead(1), b_ahead(1), b_ahead(1), b_ahead(1),
                b_ahead(1), b_ahead(1), b_ahead(1), b_ahead(1),
            ]),
            setup: |_, _, _| {},
            el1: false,
        },
    ];
    // BR x17 to a fixed target 2 words on (an indirect jump that always hits).
    // adr x17, +8 ; br x17 ; nop(skipped) ; add
    cases.push(Case {
        name: "indirect: br x17 (same target)",
        words: looped(&[0x1000_0051, 0xd61f_0220, nop, 0x9100_0463]),
        setup: |_, _, _| {},
        el1: false,
    });
    // BLR to a leaf that returns: a call/return pair per iteration.
    // The leaf sits after the loop (placed by the harness: x22 = its address).
    cases.push(Case {
        name: "call+ret: blr x22 / ret",
        words: looped(&[0xd63f_02c0]),
        setup: |_, leaf, state| state.x[22] = leaf,
        el1: false,
    });
    // System instructions: which exit to the engine shows in the counters.
    for (name, word) in [
        ("system: isb", 0xd503_3fdf_u32),
        ("system: dsb sy", 0xd503_3f9f),
        ("system: mrs x0, cntvct_el0", 0xd53b_e040),
        ("system: mrs x0, fpcr", 0xd53b_4400),
        ("system: msr fpcr, xzr", 0xd51b_441f),
        ("system: msr tpidr_el0, x3", 0xd51b_d043),
        ("system: yield", 0xd503_203f),
        ("system: sevl; wfe", 0),
        ("system: ic ivau, x0 (code page)", 0xd50b_7520),
    ] {
        let words = if word == 0 { looped(&[0xd503_20bf, 0xd503_205f]) } else { looped(&[word]) };
        cases.push(Case { name, words, setup: |code, _, state| state.x[0] = code, el1: false });
    }
    // EL1 (the kernel's level, as XNU's hot system exits are).
    for (name, body) in [
        ("EL1 native: add (baseline)", vec![0x9100_0463_u32]),
        ("EL1 system: dsb ish", vec![0xd503_3b9f]),
        ("EL1 system: msr spsel, #0", vec![0xd500_40bf]),
        ("EL1 system: mrs/msr S3_4_C15_C0_4 (impdef)", vec![0xd53c_f083, 0xd51c_f083]),
        ("EL1 system: at s1e1r, x0", vec![0xd508_7800]),
        ("EL1 system: tlbi vale1is, x0", vec![0xd508_83a0]),
        ("EL1 system: tlbi vae1, x0", vec![0xd508_8720]),
        ("EL1 system: tlbi vmalle1 (whole flush)", vec![0xd508_871f]),
        ("EL1 system: tlbi vmalle1is (whole flush, broadcast)", vec![0xd508_831f]),
        ("EL1 system: wfe after sevl", vec![0xd503_20bf, 0xd503_205f]),
    ] {
        cases.push(Case {
            name,
            words: looped(&body),
            setup: |code, _, state| state.x[0] = (code + 0x40_0000) >> 12,
            el1: true,
        });
    }
    cases
}

/// (ticks per iteration, exits per iteration, blocks per iteration, chained per iteration),
/// the fastest of five timed runs after one that compiles.
fn measure(code: &Mapping, data: &Mapping, case: &Case, timing: bool) -> Result<(f64, f64, f64, f64)> {
    let mut words = case.words.clone();
    let end = code.0 + 4 * words.len() as u64;
    let leaf = end + 4;
    // end: nop ; leaf: add x3,x3,#1 ; ret
    words.extend([0xd503_201f, 0x9100_0463, 0xd65f_03c0]);
    let mut machine = machine(code, data, &words, TargetCpu::detect())?;
    if case.el1 {
        machine.host.privileged(code.0, 4 * 4096);
        machine.cpu.set_pstate(stela_engine::machine::exception::Pstate {
            sp: false,
            daif: 0,
            ..stela_engine::machine::exception::Pstate::reset(1)
        });
    }
    machine.set_breakpoints(&[machine.host.lower_synchronous(), end]);
    machine.set_step_timing(timing);
    let mut best = (f64::MAX, 0.0, 0.0, 0.0);
    for round in 0..6 {
        let mut state = GuestState::default();
        (case.setup)(code.0, leaf, &mut state);
        state.x[9] = ITERATIONS;
        machine.cpu.state = state;
        machine.cpu.pc = code.0;
        let exits: u64 = machine.statistics.exit_kinds.iter().sum();
        let blocks = machine.statistics.blocks;
        let chained = machine.statistics.chained;
        let started = ticks();
        machine.run(machine.statistics.blocks + 1_000_000_000);
        let took = ticks() - started;
        ensure!(machine.cpu.pc == end, "{} ended at {:#x}", case.name, machine.cpu.pc);
        let per = |x: u64| x as f64 / ITERATIONS as f64;
        let exits = per(machine.statistics.exit_kinds.iter().sum::<u64>() - exits);
        if round > 0 && per(took) < best.0 {
            let _ = exits;
            best = (
                per(took),
                per((machine.statistics.blocks - blocks) - (machine.statistics.chained - chained)),
                per(machine.statistics.blocks - blocks),
                per(machine.statistics.chained - chained),
            );
        }
    }
    Ok(best)
}

#[test]
#[ignore = "manual: opt-in"]
fn engine_round_trip_in_ticks() -> Result<()> {
    let data = Mapping::new()?;
    let code = Mapping::new()?;
    eprintln!("tsc: ticks are TSC ticks (this host's TSC runs at its nominal clock)");
    eprintln!("bench case | ticks/iter | engine entries/iter (blocks-chained) | blocks/iter | chained/iter");
    for timing in [false, true] {
        for case in cases() {
            if timing && !case.el1 {
                continue;
            }
            let label = if timing { " [step timing on, as --profile]" } else { "" };
            match measure(&code, &data, &case, timing) {
                Ok((t, e, b, c)) => eprintln!("bench {}{label} | {t:.1} | {e:.3} | {b:.3} | {c:.3}", case.name),
                Err(error) => eprintln!("bench {}{label} | failed: {error:#}", case.name),
            }
        }
    }
    Ok(())
}
