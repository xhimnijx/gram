#![no_main]
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    let wire: Vec<u8> = env::read();
    let statement = gram_phase1_relation::evaluate(&wire).expect("Gram Phase 1 relation rejected witness");
    env::commit_slice(&statement);
}
