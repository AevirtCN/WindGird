#![no_std]
#![no_main]
use uefi::prelude::*;
use uefi::println;
#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();
    println!("=== EfiTarget reached: chainload OK ===");
    boot::stall(core::time::Duration::from_secs(2));
    Status::SUCCESS
}
