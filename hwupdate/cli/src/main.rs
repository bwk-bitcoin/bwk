use crate::{
    args::{Cli, Command, Target},
    error::CliError,
    output::{describe, describe_check, describe_info},
    select::select,
};
use bwk_hwupdate::device::{self, Device};
use clap::Parser;
use std::process::ExitCode;

mod args;
mod error;
mod output;
mod select;

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), CliError> {
    match command {
        Command::List => list()?,
        Command::Info(target) => println!("{}", describe_info(&find(&target)?.info()?)),
        Command::Check(target) => println!("{}", describe_check(&find(&target)?.check()?)),
    }
    Ok(())
}

fn list() -> Result<(), CliError> {
    let devices = device::list()?;
    if devices.is_empty() {
        eprintln!("No device found.");
    }
    for device in &devices {
        println!("{}", describe(device));
    }
    Ok(())
}

fn find(target: &Target) -> Result<Device, CliError> {
    select(device::list()?, target.device.as_deref(), "device")
}
