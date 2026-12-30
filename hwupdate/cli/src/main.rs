use crate::{
    args::{Cli, Command, Target},
    data_dir::data_dir,
    error::CliError,
    events::Printer,
    output::{describe, describe_check, describe_info, describe_outcome},
    select::select,
};
use bwk_hwupdate::{
    device::{self, Device},
    update::{Outcome, UpdateOptions},
};
use clap::Parser;
use std::process::ExitCode;

mod args;
mod bitbox;
mod data_dir;
mod error;
mod events;
mod ledger;
mod output;
mod select;

/// Neither a success nor a failure: see [`Outcome::Unverified`].
const UNVERIFIED: u8 = 3;

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(status) => status,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<ExitCode, CliError> {
    match command {
        Command::List => list()?,
        Command::Info(target) => println!("{}", describe_info(&find(&target)?.info()?)),
        Command::Check(target) => println!("{}", describe_check(&find(&target)?.check()?)),
        Command::Update { target, force } => {
            return Ok(report(&update(&target, force)?));
        }
        Command::Ledger { target, command } => return ledger::run(&target, command),
        Command::Bitbox { target, command } => bitbox::run(&target, command)?,
    }
    Ok(ExitCode::SUCCESS)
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

fn update(target: &Target, force: bool) -> Result<Outcome, CliError> {
    let options = UpdateOptions {
        force,
        data_dir: Some(data_dir()?),
    };
    let device = find(target)?;
    let mut printer = Printer::stderr();
    Ok(device.update(&options, |event| printer.print(&event))?)
}

fn report(outcome: &Outcome) -> ExitCode {
    let line = describe_outcome(outcome);
    match outcome {
        Outcome::AlreadyUpToDate { .. } | Outcome::Updated { .. } => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Outcome::Unverified { .. } => {
            eprintln!("Warning: {line}");
            ExitCode::from(UNVERIFIED)
        }
    }
}

fn find(target: &Target) -> Result<Device, CliError> {
    select(device::list()?, target.device.as_deref(), "device")
}
