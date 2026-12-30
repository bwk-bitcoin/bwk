use bwk_hwupdate::{
    device::{self, Device},
    error::Error,
    update::Mode,
};
use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List the connected devices
    List,
}

fn main() -> ExitCode {
    let result = match Args::parse().command {
        Command::List => list(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn list() -> Result<(), Error> {
    let devices = device::list()?;
    if devices.is_empty() {
        eprintln!("No device found.");
    }
    for device in &devices {
        println!("{}", describe(device));
    }
    Ok(())
}

fn describe(device: &Device) -> String {
    let mut line = format!("{} {}", device.kind(), device.id());
    if let Some(model) = device.model() {
        line.push_str(&format!(" ({model})"));
    }
    if device.mode() == Some(Mode::Bootloader) {
        line.push_str(", in bootloader mode");
    }
    if device.is_candidate() {
        line.push_str(", maybe: other devices use the same USB ids");
    }
    line
}
