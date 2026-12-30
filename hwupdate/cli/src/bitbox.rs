use crate::{
    args::{BitboxCommand, Target},
    error::CliError,
    select::select_vendor,
};
use bwk_hwupdate::device::{self, Device};

pub fn run(target: &Target, command: BitboxCommand) -> Result<(), CliError> {
    let id = target.device.as_deref();
    let bitbox = select_vendor(device::list()?, id, "BitBox02", |device| match device {
        Device::Bitbox(bitbox) => Some(bitbox.clone()),
        _ => None,
    })?;
    match command {
        BitboxCommand::Reboot => {
            bitbox.reboot()?;
            println!("The BitBox02 restarts.");
        }
    }
    Ok(())
}
