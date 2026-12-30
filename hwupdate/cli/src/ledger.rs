use crate::{
    args::{AppCommand, LedgerCommand, Target},
    data_dir::data_dir,
    error::CliError,
    events::Printer,
    output::{describe_apps, describe_info},
    report,
    select::select_vendor,
};
use bwk_hwupdate::{
    device::{self, Device},
    ledger::{App, Ledger},
    update::Event,
};
use std::process::ExitCode;

pub fn run(target: &Target, command: LedgerCommand) -> Result<ExitCode, CliError> {
    if let LedgerCommand::RemoveApp {
        name,
        accept_data_loss: false,
    } = command
    {
        let lost = App::named(&name).and_then(|app| app.lost_data());
        let lost = lost.unwrap_or("what it stores on the device");
        return Err(CliError::RemovalNotAccepted { app: name, lost });
    }
    let id = target.device.as_deref();
    let ledger = select_vendor(device::list()?, id, "Ledger", |device| match device {
        Device::Ledger(ledger) => Some(ledger.clone()),
        _ => None,
    })?;
    let mut printer = Printer::stderr();
    let on_event = |event: Event| printer.print(&event);
    match command {
        LedgerCommand::GenuineCheck => {
            ledger.check_genuine(on_event)?;
            println!("This Ledger is genuine.");
        }
        LedgerCommand::Apps => {
            println!("{}", describe_apps(&ledger.apps(on_event)?));
        }
        LedgerCommand::App {
            app,
            testnet,
            command,
        } => {
            let app = if testnet {
                App::BitcoinTest
            } else {
                app.into()
            };
            return run_app(&ledger, app, command, on_event);
        }
        LedgerCommand::RemoveApp { name, .. } => {
            ledger.remove_app(&name, on_event)?;
            println!("The {name} app is removed.");
        }
        LedgerCommand::Repair { screen } => {
            let info = ledger.repair(screen.map(Into::into), on_event)?;
            println!("The Ledger is repaired. `hwupdate check` tells if it has to be updated.");
            println!("{}", describe_info(&info));
        }
        LedgerCommand::Restore => {
            ledger.restore_settings(&data_dir()?, on_event)?;
            println!("The settings are restored.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_app(
    ledger: &Ledger,
    app: App,
    command: AppCommand,
    on_event: impl FnMut(Event),
) -> Result<ExitCode, CliError> {
    match command {
        AppCommand::Install => {
            ledger.install_app(app, on_event)?;
            println!("The {} app is installed.", app.name());
        }
        AppCommand::Update { accept_data_loss } => {
            return Ok(report(&ledger.update_app(
                app,
                accept_data_loss,
                on_event,
            )?));
        }
        AppCommand::Open => {
            ledger.open_app(app, on_event)?;
            println!("The {} app is open.", app.name());
        }
    }
    Ok(ExitCode::SUCCESS)
}
