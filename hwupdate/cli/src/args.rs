use bwk_hwupdate::ledger::{App, RepairHint};
use clap::{Args, Parser, Subcommand, ValueEnum};

const EXIT_STATUS: &str = "\
Exit status:
  0  Success, also when there is nothing to update
  1  Error
  2  Invalid arguments
  3  The device took the update, but did not come back to tell its version";

#[derive(Debug, Parser)]
#[command(author, version, about, long_about = None, after_help = EXIT_STATUS)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum Command {
    /// List the connected devices, without sending them anything
    List,
    /// Show what a device tells about itself
    Info(Target),
    /// Compare the installed firmware with the latest release
    Check(Target),
    /// Install the latest release
    ///
    /// The device asks to confirm on its screen, except in bootloader mode or in the middle of an
    /// update, and except a Coldcard Mk2 or Mk3 before v4.1.0. Only connect one device of the
    /// vendor.
    Update {
        #[command(flatten)]
        target: Target,
        /// Install it even if it is not newer than the installed one. A Ledger refuses it
        #[arg(long)]
        force: bool,
    },
    /// Manage a Ledger
    Ledger {
        #[command(flatten)]
        target: Target,
        #[command(subcommand)]
        command: LedgerCommand,
    },
    /// Manage a BitBox02
    Bitbox {
        #[command(flatten)]
        target: Target,
        #[command(subcommand)]
        command: BitboxCommand,
    },
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum BitboxCommand {
    /// Leave the bootloader mode. A device without a valid firmware comes back to it: update it
    Reboot,
}

#[derive(Debug, PartialEq, Subcommand)]
pub enum LedgerCommand {
    /// Ask Ledger's server whether the device is genuine
    GenuineCheck,
    /// List the installed apps, the ones that can be, and the storage space
    Apps,
    /// Manage the Bitcoin app, or another one
    App {
        /// The app to manage
        #[arg(long, global = true, value_enum, default_value_t)]
        app: AppName,
        /// Same as `--app bitcoin-test`, for all the test networks
        #[arg(long, global = true, conflicts_with = "app")]
        testnet: bool,
        #[command(subcommand)]
        command: AppCommand,
    },
    /// Remove any installed app, to free some space for example
    ///
    /// What it stores on the device is erased. The coins of a coin app are not affected: their keys
    /// come from the seed, install the app again to use them.
    RemoveApp {
        /// Its name, as shown by `hwupdate ledger apps`
        name: String,
        /// Needed to remove it
        #[arg(long)]
        accept_data_loss: bool,
    },
    /// Leave the bootloader mode, where an interrupted update left the device
    ///
    /// Only connect one Ledger. The firmware may still have to be updated after.
    Repair {
        /// Only for an old Nano S that is still not repaired without this option: what it displays
        #[arg(long)]
        screen: Option<Screen>,
    },
    /// Restore the settings and the apps, after an interrupted update
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Subcommand)]
pub enum AppCommand {
    /// Install the app
    Install,
    /// Update the app
    ///
    /// It is removed then installed again. This erases what the OpenPGP and Security Key apps keep
    /// on the device.
    Update {
        /// Update it even if the app loses what it keeps on the device
        #[arg(long)]
        accept_data_loss: bool,
    },
    /// Open the app
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, ValueEnum)]
pub enum Screen {
    /// "MCU outdated" or "MCU not genuine"
    Mcu,
    /// To follow the repair or update instructions
    Instructions,
}

impl From<Screen> for RepairHint {
    fn from(screen: Screen) -> Self {
        match screen {
            Screen::Mcu => RepairHint::WrongMcu,
            Screen::Instructions => RepairHint::Instructions,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, ValueEnum)]
pub enum AppName {
    #[default]
    Bitcoin,
    /// For all the test networks
    BitcoinTest,
    /// OpenPGP smart card
    Openpgp,
    /// PGP and SSH agent
    SshAgent,
    /// FIDO2 and U2F
    SecurityKey,
}

impl From<AppName> for App {
    fn from(app: AppName) -> Self {
        match app {
            AppName::Bitcoin => App::Bitcoin,
            AppName::BitcoinTest => App::BitcoinTest,
            AppName::Openpgp => App::OpenPgp,
            AppName::SshAgent => App::SshAgent,
            AppName::SecurityKey => App::SecurityKey,
        }
    }
}

#[derive(Debug, Default, PartialEq, Args)]
pub struct Target {
    /// The device to use, as shown by `hwupdate list`. Needed if several are connected, and for a
    /// Jade
    #[arg(long, value_name = "ID", global = true)]
    pub device: Option<String>,
}

#[cfg(test)]
mod tests {
    use crate::args::{
        AppCommand, AppName, BitboxCommand, Cli, Command, LedgerCommand, Screen, Target,
    };
    use clap::{error::ErrorKind, CommandFactory, Parser};

    fn parse(line: &str) -> Result<Command, ErrorKind> {
        Cli::try_parse_from(line.split(' '))
            .map(|cli| cli.command)
            .map_err(|error| error.kind())
    }

    fn target(id: &str) -> Target {
        Target {
            device: Some(id.to_string()),
        }
    }

    #[test]
    fn test_definition() {
        Cli::command().debug_assert();
    }

    #[test]
    fn test_devices() {
        for (line, expected) in [
            ("hwupdate list", Command::List),
            ("hwupdate info", Command::Info(Target::default())),
            (
                "hwupdate info --device /dev/hidraw3",
                Command::Info(target("/dev/hidraw3")),
            ),
            ("hwupdate check", Command::Check(Target::default())),
            (
                "hwupdate update",
                Command::Update {
                    target: Target::default(),
                    force: false,
                },
            ),
            (
                "hwupdate update --force --device COM3",
                Command::Update {
                    target: target("COM3"),
                    force: true,
                },
            ),
            (
                "hwupdate check --device COM3",
                Command::Check(target("COM3")),
            ),
        ] {
            assert_eq!(parse(line), Ok(expected), "{line}");
        }
    }

    #[test]
    fn test_ledger() {
        let app = |command, testnet| LedgerCommand::App {
            app: AppName::Bitcoin,
            testnet,
            command,
        };
        let named = |command, app| LedgerCommand::App {
            app,
            testnet: false,
            command,
        };
        let remove = |accept_data_loss| LedgerCommand::RemoveApp {
            name: "Ethereum".to_string(),
            accept_data_loss,
        };
        for (line, command) in [
            ("genuine-check", LedgerCommand::GenuineCheck),
            ("apps", LedgerCommand::Apps),
            ("app install", app(AppCommand::Install, false)),
            (
                "app update",
                app(
                    AppCommand::Update {
                        accept_data_loss: false,
                    },
                    false,
                ),
            ),
            (
                "app update --accept-data-loss",
                app(
                    AppCommand::Update {
                        accept_data_loss: true,
                    },
                    false,
                ),
            ),
            ("app open", app(AppCommand::Open, false)),
            ("app install --testnet", app(AppCommand::Install, true)),
            ("app --testnet open", app(AppCommand::Open, true)),
            (
                "app install --app openpgp",
                named(AppCommand::Install, AppName::Openpgp),
            ),
            (
                "app --app ssh-agent open",
                named(AppCommand::Open, AppName::SshAgent),
            ),
            (
                "app install --app security-key",
                named(AppCommand::Install, AppName::SecurityKey),
            ),
            (
                "app install --app bitcoin-test",
                named(AppCommand::Install, AppName::BitcoinTest),
            ),
            ("remove-app Ethereum", remove(false)),
            ("remove-app Ethereum --accept-data-loss", remove(true)),
            ("repair", LedgerCommand::Repair { screen: None }),
            (
                "repair --screen mcu",
                LedgerCommand::Repair {
                    screen: Some(Screen::Mcu),
                },
            ),
            (
                "repair --screen instructions",
                LedgerCommand::Repair {
                    screen: Some(Screen::Instructions),
                },
            ),
            ("restore", LedgerCommand::Restore),
        ] {
            let parsed = parse(&format!("hwupdate ledger {line} --device COM3"));
            let target = target("COM3");
            assert_eq!(parsed, Ok(Command::Ledger { target, command }), "{line}");
        }
    }

    #[test]
    fn test_bitbox() {
        for (line, target) in [
            ("hwupdate bitbox reboot", Target::default()),
            ("hwupdate bitbox reboot --device COM3", target("COM3")),
        ] {
            let command = BitboxCommand::Reboot;
            assert_eq!(parse(line), Ok(Command::Bitbox { target, command }));
        }
    }

    #[test]
    fn test_invalid() {
        for (line, expected) in [
            ("hwupdate flash", ErrorKind::InvalidSubcommand),
            ("hwupdate list --device COM3", ErrorKind::UnknownArgument),
            ("hwupdate info --device", ErrorKind::InvalidValue),
            ("hwupdate check --force", ErrorKind::UnknownArgument),
            (
                "hwupdate ledger",
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
            ),
            ("hwupdate ledger apps --testnet", ErrorKind::UnknownArgument),
            (
                "hwupdate ledger app install --app openpgp --testnet",
                ErrorKind::ArgumentConflict,
            ),
            (
                "hwupdate ledger app install --app fido",
                ErrorKind::InvalidValue,
            ),
            (
                "hwupdate ledger remove-app",
                ErrorKind::MissingRequiredArgument,
            ),
            (
                "hwupdate ledger repair --screen black",
                ErrorKind::InvalidValue,
            ),
        ] {
            assert_eq!(parse(line), Err(expected), "{line}");
        }
    }
}
