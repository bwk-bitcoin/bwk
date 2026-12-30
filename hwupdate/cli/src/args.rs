use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(author, version, about, long_about = None)]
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
    use crate::args::{Cli, Command, Target};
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
                "hwupdate check --device COM3",
                Command::Check(target("COM3")),
            ),
        ] {
            assert_eq!(parse(line), Ok(expected), "{line}");
        }
    }

    #[test]
    fn test_invalid() {
        for (line, expected) in [
            ("hwupdate flash", ErrorKind::InvalidSubcommand),
            ("hwupdate list --device COM3", ErrorKind::UnknownArgument),
            ("hwupdate info --device", ErrorKind::InvalidValue),
        ] {
            assert_eq!(parse(line), Err(expected), "{line}");
        }
    }
}
