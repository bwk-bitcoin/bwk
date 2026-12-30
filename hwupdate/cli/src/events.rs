//! What to tell the user about each step.

use crate::output::known;
use bwk_hwupdate::update::{Confirmation, Event, Stage};
use std::io::{self, IsTerminal, Write};

/// Writes one line per event, but for the progress.
///
/// On a terminal the line of the progress is rewritten. Elsewhere there is only one per stage.
pub struct Printer<W: Write> {
    output: W,
    is_terminal: bool,
    /// What the last line shows, in percent.
    progress: Option<(Stage, u64)>,
}

impl Printer<io::Stderr> {
    /// The standard output is only for the results.
    pub fn stderr() -> Self {
        let output = io::stderr();
        let is_terminal = output.is_terminal();
        Self::new(output, is_terminal)
    }
}

impl<W: Write> Printer<W> {
    fn new(output: W, is_terminal: bool) -> Self {
        Self {
            output,
            is_terminal,
            progress: None,
        }
    }

    pub fn print(&mut self, event: &Event) {
        if let Event::Progress { stage, done, total } = event {
            let percent = (done * 100).checked_div(*total).unwrap_or(100);
            self.print_progress(*stage, percent);
            return;
        }
        self.end_progress();
        if let Some(line) = describe_event(event) {
            self.write(&format!("{line}\n"));
        }
    }

    fn print_progress(&mut self, stage: Stage, percent: u64) {
        if self.progress == Some((stage, percent)) {
            return;
        }
        let same_stage = self.progress.is_some_and(|(last, _)| last == stage);
        if !same_stage {
            self.end_progress();
        }
        let name = describe_stage(stage);
        if self.is_terminal {
            self.write(&format!("\r{name}: {percent:>3}%"));
        } else if !same_stage {
            self.write(&format!("{name}\n"));
        }
        self.progress = Some((stage, percent));
    }

    fn end_progress(&mut self) {
        if self.progress.take().is_some() && self.is_terminal {
            self.write("\n");
        }
    }

    /// An update has to go on even if nobody can read it, once the terminal is closed for example.
    fn write(&mut self, text: &str) {
        let _ = self
            .output
            .write_all(text.as_bytes())
            .and_then(|()| self.output.flush());
    }
}

/// So that an error starts on its own line.
impl<W: Write> Drop for Printer<W> {
    fn drop(&mut self) {
        self.end_progress();
    }
}

/// `None` if there is nothing to tell: [`Printer::print`] shows the progress, and the result of
/// the command comes after the last event.
fn describe_event(event: &Event) -> Option<String> {
    let line = match event {
        Event::FetchingReleases => "Looking for the latest version".to_string(),
        Event::Updating {
            model,
            installed,
            latest,
        } => format!(
            "Updating the {model}: installed {}, latest {latest}",
            known(installed.as_deref())
        ),
        Event::Downloading {
            version,
            intermediate,
        } => format!("Downloading {version}{}", describe_step(*intermediate)),
        Event::Unlock => on_device("unlock it with your PIN or password"),
        Event::Confirm { reason, compare } => describe_confirmation(*reason, compare.as_deref()),
        Event::Installing {
            version,
            intermediate,
            hash,
        } => describe_installation(version, *intermediate, hash.as_deref()),
        Event::WaitingForReboot => {
            "Waiting for the device to restart, keep it connected".to_string()
        }
        Event::Warning(warning) => format!("Warning: {warning}"),
        Event::Progress { .. } | Event::Done => return None,
    };
    Some(line)
}

fn on_device(action: &str) -> String {
    format!(">>> ON THE DEVICE: {action}")
}

fn describe_confirmation(reason: Confirmation, compare: Option<&str>) -> String {
    let action = match reason {
        Confirmation::Pairing => "confirm the pairing with this computer",
        Confirmation::VendorAccess => "allow the server of its vendor to manage it",
        Confirmation::Update => "confirm the update",
        Confirmation::BackupSettings => "allow the backup of its settings",
        Confirmation::RestoreSettings => "allow its settings to be restored",
        Confirmation::OpenApp => "confirm to open the app",
    };
    match compare {
        // The BitBox02 displays its code on two lines.
        Some(compare) => on_device(&format!(
            "{action}, only if it displays {}",
            compare.replace('\n', " ")
        )),
        None => on_device(action),
    }
}

fn describe_installation(version: &str, intermediate: bool, hash: Option<&str>) -> String {
    let mut line = format!(
        "Installing {version}{}, keep the device connected",
        describe_step(intermediate)
    );
    if let Some(hash) = hash {
        line.push_str(&format!(
            ". If the device displays a hash, it has to be {hash}"
        ));
    }
    line
}

fn describe_step(intermediate: bool) -> &'static str {
    if intermediate {
        " (needed before the latest version)"
    } else {
        ""
    }
}

fn describe_stage(stage: Stage) -> &'static str {
    match stage {
        Stage::BackingUpSettings => "Backing up the settings",
        Stage::Erasing => "Erasing the previous firmware",
        Stage::Firmware => "Sending the firmware",
        Stage::Bootloader => "Sending the bootloader",
        Stage::Mcu => "Sending the firmware of the secondary chip",
        Stage::Verifying => "Verifying the firmware",
        Stage::RestoringSettings => "Restoring the settings",
        Stage::RemovingApp => "Removing the app",
        Stage::InstallingApp => "Installing the app",
    }
}

#[cfg(test)]
mod tests {
    use crate::events::{describe_event, Printer};
    use bwk_hwupdate::update::{Confirmation, Event, Stage};
    use std::io::{self, Write};

    fn progress(stage: Stage, done: u64) -> Event {
        Event::Progress {
            stage,
            done,
            total: 200,
        }
    }

    fn print(is_terminal: bool, events: &[Event]) -> String {
        let mut output = Vec::new();
        let mut printer = Printer::new(&mut output, is_terminal);
        for event in events {
            printer.print(event);
        }
        drop(printer);
        String::from_utf8(output).unwrap()
    }

    /// Those of a BitBox02 that was never paired.
    fn update() -> Vec<Event> {
        let version = "9.30.0".to_string();
        vec![
            Event::FetchingReleases,
            Event::Updating {
                model: "BitBox02 Multi".to_string(),
                installed: Some("9.28.0".to_string()),
                latest: version.clone(),
            },
            Event::Downloading {
                version: version.clone(),
                intermediate: false,
            },
            Event::Unlock,
            Event::Confirm {
                reason: Confirmation::Pairing,
                compare: Some("ABCDE FGHIJ\nKLMNO PQRST".to_string()),
            },
            Event::Confirm {
                reason: Confirmation::Update,
                compare: None,
            },
            Event::WaitingForReboot,
            Event::Installing {
                version,
                intermediate: false,
                hash: Some("0123abcd".to_string()),
            },
            progress(Stage::Erasing, 0),
            progress(Stage::Erasing, 200),
            progress(Stage::Firmware, 0),
            progress(Stage::Firmware, 1),
            progress(Stage::Firmware, 100),
            progress(Stage::Firmware, 200),
            Event::Warning("something".to_string()),
            Event::Done,
        ]
    }

    const STEPS: &str = "\
Looking for the latest version
Updating the BitBox02 Multi: installed 9.28.0, latest 9.30.0
Downloading 9.30.0
>>> ON THE DEVICE: unlock it with your PIN or password
>>> ON THE DEVICE: confirm the pairing with this computer, only if it displays ABCDE FGHIJ KLMNO PQRST
>>> ON THE DEVICE: confirm the update
Waiting for the device to restart, keep it connected
Installing 9.30.0, keep the device connected. If the device displays a hash, it has to be 0123abcd
";

    #[test]
    fn test_print_on_a_terminal() {
        assert_eq!(
            print(true, &update()),
            format!(
                "{STEPS}\
                 \rErasing the previous firmware:   0%\
                 \rErasing the previous firmware: 100%\n\
                 \rSending the firmware:   0%\
                 \rSending the firmware:  50%\
                 \rSending the firmware: 100%\n\
                 Warning: something\n"
            )
        );
    }

    #[test]
    fn test_print_elsewhere() {
        assert_eq!(
            print(false, &update()),
            format!(
                "{STEPS}Erasing the previous firmware\nSending the firmware\nWarning: something\n"
            )
        );
    }

    #[test]
    fn test_interrupted_progress() {
        for events in [
            &[progress(Stage::Mcu, 20)][..],
            &[progress(Stage::Mcu, 20), Event::Done],
        ] {
            assert_eq!(
                print(true, events),
                "\rSending the firmware of the secondary chip:  10%\n"
            );
        }
        let no_total = Event::Progress {
            stage: Stage::Verifying,
            done: 0,
            total: 0,
        };
        assert_eq!(print(true, &[no_total]), "\rVerifying the firmware: 100%\n");
    }

    #[test]
    fn test_closed_output() {
        struct Closed;

        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        let mut printer = Printer::new(Closed, true);
        for event in update() {
            printer.print(&event);
        }
    }

    #[test]
    fn test_confirmations() {
        for (reason, expected) in [
            (
                Confirmation::Pairing,
                "confirm the pairing with this computer",
            ),
            (
                Confirmation::VendorAccess,
                "allow the server of its vendor to manage it",
            ),
            (Confirmation::Update, "confirm the update"),
            (
                Confirmation::BackupSettings,
                "allow the backup of its settings",
            ),
            (
                Confirmation::RestoreSettings,
                "allow its settings to be restored",
            ),
            (Confirmation::OpenApp, "confirm to open the app"),
        ] {
            for (compare, suffix) in [(None, ""), (Some("5.6.3"), ", only if it displays 5.6.3")] {
                let event = Event::Confirm {
                    reason,
                    compare: compare.map(str::to_string),
                };
                assert_eq!(
                    describe_event(&event).unwrap(),
                    format!(">>> ON THE DEVICE: {expected}{suffix}")
                );
            }
        }
    }

    #[test]
    fn test_intermediate_version() {
        let version = "9.17.1".to_string();
        let downloading = Event::Downloading {
            version: version.clone(),
            intermediate: true,
        };
        assert_eq!(
            describe_event(&downloading).unwrap(),
            "Downloading 9.17.1 (needed before the latest version)"
        );
        let installing = Event::Installing {
            version,
            intermediate: true,
            hash: None,
        };
        assert_eq!(
            describe_event(&installing).unwrap(),
            "Installing 9.17.1 (needed before the latest version), keep the device connected"
        );
    }

    #[test]
    fn test_unknown_installed_version() {
        let event = Event::Updating {
            model: "BitBox02 Multi".to_string(),
            installed: None,
            latest: "9.30.0".to_string(),
        };
        assert_eq!(
            describe_event(&event).unwrap(),
            "Updating the BitBox02 Multi: installed unknown, latest 9.30.0"
        );
    }
}
