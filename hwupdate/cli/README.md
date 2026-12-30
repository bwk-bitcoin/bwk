# bwk-hwupdate-cli

The command line tool of [bwk-hwupdate](../README.md), which tells what each device
supports. It has not been tested on hardware yet.

Building it requires `libudev-dev` and `pkg-config` on Linux.

```shell
$ cargo install --path hwupdate/cli
$ hwupdate list
bitbox02 /dev/hidraw3 (BitBox02 Bitcoin-only)
$ hwupdate check
$ hwupdate update
```

The Trezor is off by default, as it builds libusb from its C sources: add
`--features trezor` to install it.

## Commands

```
+-------------------------------------+---------------------------------------------+
| Command                             | What it does                                |
+-------------------------------------+---------------------------------------------+
| list                                | list the connected devices                  |
| info                                | show what a device tells about itself       |
| check                               | compare its firmware with the latest one    |
| update [--force]                    | install the latest firmware                 |
| ledger genuine-check                | ask Ledger's server if it is genuine        |
| ledger apps                         | list the installed apps                     |
| ledger app install [--testnet]      | install the Bitcoin, or Bitcoin Test, app   |
| ledger app update [--testnet]       | update it                                   |
| ledger app open [--testnet]         | open it                                     |
| ledger repair [--screen <SCREEN>]   | leave the bootloader mode                   |
| ledger restore                      | restore what an interrupted update left     |
| bitbox reboot                       | leave the bootloader mode                   |
+-------------------------------------+---------------------------------------------+
```

All but `list` take `--device <ID>`, with an id shown by `list`. It is only needed if
several devices are connected, and for a Jade: other devices have the same USB ids, and
opening their serial port could disturb them.

## Output

The results go to the standard output, the steps and the warnings to the standard error.
What to do on the device starts with `>>> ON THE DEVICE`.

The exit status is 0 on success, also if there is nothing to update, 1 on error, 2 if the
arguments are invalid, and 3 if the device took the update but did not come back to tell
its version.

## Data

The pairing of a BitBox02, and the settings of a Ledger during its update, are kept in a
directory that only the user can read:

- Linux: `$XDG_DATA_HOME/hwupdate`, or `~/.local/share/hwupdate`
- macOS: `~/Library/Application Support/hwupdate`
- Windows: `%LOCALAPPDATA%\hwupdate`
