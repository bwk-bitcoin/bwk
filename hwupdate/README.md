# bwk-hwupdate

**Experimental. API will break.**

Update the OS, firmware and apps of Bitcoin signing devices, without the vendor's
software. The devices are reached through [bwk-hwi](../hwi/README.md).

A library, and [a command line tool](cli/README.md).

**The command line tool only lists the connected devices for now, the library updates them.**

## Devices

Each device has its cargo feature, all enabled by default.

```
+----------+----------+----------------------------------------------------+
| Device   | Feature  | Listed                                             |
+----------+----------+----------------------------------------------------+
| Ledger   | ledger   | yes, the mode is not known                         |
| BitBox02 | bitbox   | yes, in normal and bootloader mode                 |
| Coldcard | coldcard | yes, the model is not known                        |
| Jade     | jade     | as a candidate: other devices use the same USB ids |
+----------+----------+----------------------------------------------------+
```

None of this has been tested on hardware yet.

Listing only reads the USB ids. Nothing is sent to the devices, so what is not known from
these ids is left out.

```rust
for device in bwk_hwupdate::device::list()? {
    println!("{} {}", device.kind(), device.id());
}
```

## Ledger

What to install comes from the API of Ledger Live, and the device only accepts it from
Ledger's server: both have to be reachable.

```
+--------------------+---------------------------------------------------------+
| Method             | What it does                                            |
+--------------------+---------------------------------------------------------+
| info, check        | tell the installed firmware, and the latest one         |
| update             | install the latest firmware, or finish an interrupted   |
|                    | update, then restore the settings                       |
| restore_settings   | restore the backup that an interrupted update left      |
| repair             | leave the bootloader after an interrupted update        |
| check_genuine      | ask Ledger's server whether the device is genuine       |
| apps               | list the installed apps                                 |
| install_app,       | manage the Bitcoin and Bitcoin Test apps                |
| update_app,        |                                                         |
| open_app           |                                                         |
+--------------------+---------------------------------------------------------+
```

A firmware update erases the apps. The two Bitcoin apps, the language and the picture of
the lock screen are backed up before and restored after. The other apps have to be
installed again by hand. With `UpdateOptions::data_dir`, the backup is written to its
`ledger` directory, only readable by the user on Unix, and removed once everything is
restored.

Connect only one Ledger for `update` and `repair`: after a restart, it cannot be told
apart from another one of the same model.

## Permissions

On Linux, a regular user needs udev rules to open the USB devices, and access to the
serial ports for a Jade (usually the `dialout` or `uucp` group).

## License

MIT, see [LICENSE-MIT](LICENSE-MIT). It is based on
[bacca](https://github.com/kloaec/bacca), MIT too, see [LICENSE-BACCA](LICENSE-BACCA).
