# bwk-hwupdate

**Experimental. API will break.**

Update the OS, firmware and apps of Bitcoin signing devices, without the vendor's
software. The devices are reached through [bwk-hwi](../hwi/README.md).

A library, and [a command line tool](cli/README.md).

None of this has been tested on hardware yet.

## Devices

Each device has its cargo feature, all enabled by default.

```
+----------+----------+-------------------------------------------------------------+
| Device   | Feature  | Supported                                                   |
+----------+----------+-------------------------------------------------------------+
| Ledger   | ledger   | Nano S, Nano S Plus, Nano X, Stax, Flex and Nano Gen5: the  |
|          |          | firmware and the Bitcoin apps, see below                    |
| BitBox02 | bitbox   | BitBox02 and BitBox02 Nova, Multi and Bitcoin-only: the     |
|          |          | firmware, also from the bootloader mode                     |
| Coldcard | coldcard | Mk2, Mk3, Mk4, Mk5 and Q: the firmware, on the stable or    |
|          |          | the Edge track, whichever the device is on                  |
| Jade     | jade     | Jade, Jade v1.1, Jade Plus and Jade Core: the firmware      |
+----------+----------+-------------------------------------------------------------+
```

```rust
for device in bwk_hwupdate::device::list()? {
    println!("{} {}", device.kind(), device.id());
    // Opening the port of a candidate can disturb something else than a Jade.
    if !device.is_candidate() {
        println!("{:?}", device.check()?);
    }
}
```

`list` only reads the USB ids, and sends nothing to the devices. A Jade is only listed as
a candidate, because other devices have the same ids. `info`, `check` and `update` open
the device.

`update` reports its steps as events, the last one being `Done` if it succeeds. The user
confirms the update on the device, except:

- in bootloader mode, or in the middle of an update that was interrupted,
- on a Coldcard Mk2 or Mk3 with a firmware before v4.1.0.

The outcome is `Unverified` if a Coldcard or a Jade took the update, but did not come back
in time to tell its version.

Most devices cannot be told apart once restarted: only connect the one to update.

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
