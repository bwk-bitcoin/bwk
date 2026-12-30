# bwk-hwupdate

**Experimental. API will break.**

Update the OS, firmware and apps of Bitcoin signing devices, without the vendor's
software. The devices are reached through [bwk-hwi](../hwi/README.md).

A library, and [a command line tool](cli/README.md).

None of this has been tested on hardware yet.

## Devices

Each device has its cargo feature, all enabled by default except `trezor`.

```
+----------+----------+-------------------------------------------------------------+
| Device   | Feature  | Supported                                                   |
+----------+----------+-------------------------------------------------------------+
| Ledger   | ledger   | Nano S, Nano S Plus, Nano X, Stax, Flex and Nano Gen5: the  |
|          |          | firmware and some apps, see below                           |
| BitBox02 | bitbox   | BitBox02 and BitBox02 Nova, Multi and Bitcoin-only: the     |
|          |          | firmware, also from the bootloader mode                     |
| Coldcard | coldcard | Mk2, Mk3, Mk4, Mk5 and Q: the firmware, on the stable or    |
|          |          | the Edge track, whichever the device is on                  |
| Jade     | jade     | Jade, Jade v1.1, Jade Plus and Jade Core: the firmware      |
| Trezor   | trezor   | Model One, Model T, Safe 3 and Safe 5, Universal and        |
|          |          | Bitcoin-only: the firmware, see below                       |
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

The outcome is `Unverified` if a Coldcard, a Jade or a Trezor took the update, but did not
come back in time to tell its version.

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
| apps               | list the installed apps, the ones that can be, and the  |
|                    | storage space                                           |
| install_app,       | manage the Bitcoin, Bitcoin Test, OpenPGP, SSH/PGP      |
| update_app,        | Agent and Security Key (FIDO2 and U2F) apps             |
| open_app           |                                                         |
| remove_app         | remove any installed app that Ledger publishes          |
+--------------------+---------------------------------------------------------+
```

A firmware update erases the apps. The five apps above, the language and the picture of
the lock screen are restored after, but not what these apps keep on the device: see below.
The other apps have to be installed again by hand. With `UpdateOptions::data_dir`, the
backup is written to its `ledger` directory, only readable by the user on Unix, and
removed once everything is restored.

### Apps

Which apps a device can have depends on its model and its firmware: the Flex has no
SSH/PGP Agent for example. `apps` tells them.

Ledger's server updates an app by removing it, which erases what it keeps on the device. A
firmware update and `remove_app` erase it too:

```
+----------------+---------------------------------------------------------------------+
| App            | What is lost                                                        |
+----------------+---------------------------------------------------------------------+
| Bitcoin,       | its settings. The keys come from the seed                           |
| Bitcoin Test,  |                                                                     |
| SSH/PGP Agent  |                                                                     |
| OpenPGP        | the keys, the PINs and the data of the card. Only the keys          |
|                | generated in seed mode can be generated again, from the same        |
|                | recovery phrase. The imported ones cannot                           |
| Security Key   | the FIDO PIN, and the passkeys that a version before 1.6.4 saved:   |
|                | the later ones do not save any. The other accounts keep working,    |
|                | their keys come from the seed                                       |
+----------------+---------------------------------------------------------------------+
```

This comes from the sources of the apps:
[app-openpgp](https://github.com/LedgerHQ/app-openpgp#known-limitations),
[app-security-key](https://github.com/LedgerHQ/app-security-key#known-limitations) and
[app-ssh-agent](https://github.com/LedgerHQ/app-ssh-agent). `App::lost_data` tells it.
`update_app` refuses to update OpenPGP and Security Key without `accept_data_loss`, and
`update` gives a warning before the device asks to confirm. An app that is up to date is
never removed.

Nothing tells the installed version of Security Key: Ledger's server changes the app each
time it installs it. `update_app` does not update it then, remove it and install it again
instead.

An app that others need, as Ethereum for its plugins, can only be removed after them. [The
coins are not affected](https://support.ledger.com/article/4404382258961-zd) when a coin
app is removed.

The device does not tell its storage space: it is computed as Ledger Live does, from the
sizes that Ledger publishes. This was not compared with a real device. The space is not
given if a size is missing, and a sideloaded app is not counted. An app that does not fit
is refused before anything is changed.

### Several devices

Connect only one Ledger for `update` and `repair`: after a restart, it cannot be told
apart from another one of the same model.

## Trezor

All the models but the Safe 7, which is not supported yet. The edition, universal or
Bitcoin-only, never changes.

A Trezor erases its seed in some updates: over an unofficial firmware, to the other edition,
or to an older version. These are refused, even with `UpdateOptions::force`. An update that
is interrupted at the wrong moment can still erase it, so have the backup of the seed ready:

```
+-------------------+---------------------------------------------------------+
| Device            | If the update is interrupted                            |
+-------------------+---------------------------------------------------------+
| Safe 3, Safe 5    | update it again. The seed is lost if it happens while   |
|                   | the first 128 KiB are written, or at any time with a    |
|                   | bootloader older than v2.1.4                            |
| Model T           | the same, but finish with Trezor Suite                  |
| Model One         | finish with Trezor Suite. The seed is lost              |
+-------------------+---------------------------------------------------------+
```

A Trezor without a firmware, as a new one, has to be set up with Trezor Suite first: nothing
tells which edition to install. Connect only one Trezor for `update`: nothing identifies it
in bootloader mode.

The `trezor` feature builds the C sources of libusb, so it needs a C compiler.

## Permissions

On Linux, a regular user needs udev rules to open the USB devices, and access to the
serial ports for a Jade (usually the `dialout` or `uucp` group). A Trezor needs access to
`1209:53c0` and `1209:53c1`, its bootloader and its firmware.

## License

MIT, see [LICENSE-MIT](LICENSE-MIT). It is based on
[bacca](https://github.com/kloaec/bacca), MIT too, see [LICENSE-BACCA](LICENSE-BACCA).
