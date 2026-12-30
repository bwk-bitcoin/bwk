# bwk-hwupdate

**Experimental. API will break.**

Update the OS, firmware and apps of Bitcoin signing devices, without the vendor's
software. The devices are reached through [bwk-hwi](../hwi/README.md).

A library, and [a command line tool](cli/README.md).

**Today it only lists the connected devices, it does not update them yet.**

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

## Permissions

On Linux, a regular user needs udev rules to open the USB devices, and access to the
serial ports for a Jade (usually the `dialout` or `uucp` group).

## License

MIT, see [LICENSE-MIT](LICENSE-MIT). It is based on
[bacca](https://github.com/kloaec/bacca), MIT too, see [LICENSE-BACCA](LICENSE-BACCA).
