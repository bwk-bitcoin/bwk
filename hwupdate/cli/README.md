# bwk-hwupdate-cli

The command line tool of [bwk-hwupdate](../README.md).

Building it requires `libudev-dev` and `pkg-config` on Linux.

```shell
$ cargo install --path hwupdate/cli
$ hwupdate list
bitbox02 /dev/hidraw3 (BitBox02 Bitcoin-only), in bootloader mode
```

`list` is the only command for now.
