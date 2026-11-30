# bwk-deflate

Raw deflate streams (RFC 1951), with neither a zlib header nor a checksum.

Both the compressor and the inflater are the crate's own, with no dependency:

- the compressor writes for a decoder that keeps a window of 1024 bytes
  (zlib's `wbits=10`), and like zlib never reaches back more than 762 bytes.
  Its tests hold its streams to the length of zlib's own at that window;
- the inflater reads any raw deflate stream, and stops at the most bytes its
  caller allows. A stream that ends early, or that bytes follow, is an error.

## Fuzzing

The fuzz targets live in [`fuzz/`](fuzz), each run from `deflate/` with
`just fuzz <target> <seconds>`, or all of them with `just fuzz-all <seconds>`
(cargo-fuzz):

- `inflate` feeds arbitrary bytes to the inflater, which must never panic;
- `roundtrip` compresses arbitrary bytes, and the inflater and miniz_oxide must both
  give them back; it also compresses them with miniz_oxide, at a level taken from the
  first byte, and the inflater must give them back;
- `inflate_miniz` inflates arbitrary bytes with both the inflater and miniz_oxide,
  which must give the same bytes or both refuse them. Bytes after the last block,
  which miniz leaves to its caller, must be refused by the inflater, and a dynamic
  block with 31 or 32 distance codes, which RFC 1951 allows and miniz refuses, is
  left out.
