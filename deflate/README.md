# bwk-deflate

Raw deflate streams (RFC 1951), with neither a zlib header nor a checksum.

Both the compressor and the inflater are the crate's own, with no dependency:

- the compressor writes for a decoder that keeps a window of 1024 bytes
  (zlib's `wbits=10`), and like zlib never reaches back more than 762 bytes.
  Its tests hold its streams to the length of zlib's own at that window;
- the inflater reads any raw deflate stream, and stops at the most bytes its
  caller allows. A stream that ends early, or that bytes follow, is an error.
