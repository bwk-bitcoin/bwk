# bwk-deflate

Raw deflate streams (RFC 1951), with neither a zlib header nor a checksum.

The inflater is the crate's own, with no dependency. It reads any raw deflate
stream, and stops at the most bytes its caller allows. A stream that ends
early, or that bytes follow, is an error.
