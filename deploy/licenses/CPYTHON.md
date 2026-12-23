# CPython and base-image notice provenance

The arm64 and amd64 final images use CPython 3.13.18. The exact [CPython source
archive](https://www.python.org/ftp/python/3.13.18/Python-3.13.18.tar.xz) has
SHA-256 `abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68`.
The release's `LICENSE` matches both images' `/usr/local/lib/python3.13/LICENSE.txt`
at SHA-256 `78b12c3a81360b357002334f0e70ea0e92eebf7a9b358805c03c48484945f3bb`.

The base-image inventories for [amd64](base-image-amd64.json) and
[arm64](base-image-arm64.json) record the installed build configuration,
compiled-code markers, shared-library readback, and the SHA-256 of each
shipped supplemental text.
The supplemental files ship under `/app/licenses/base/cpython/`.

| Incorporated code | Source and installed evidence | Shipped notice |
| --- | --- | --- |
| mimalloc | `Makefile.pre.in` includes `Objects/mimalloc/alloc.c` and the other mimalloc files for `Objects/obmalloc.o`. `libpython3.13.so.1.0` contains the mimalloc marker. | `mimalloc-NOTICE.txt`, the opening header of `Objects/mimalloc/alloc.c`, and the mimalloc section of `CPython-Doc-license.rst` |
| HACL* | `Modules/Setup.stdlib.in` compiles the MD5, SHA1 and SHA3 sources in `Modules/_hacl/` into the hash modules and links the SHA2 archive into `_sha2`. The installed `_sha3` contains the `Hacl_Hash_SHA3` marker. | `HACL-LICENSE.txt`, the opening MIT headers from the four `Hacl_Hash_*.c` files |
| Expat | `Modules/Setup.stdlib.in` describes the internal Expat archive and the system Expat option. The configuration selects the internal build and the installed `pyexpat` contains the `XML_ParserCreate` marker. | `Expat-COPYING`, the source headers in `Expat-SOURCE-NOTICES.txt`, and the Expat material in `CPython-Doc-license.rst` |
| mpdecimal | `Makefile.pre.in` builds the sources in `Modules/_decimal/libmpdec/` into the internal archive for `_decimal`. The installed `_decimal` contains the mpdecimal marker. | `mpdecimal-NOTICE.txt`, the opening header of `Modules/_decimal/libmpdec/mpdecimal.c`, and the libmpdec section of `CPython-Doc-license.rst` |
| BLAKE2 | `Modules/Setup.stdlib.in` builds the BLAKE2b and BLAKE2s implementations into `_blake2`. The installed module contains the `blake2b` marker. | `BLAKE2-NOTICE.txt`, containing the credits and CC0 statements from the sources in `Modules/_blake2/`, with the CC0 text in `/usr/share/common-licenses/CC0-1.0` |

`CPython-Doc-license.rst` is the complete `Doc/license.rst` from the release.
Its acknowledgments cover Mersenne Twister, sockets, asynchronous socket
services, cookie management, execution tracing, UUencode and UUdecode,
XML-RPC, test epoll, kqueue, SipHash, dtoa, cfuhash, the W3C C14N test suite,
asyncio, Global Unbounded Sequences, and the Unicode Character Database,
in addition to the named library sections. The stock Python text covers the
project and historical terms. `Expat-COPYING` is `Modules/expat/COPYING` verbatim.
The other supplemental files identify each source before its verbatim
opening attribution header.

Both images link `_ssl` and `_hashlib` to Debian's `libssl3`, `_ctypes` to
`libffi8`, and `zlib` to `zlib1g`. Read each package's notice at
`/usr/share/doc/<package>/copyright` and its delegated paths in the
inventory. The CPython acknowledgments for these libraries also appear in
`CPython-Doc-license.rst`. The inventory maps the other resolved shared
libraries to their Debian packages. The slim images include `_tkinter` and
leave its `libtcl8.6.so` and `libtk8.6.so` dependencies unresolved.

## Debian gzip pointer

Debian's `gzip=1.12-1` copyright file declares GFDL 1.3 or later and names
`/usr/share/common-licenses/GFDL-3`. The exact `debian/copyright` in
`gzip_1.12-1.debian.tar.xz` and the installed copyright both hash to
`1ca5dd5098fe2e1c0f0d05196f5b3da8b414a807702e6ca8b536eb5fd3059130`.
The [source file](https://sources.debian.org/data/main/g/gzip/1.12-1/debian/copyright/)
shows the reference. The final stage adds a relative `GFDL-3` symlink to the
already installed `GFDL-1.3`. The probe verifies the original pointer, the
relative link and the SHA-256 of both paths.
