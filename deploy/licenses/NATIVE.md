# Native wheel provenance

The license policy binds each native entry to its wheel filename, target, and the SHA-256 of each extension or file in a wheel `.libs` directory. The runtime install verifies wheel archives against [the Python lock](../../hub/requirements.lock). The audit matches the installed distribution, checks its wheel tags, reads its `RECORD`, and verifies the native paths and hashes. The wheel filenames for both targets are listed in [the image inputs](../image-inputs.json).

## C libraries

| Wheel | Embedded component | Evidence for both Linux targets |
| --- | --- | --- |
| `argon2-cffi-bindings==25.1.0` | Argon2 at `f57e61e19229e23c4445b85494dbf7c07de721cb`, including its BLAKE2b implementation | The release source includes the pinned [Argon2 submodule](https://github.com/hynek/argon2-cffi-bindings/tree/66f5b2340ef25699504bcc0f08eadcbefaf219aa/extras) and selects the optimized source on x86 and reference source on AArch64. The wheel defines the Argon2 functions and has no dynamic Argon2 dependency. |
| `cffi==2.0.0` | libffi 3.4.6 | The [release wheel workflow](https://github.com/python-cffi/cffi/blob/v2.0.0/.github/workflows/ci.yaml) builds static libffi 3.4.6 for both manylinux target builds and renames `ffi_call` to `cffistatic_ffi_call`. That symbol is defined in both wheels. |
| `cryptography==51.0.1` | OpenSSL 4.1.1 | The [release changelog](https://github.com/pyca/cryptography/blob/51.0.1/CHANGELOG.rst) names OpenSSL 4.1.1. Both extensions carry the `OpenSSL 4.1.1 1 Dec 2026` version string, define OpenSSL functions, and have no dynamic `libssl` or `libcrypto` dependency. |
| `pyyaml==6.0.2` | LibYAML 0.2.5 | Both extensions define `yaml_get_version` and carry the version `0.2.5` and build path `/io/libyaml/src`. Neither wheel contains a file in its `PyYAML.libs` directory or depends on a dynamic libyaml. |

## Rust extensions

The release source archives and their locks established the application's Rust dependency graph.

| Distribution | Release source archive SHA-256 | Embedded Cargo.lock SHA-256 |
| --- | --- | --- |
| [cryptography 51.0.1](https://pypi.org/project/cryptography/51.0.1/#files) | `1f763c5bcb70bd3edcf94ba085ea576de3e1f8ca77703b7c06838a67762d7483` | `a88e4acb862ce365fc3053e6cad4aa4f238c3cea01d61e584f5466f2d70cbd99` |
| [pydantic-core 2.50.5](https://pypi.org/project/pydantic-core/2.50.5/#files) | `1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d` | `1ddf927d1c3788643c4b92a25060ef5bea64d0b081bda7c517193fb531506444` |

Resolve each source's locked graph with Cargo using `--target x86_64-unknown-linux-gnu` and `--target aarch64-unknown-linux-gnu`, the release's Cargo manifest, and normal dependencies without host proc macros. cryptography uses its `src/rust` workspace member and the configured PyO3 ABI3 features. pydantic-core uses its root manifest, including the PyO3 numeric and small-vector features, jiter's Python binding, and the default URL and IDNA support. Both target graphs agree for each wheel project. Inspect the wheel strings and symbols independently. Release builds inline code and may strip symbols, so a crate's absent symbol or source path alone cannot establish exclusion. Preserve each runtime dependency in the resolved target graph, including code that can be inlined.

The workspace's first-party Rust members use the owning Python distribution's terms. The `cc`, `pkg-config`, `pyo3-build-config`, and `version_check` crates and their host-side dependencies run during build. Procedural macro crates and their host dependencies run during expansion, including `syn`, `quote`, and the derive crates. The runtime libraries receiving those expansions remain in the audit. WASM and WASI entries such as `js-sys`, `wasm-bindgen`, `wasi`, and `wit-bindgen-rt` belong to other target graphs. Resolve those independently if the wheel targets change.

The Rust compiler version strings are present in both architectures' wheel binaries. cryptography bundles runtime code from Rust [1.100.1](https://github.com/rust-lang/rust/tree/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/library), and pydantic-core from Rust [1.100.0](https://github.com/rust-lang/rust/tree/0ef1bc386059596dada8fb65b50425aab2ea637a/library). Their standard-library backtrace code and named registry paths in the wheel binaries identify the same backtrace dependency versions. The policy records the standard library, compiler builtins, the pinned backtrace source, and the Linux sysroot crates supporting backtraces, unwinding, and runtime collections. Registry archives were verified against the owning release's lock checksum before extracting the original notices.

Select the BSD-3-Clause option for cryptography itself and Apache-2.0 for its `self_cell` dependency. Preserve the upstream alternatives in the audit and retain their original notice files. The OpenSSL and Rust notices cover their separate code.

## Browser code with separate attribution

The shipped `lucide-react@0.468.0` license credits Feather. Its fork's [initial tree](https://github.com/lucide-icons/lucide/tree/433bbae4f1d4abb50a26306d6679a38ace5c8b78) has the same `icons` tree object and `LICENSE` blob as the [Feather upstream revision](https://github.com/feathericons/feather/tree/b15b4a7535d83172d7dee408b4cf099b0550bdcb) recorded in policy. The audit carries that original MIT grant and Lucide's ISC notice.

Vite emits its modulepreload helper and supplies the bundled CommonJS helper through its vendored Rollup plugin. The Vite package's full license includes the applicable plugin attribution. Tailwind registers both CSS imports as watched source files. The published CSS contains the `tw-animate-css` enter keyframes. The production inventory comes from emitted JavaScript modules, output assets, and these resolved CSS inputs. npm development flags alone do not identify what ships.
