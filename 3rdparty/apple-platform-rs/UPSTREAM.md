# apple-platform-rs (locally maintained copy)

This directory is a vendored, locally maintained copy of
[`bitxeno/apple-platform-rs`](https://github.com/bitxeno/apple-platform-rs)
(the `macho` branch), which is itself a fork of
[`indygreg/apple-platform-rs`](https://github.com/indygreg/apple-platform-rs).

It is consumed as a path dependency by `crates/plume_core` (the same way
`3rdparty/omnisette` is), not as a `[patch]` overlay. Local changes are
maintained here directly and must be re-applied when syncing upstream.

## Provenance

- Upstream fork: `bitxeno/apple-platform-rs`, branch `macho`
- Base commit: `c61b5a80d603d7cc4bd54b3f35c782476ccd7d07`
  ("fix(codesign): distinguish Java class bytecode from fat Mach-O (#1)",
  2026-10-12)
- Original Cargo source this replaced:
  `apple-codesign = { git = "https://github.com/bitxeno/apple-platform-rs", branch = "macho", package = "apple-codesign", default-features = false }`

## Crates included

| Crate | Version | Notes |
|---|---|---|
| apple-codesign | 0.29.0 | the one we use; local patch below |
| apple-bundles | 0.21.0 | |
| apple-flat-package | 0.20.0 | |
| apple-xar | 0.20.0 | |
| app-store-connect | 0.7.0 | only pulled in by `notarize` (off) |
| cpio-archive | 0.10.0 | path dep of apple-flat-package |

## Layout: why a nested workspace

This directory has its **own** `Cargo.toml` `[workspace]` and is listed in the
repo-root `Cargo.toml` under `[workspace] exclude`.

- Keeps the unused `rcodesign` CLI binary (`apple-codesign/src/main.rs`) and its
  heavy/optional dependencies (`aws-sdk-*`, notarization) out of the normal
  build. `plume_core` depends on `apple-codesign` with `default-features = false`,
  so only the library code is compiled.
- Avoids `cargo test --workspace` at the repo root picking up this fork's own
  integration tests / dev-dependencies (`trycmd`, `flate2`, ...).

Depend on it from a crate with:

```toml
apple-codesign = { path = "../../3rdparty/apple-platform-rs/apple-codesign", default-features = false }
```

## Local modifications vs upstream `c61b5a80`

The only source difference from the upstream commit above is:

- `apple-codesign/src/macho_signing.rs`
  - Adds `create_macho_with_signature_in_place` plus helpers
    (`linkedit_command_offset`, `grow_linkedit_segment`, `page_ceil_u64`,
    `write_u32_le`, `write_u64_le`, `pad_signature`, `LINKEDIT_PAGE_SIZE`).
  - `MachOSigner::write_signed_binary` now tries the in-place path first and
    falls back to the original rebuild when there is no existing signature or
    data follows it.
  - Effect: the embedded code signature is reused in place, or `__LINKEDIT`
    (and the file) are grown by the delta with `filesize`/`vmsize` kept
    consistent, instead of re-serializing the whole Mach-O. This prevents the
    page-hash drift behind issue #298 ("CODESIGNING / Invalid Page"). The
    approach is modeled on apple-codesign-quick.

Non-upstream files added by this repo:

- `3rdparty/apple-platform-rs/Cargo.toml` (the nested workspace manifest; not
  part of upstream, which has its own workspace root one level up).

Everything else (including the fork's pre-existing patches such as
"ignore padding data after linkedit") is unchanged from `c61b5a80`.

## Syncing a newer upstream

1. Fetch the desired `bitxeno/apple-platform-rs` commit (e.g. into a temp
   checkout).
2. Replace the crate directories (`apple-codesign/`, `apple-bundles/`, ...)
   with the new versions, **preserving** this `Cargo.toml` and this file.
3. Re-apply the `macho_signing.rs` changes above (diff against upstream to see
   exactly what to re-add). If upstream changed the signature-writing path,
   port carefully and re-run the verification below.
4. Update the "Base commit" above and bump versions in the table.
5. Verify (see below).

## Verification after changes

`plumesign`/`plumeimpactor` build, and `codesign --verify --strict` passes on
signed output for: reuse (re-sign), grow (large binary with an existing
multi-CodeDirectory blob), tweak injection, fat binaries, and the
no-existing-signature fallback. `cargo test -p plume_core --features tweaks`
and `cargo test -p plume_utils` stay green.
