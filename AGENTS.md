# AGENTS.md

This file applies to the entire repository and defines the maintenance scope of this fork.

## Repository scope

This repository is a fork of PlumeImpactor that maintains only the `plumesign` command-line tool. The upstream GUI client and its desktop distribution are not maintained here.

## Maintenance boundaries

- Default to `apps/plumesign` for feature work, bug fixes, refactoring, tests, and documentation.
- Shared crates that `plumesign` depends on (such as `crates/plume_core`, `crates/plume_utils`, `crates/plume_store`, and `crates/plume_gestalt`) may be changed as needed to support the CLI. Keep changes scoped to what the command-line tool needs and verify their effect on `plumesign`.
- `apps/plumeimpactor` is the upstream GUI. It stays in the repository, but this fork does not maintain it. Unless the user explicitly asks, do not port new features to the GUI, fix its build or runtime issues, update its UI text or installers, or adapt shared-crate changes solely to keep the GUI in sync.
- When syncing with upstream, take only the changes needed by `plumesign` or the shared code that supports it; do not port upstream GUI changes wholesale. GUI-related instructions in the upstream README and CI do not represent delivery commitments for this fork.

## Development and verification

Use the `plumesign` package as the default build and verification target, for example:

```sh
cargo check -p plumesign
cargo test -p plumesign
cargo build -p plumesign --release
```

If you change a shared crate, also run the relevant tests for that crate and re-verify `plumesign`. Workspace-wide builds from the repository root and `Makefile` packaging targets also build or package the GUI, so they are not the default way to verify changes and are not required to pass by maintaining the GUI.

## Releases

Releases only need to ship the `plumesign` command-line binaries (and their platform archives); no GUI or desktop application needs to be released. When changing the release process, do not add GUI artifacts such as `plumeimpactor`, `Impactor.app`, DMGs, AppImages, Flatpaks, or NSIS installers back into the build or release, and do not make releases depend on GUI build results.
