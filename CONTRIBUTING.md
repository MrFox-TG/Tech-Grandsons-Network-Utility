# Contributing

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) for
all commits: `type(scope): description`, for example `feat(dns): add PTR lookup`,
`fix(ui): preserve keyboard navigation`, or `ci: build Linux bundles`.

- Keep network logic in `crates/tgnu-core`; add serializable request/result types
  and unit tests there. Mark tests needing a DNS server or other network service `#[ignore]`.
- Keep Tauri commands thin. Add a frontend tool page and keep its IPC types in
  sync with the core types. Request only the capabilities a tool actually uses.
- Add user-visible changes under `## [Unreleased]` in `CHANGELOG.md`.

From the repo root, run:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
npm ci
npm run check
npm run build
npm run tauri -- build --bundles deb,appimage -- --locked
```

On hosts without WebKitGTK development libraries, run Clippy and tests with
`-p tgnu-core` instead of `--workspace`. Use `cargo test -p tgnu-core -- --ignored`
for opt-in network tests. See [README.md](README.md) for system dependencies.

## Releasing

`[workspace.package].version` in `Cargo.toml` is canonical. Do not update the
mirrored fields by hand. With Git, Bash, Node.js, and Cargo on `PATH`, from a
clean checkout on `main` run:

```sh
./scripts/bump-version.sh 0.1.0-beta.2
```

The script validates the SemVer version, synchronizes the Tauri/npm manifests,
refreshes both lockfiles without upgrading pinned dependencies, moves unreleased
notes to a dated section, commits `chore(release): vX`, and makes an annotated
`vX` tag. It never pushes. Inspect the commit and tag before pushing them; the
release workflow builds `.deb` and AppImage assets and marks tags containing a
hyphen as prereleases.
