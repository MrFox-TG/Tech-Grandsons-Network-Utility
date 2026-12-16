# Contributing

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) for
all commits: `type(scope): description`, for example `feat(dns): add PTR lookup`,
`fix(ui): preserve keyboard navigation`, or `ci: build Linux bundles`.

- Keep network logic in `crates/tgnt-core`; add serializable request/result types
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
npm run tauri -- build --bundles deb,appimage --config '{"bundle":{"createUpdaterArtifacts":false}}' -- --locked
```

On hosts without WebKitGTK development libraries, run Clippy and tests with
`-p tgnt-core` instead of `--workspace`. Use `cargo test -p tgnt-core -- --ignored`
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
hyphen as prereleases. Push release tags one at a time and let each release run
finish before pushing another.

Before releasing, set both repository Actions secrets:

- `TAURI_SIGNING_PRIVATE_KEY`: contents of the Tauri updater private key file.
- `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`: the password protecting that file.

The private key must match the public key in `src-tauri/tauri.conf.json`. Store
an encrypted backup of the key and password outside the repository. If the key
or password is lost, users must manually install an AppImage with the new public
key once before in-app updates can work again. PR and branch builds are unsigned.

Older AppImages keep checking for updates through GitHub's redirect from the
old repository URL after the rename. Do not reuse the old repository name:
that would break the redirect. Publish from the renamed repository so new
installs and manifest asset URLs use the new name.

The `updater` tag and its prerelease, **Update manifest (do not delete)**, serve
`latest.json` to both beta and stable installations. Do not delete either or
edit the manifest by hand. The workflow replaces the asset after publishing a
signed versioned release; the repository must allow updating release assets
(immutable releases are incompatible with this arrangement).
