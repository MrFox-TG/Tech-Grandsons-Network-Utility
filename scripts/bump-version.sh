#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
  printf 'Usage: %s <new-version>\n' "$0" >&2
  exit 2
fi
version=$1
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$root"

for command in git node cargo; do
  command -v "$command" >/dev/null || { printf 'Required command missing: %s\n' "$command" >&2; exit 1; }
done
if [[ $(git branch --show-current) != main || -n $(git status --porcelain) ]]; then
  printf 'Release bumps require a clean checkout on main.\n' >&2
  exit 1
fi
if git show-ref --verify --quiet "refs/tags/v$version"; then
  printf 'Tag already exists: v%s\n' "$version" >&2
  exit 1
fi

files=(Cargo.toml Cargo.lock src-tauri/tauri.conf.json package.json package-lock.json CHANGELOG.md)
old_head=$(git rev-parse HEAD)
restore_if_uncommitted() {
  if [[ $(git rev-parse HEAD) == "$old_head" ]]; then
    git restore --source=HEAD --staged --worktree -- "${files[@]}"
  fi
}
trap restore_if_uncommitted EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

node --input-type=module - "$version" <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';
const version = process.argv[2];
const semver = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const match = version.match(semver);
const fail = (message) => { throw new Error(message); };
if (!match || match[0] !== version || match[4]?.split('.').some((part) => /^0\d+$/.test(part))) {
  fail('Use a valid SemVer version, without the leading v.');
}

const read = (path) => readFileSync(path, 'utf8');
const cargo = read('Cargo.toml');
const workspaceVersion = /(\[workspace\.package\]\n(?:(?!\[)[^\n]*\n)*?version = ")([^"\n]+)(")/;
const current = cargo.match(workspaceVersion)?.[2];
const tauriPath = 'src-tauri/tauri.conf.json';
const tauri = read(tauriPath);
const pkg = JSON.parse(read('package.json'));
const npmLock = JSON.parse(read('package-lock.json'));
if (!current || [JSON.parse(tauri).version, pkg.version,
  npmLock.version, npmLock.packages[''].version].some((value) => value !== current)) {
  fail('Version files are out of sync with Cargo.toml.');
}
if (version === current) fail('The new version must differ from the current version.');

const history = read('CHANGELOG.md');
const unreleased = /^## \[Unreleased\][ \t]*$([\s\S]*?)(?=^## \[|(?![\s\S]))/m;
const section = history.match(unreleased);
if (!section) fail('CHANGELOG.md is missing an Unreleased section.');
if (history.split('\n').some((line) => line.startsWith(`## [${version}]`))) {
  fail('CHANGELOG.md already contains this version.');
}
const date = new Date().toISOString().slice(0, 10);
const release = `## [Unreleased]\n\n## [${version}] - ${date}${section[1].trim() ? `\n\n${section[1].trim()}` : ''}\n`;
const jsonLine = (source) => source.replace(/^  "version": "[^"]+",$/m, `  "version": "${version}",`);
const updatedTauri = jsonLine(tauri);
const updatedPackage = jsonLine(read('package.json'));
if ([updatedTauri, updatedPackage].some((source) => JSON.parse(source).version !== version)) {
  fail('Could not update the mirrored manifest versions.');
}
npmLock.version = version;
npmLock.packages[''].version = version;
writeFileSync('Cargo.toml', cargo.replace(workspaceVersion, (_line, before, _old, after) => `${before}${version}${after}`));
writeFileSync(tauriPath, updatedTauri);
writeFileSync('package.json', updatedPackage);
writeFileSync('package-lock.json', `${JSON.stringify(npmLock, null, 2)}\n`);
writeFileSync('CHANGELOG.md', history.replace(unreleased, () => release + (section.index + section[0].length < history.length ? '\n' : '')));
JS

cargo update --workspace

git diff --check
git add -- "${files[@]}"
git commit -m "chore(release): v$version"
git tag -a "v$version" -m "Release v$version"
trap - EXIT INT TERM
