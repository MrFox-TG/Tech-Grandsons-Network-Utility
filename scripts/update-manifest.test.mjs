import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildManifest, shouldPublish } from './update-manifest.mjs';

const date = new Date('2026-12-16T18:30:00Z');
const tag = 'v0.1.0-beta.2';
const appImage = `TG.Network.Toolkit_${tag.slice(1)}_amd64.AppImage`;
const url = `https://github.com/MrFox-TG/Tech-Grandsons-Network-Toolkit/releases/download/${tag}/${appImage}`;
const changelog = `## [Unreleased]\n\nNot included\n\n## [0.1.0-beta.2] - 2026-12-16\n\n### Added\n\n- Updates.\n\n## [0.1.0-beta.1]\n\nOld notes.`;

function signatureFile(t, content) {
  const directory = mkdtempSync(join(tmpdir(), 'tgnt-manifest-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, `${appImage}.sig`);
  if (content !== undefined) writeFileSync(path, content);
  return path;
}

test('creates a prerelease manifest using the released AppImage URL and its signature', (t) => {
  const path = signatureFile(t, 'fixture-signature\n');
  assert.deepEqual(buildManifest(tag, url, path, changelog, date), {
    version: '0.1.0-beta.2', notes: '### Added\n\n- Updates.',
    pub_date: '2026-12-16T18:30:00.000Z',
    platforms: { 'linux-x86_64': { signature: 'fixture-signature', url } },
  });
});

test('falls back to the tag when there are no release notes', (t) => {
  assert.equal(buildManifest(tag, url, signatureFile(t, 'test'), '', date).notes, tag);
});

test('rejects a missing or empty signature', (t) => {
  assert.throws(() => buildManifest(tag, url, signatureFile(t), '', date), /ENOENT/);
  assert.throws(() => buildManifest(tag, url, signatureFile(t, '\n'), '', date), /signature is empty/);
});

test('does not roll back the fixed manifest if an older tag publishes later', () => {
  assert.equal(shouldPublish('0.1.0-beta.2', '0.1.0-beta.10'), false);
  assert.equal(shouldPublish('0.1.0', '0.1.0-beta.10'), true);
  assert.equal(shouldPublish('0.1.0-beta.10', '0.1.0-beta.10'), true);
});
