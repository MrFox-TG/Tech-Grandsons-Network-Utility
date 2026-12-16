import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import semver from 'semver';

export function buildManifest(tag, url, signaturePath, changelog, publishedAt) {
  const version = tag.slice(1);
  if (!tag.startsWith('v') || !semver.valid(version)) throw new Error('Expected a v-prefixed SemVer tag.');
  if (new URL(url).protocol !== 'https:') throw new Error('Expected an HTTPS AppImage URL.');
  const signature = readFileSync(signaturePath, 'utf8').trim();
  if (!signature) throw new Error('The AppImage signature is empty.');

  const sections = changelog.split(/^## /m);
  const section = sections.slice(1).find((entry) => {
    const heading = entry.split('\n', 1)[0];
    return heading === `[${version}]` || heading.startsWith(`[${version}] - `);
  });
  const notes = section?.split('\n').slice(1).join('\n').trim() || tag;

  return {
    version, notes, pub_date: publishedAt.toISOString(),
    platforms: { 'linux-x86_64': { signature, url } },
  };
}

export function shouldPublish(next, current) {
  return semver.gte(next, current);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [command, ...args] = process.argv.slice(2);
  if (command === 'build' && args.length === 4) {
    const [tag, url, signature, publishedAt] = args;
    const manifest = buildManifest(tag, url, signature, readFileSync('CHANGELOG.md', 'utf8'), new Date(publishedAt));
    console.log(JSON.stringify(manifest, null, 2));
  } else if (command === 'should-publish' && args.length === 2) {
    const [next, current] = args.map((file) => JSON.parse(readFileSync(file, 'utf8')).version);
    console.log(shouldPublish(next, current));
  } else {
    throw new Error('Usage: update-manifest.mjs build TAG URL SIGNATURE PUBLISHED_AT | should-publish NEXT_JSON CURRENT_JSON');
  }
}
