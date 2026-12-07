// Release notes for a version tag: `node release-notes.mjs v2.20.1 > notes.md`.
// Every release opens with the same header: one line of explanation, then the bare SHA-256 of keypath.html in a fenced
// block, so GitHub's copy button gives just the 64 hex characters (the Assets list copies it as "sha256:…", which hash
// checkers reject). The CHANGELOG section for the tag follows. release.yml runs this; test/run.mjs checks it; never
// replace a release's notes with the changelog alone.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const HASH_LINE = '**SHA-256 of keypath.html.** Copy it with the button on the box below and compare it with the hash of the downloaded file.';
export const HOW_LINE = 'On macOS or Linux run `shasum -a 256 keypath.html`; in Windows PowerShell run `Get-FileHash keypath.html`. Then open the file on a computer that is disconnected from the internet.';

export function releaseNotes(tag, sums, changelog) {
  const hash = sums.split('\n').map((l) => l.trim().split(/\s+/)).find((f) => f[1] === 'keypath.html')?.[0] || '';
  if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error('no SHA-256 for keypath.html in SHA256SUMS.txt');
  const lines = changelog.split('\n'), start = lines.findIndex((l) => l.startsWith(`## ${tag} `));
  if (start < 0) throw new Error(`no CHANGELOG entry for ${tag}`);
  let end = lines.findIndex((l, i) => i > start && l.startsWith('## '));
  if (end < 0) end = lines.length;
  const changes = lines.slice(start + 1, end).join('\n').trim();
  if (!changes) throw new Error(`the CHANGELOG entry for ${tag} is empty`);
  return [HASH_LINE, '', '```', hash, '```', '', HOW_LINE, '', '## What changed', '', changes, ''].join('\n');
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const tag = process.argv[2];
  if (!/^v\d+\.\d+\.\d+$/.test(tag || '')) { console.error('usage: node release-notes.mjs vX.Y.Z'); process.exit(1); }
  const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  try { process.stdout.write(releaseNotes(tag, read('./dist/SHA256SUMS.txt'), read('./CHANGELOG.md'))); }
  catch (e) { console.error(e.message); process.exit(1); }
}
