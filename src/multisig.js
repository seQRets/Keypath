// Multisig wallet helpers: parse cosigner keys, build sortedmulti / sortedmulti_a descriptors
// and setup-file text, and derive P2WSH / P2SH-P2WSH / P2TR addresses (BIP48, BIP67, BIP341).
import { HDKey } from '@scure/bip32';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32, bech32m, hex } from '@scure/base';
import { schnorr } from '@noble/curves/secp256k1.js';
import { base58check, hash160, concat, fpHex, serExt, decodeExtended, parsePathStr, pathToDesc, descChecksum, taprootTweakedKey } from './keys.js';

// SLIP-132 multisig prefixes.
export const MS_VERSIONS = {
  mainnet: { p2wsh: { prv: 0x02aa7a99, pub: 0x02aa7ed3, names: ['Zprv', 'Zpub'] }, 'p2sh-p2wsh': { prv: 0x0295b005, pub: 0x0295b43f, names: ['Yprv', 'Ypub'] } },
  testnet: { p2wsh: { prv: 0x02575048, pub: 0x02575483, names: ['Vprv', 'Vpub'] }, 'p2sh-p2wsh': { prv: 0x024285b5, pub: 0x024289ef, names: ['Uprv', 'Upub'] } },
};
export const SCRIPT_INDEX = { p2wsh: 2, 'p2sh-p2wsh': 1, p2tr: 3 }; // BIP48 script_type level (3' for Taproot, as Sparrow uses)
export const MS_FORMAT = { p2wsh: 'P2WSH', 'p2sh-p2wsh': 'P2SH-P2WSH', p2tr: 'P2TR' }; // setup-file "Format:" names
// BIP341 unspendable internal key (the "NUMS" point), used by tr() multisig descriptors.
// Two xpubs are the same key when their public keys match. Depth, parent fingerprint, index and chain code are labels an
// attacker can change freely while keeping the private key, so they never count as a difference.
export const keyId = (node) => hex.encode(node.publicKey);
export const NUMS_HEX = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';

// A cosigner record from this page's own key.
export function cosignerFromNode(rootNode, pathIdx) {
  const acct = pathIdx.reduce((n, i) => n.deriveChild(i), rootNode);
  return { fp: fpHex(rootNode), path: pathToDesc(pathIdx), pathSteps: pathIdx.length, node: publicOnly(acct) };
}
function publicOnly(node) { return HDKey.fromExtendedKey(node.publicExtendedKey, node.versions); }

// Parse pasted cosigner text. Accepts, one per line:
//   [fingerprint/48h/0h/0h/2h]xpub...      key with origin (what wallets export)
//   xpub... / Zpub... / tpub... / Vpub...  bare key (origin unknown)
//   Coldcard config lines: "Derivation: m/48'/0'/0'/2'", "Policy: 2 of 3", "Format: P2WSH", "<fp>: <xpub>", comments (#)
const FORMAT_NAMES = { P2WSH: 'p2wsh', 'P2SH-P2WSH': 'p2sh-p2wsh', 'P2WSH-P2SH': 'p2sh-p2wsh', P2TR: 'p2tr' };
const TAILS = new Set(['/0/*', '/1/*', '/<0;1>/*']);
export function parseCosigners(text, table) {
  const cosigners = [], errors = [], meta = {}; let curPath = null;
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim(); if (!line || line.startsWith('#')) return;
    const kv = /^([A-Za-z][A-Za-z ]*|[0-9a-fA-F]{8}):\s*(.+)$/.exec(line);
    if (kv) {
      const k = kv[1].trim().toLowerCase(), v = kv[2].trim();
      if (k === 'derivation') { curPath = parsePathStr(v); if (!curPath) errors.push(`line ${i + 1}: cannot read derivation path`); return; }
      if (k === 'policy') {
        const m = /^(\d+)\s*of\s*(\d+)$/i.exec(v); if (!m) { errors.push(`line ${i + 1}: cannot read the policy (write it as "2 of 3")`); return; }
        const t = +m[1], n = +m[2];
        if (t < 1 || t > n) { errors.push(`line ${i + 1}: the policy "${t} of ${n}" needs between 1 and ${n} signatures`); return; }
        meta.threshold = t; meta.total = n; return;
      }
      if (k === 'format') {
        // exact names only: Coldcard's "P2SH" is legacy (non-SegWit) multisig, a different wallet that KeyPath does not build
        const f = v.toUpperCase().replace(/\s+/g, ''), script = FORMAT_NAMES[f];
        if (!script) { errors.push(`line ${i + 1}: Format "${v}" is not supported. KeyPath builds P2WSH, P2SH-P2WSH and P2TR wallets${f === 'P2SH' ? '; legacy P2SH multisig would give different addresses' : ''}`); return; }
        meta.script = script; return;
      }
      if (k === 'name') { meta.name = v; return; }
      if (/^[0-9a-f]{8}$/i.test(k)) { const d = decodeExtended(v, table); if (!d) { errors.push(`line ${i + 1}: not a valid extended key`); return; } cosigners.push({ fp: k.toLowerCase(), path: curPath ? pathToDesc(curPath) : '', pathSteps: curPath ? curPath.length : 0, node: d.isPrivate ? publicOnly(d.node) : d.node, net: d.net, isPrivate: d.isPrivate }); return; }
      errors.push(`line ${i + 1}: unrecognised "${kv[1]}:" line`); return;
    }
    const m = /^(?:\[([0-9a-fA-F]{8})((?:\/[0-9]+['hH]?)*)\])?\s*([A-Za-z0-9]{100,120})(\/.*)?$/.exec(line);
    if (!m) {
      const words = line.split(/\s+/).length;
      if (words >= 12 && /^[a-z\s]+$/i.test(line)) errors.push(`line ${i + 1}: that looks like a seed. Never paste seeds here; paste each seed's public xpub line instead (the BIP48 tab shows it).`);
      else errors.push(`line ${i + 1}: not an xpub line`);
      return;
    }
    const d = decodeExtended(m[3], table); if (!d) { errors.push(`line ${i + 1}: not a valid extended key (check the prefix and for typos)`); return; }
    const pathIdx = m[2] ? parsePathStr(m[2]) : (curPath || null);
    if (m[2] && !pathIdx) { errors.push(`line ${i + 1}: cannot read the key origin path (each step must be a number below 2147483648)`); return; }
    // the descriptor is built at /0/* and /1/* below each xpub; any other tail would be silently ignored, so it is refused
    if (m[4] && !TAILS.has(m[4])) { errors.push(`line ${i + 1}: "${m[4]}" after the xpub is not supported. KeyPath derives the wallet's addresses at /0/* and /1/* below each xpub`); return; }
    cosigners.push({ fp: m[1] ? m[1].toLowerCase() : fpHex(d.node), path: pathIdx ? pathToDesc(pathIdx) : '', pathSteps: pathIdx ? pathIdx.length : 0, originKnown: !!m[1], node: d.isPrivate ? publicOnly(d.node) : d.node, net: d.net, isPrivate: d.isPrivate });
  });
  return { cosigners, errors, meta };
}

const withChecksum = (d) => d + '#' + descChecksum(d);

// Build descriptors. xpubVersion: the plain xpub/tpub version for the network (descriptors never use SLIP-132 prefixes).
export function buildDescriptors(threshold, cosigners, script, xpubVersion) {
  const key = (c, tail) => `[${c.fp}${c.path}]${serExt(c.node, xpubVersion, false)}${tail}`;
  const inner = (tail) => `${script === 'p2tr' ? 'sortedmulti_a' : 'sortedmulti'}(${threshold},${cosigners.map((c) => key(c, tail)).join(',')})`;
  const wrap = (s) => (script === 'p2tr' ? `tr(${NUMS_HEX},${s})` : script === 'p2wsh' ? `wsh(${s})` : `sh(wsh(${s}))`);
  return { combined: withChecksum(wrap(inner('/<0;1>/*'))), receive: withChecksum(wrap(inner('/0/*'))), change: withChecksum(wrap(inner('/1/*'))) };
}

// BIP67-sorted k-of-n script and its address.
export function multisigScript(threshold, pubkeys) {
  const sorted = [...pubkeys].sort((a, b) => { for (let i = 0; i < 33; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; });
  return concat(new Uint8Array([0x50 + threshold]), ...sorted.map((p) => concat(new Uint8Array([0x21]), p)), new Uint8Array([0x50 + sorted.length, 0xae]));
}
// Taproot multisig (BIP341/342): one multi_a leaf under the NUMS internal key, keys sorted as x-only (sortedmulti_a).
const compactSize = (n) => (n < 0xfd ? new Uint8Array([n]) : new Uint8Array([0xfd, n & 0xff, n >> 8]));
export function multiAScript(threshold, pubkeys) {
  const xonly = pubkeys.map((p) => p.slice(1)).sort((a, b) => { for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; });
  const push = (p) => concat(new Uint8Array([0x20]), p);
  const kPush = threshold <= 16 ? new Uint8Array([0x50 + threshold]) : new Uint8Array([0x01, threshold]);
  return concat(...xonly.map((p, i) => concat(push(p), new Uint8Array([i === 0 ? 0xac : 0xba]))), kPush, new Uint8Array([0x9c]));
}
export function tapLeafHash(script) { return schnorr.utils.taggedHash('TapLeaf', concat(new Uint8Array([0xc0]), compactSize(script.length), script)); }
// Each key's receive (0) or change (1) branch, derived once and reused for every row of the address table.
const branchCache = new WeakMap(); // node -> Map(chain -> branch node)
function branch(node, chain) {
  let m = branchCache.get(node); if (!m) branchCache.set(node, (m = new Map()));
  let b = m.get(chain); if (!b) m.set(chain, (b = node.deriveChild(chain)));
  return b;
}
export function multisigAddress(threshold, cosigners, script, chain, index, net) {
  const pubs = cosigners.map((c) => branch(c.node, chain).deriveChild(index).publicKey);
  if (script === 'p2tr') return bech32m.encode(net.hrp, [1, ...bech32m.toWords(taprootTweakedKey(hex.decode(NUMS_HEX), tapLeafHash(multiAScript(threshold, pubs))))]);
  const redeem = multisigScript(threshold, pubs);
  const wsh = sha256(redeem);
  if (script === 'p2wsh') return bech32.encode(net.hrp, [0, ...bech32.toWords(wsh)]);
  return base58check.encode(concat(new Uint8Array([net.p2sh]), hash160(concat(new Uint8Array([0x00, 0x20]), wsh))));
}

// Coldcard / generic multisig config text (also imported by Sparrow, Nunchuk, Keystone, Passport). "Format: P2TR" is the line those wallets use for Taproot multisig.
export function coldcardConfig(name, threshold, cosigners, script, xpubVersion) {
  const paths = new Set(cosigners.map((c) => c.path));
  const fmtPath = (p) => 'm' + p.replace(/h/g, "'");
  const lines = [`# ${name}`, `Name: ${name.slice(0, 20)}`, `Policy: ${threshold} of ${cosigners.length}`];
  if (paths.size === 1 && cosigners[0].path) lines.push(`Derivation: ${fmtPath(cosigners[0].path)}`);
  lines.push(`Format: ${MS_FORMAT[script]}`, '');
  // when the paths differ every key gets its own Derivation line, even an empty one ("m"): a key without one would inherit the line above it
  for (const c of cosigners) { if (paths.size > 1) lines.push(`Derivation: ${fmtPath(c.path)}`); lines.push(`${c.fp}: ${serExt(c.node, xpubVersion, false)}`); }
  return lines.join('\n') + '\n';
}

// Sanity checks; returns a list of { level: 'bad'|'warn', text }.
export function validate(threshold, cosigners, netName, script, meta = {}) {
  const out = [];
  if (meta.total && meta.total !== cosigners.length) out.push({ level: 'bad', text: `The setup file's policy is ${meta.threshold} of ${meta.total}, but ${cosigners.length} xpub${cosigners.length === 1 ? ' is' : 's are'} entered. Check that no key is missing or extra.` });
  if (cosigners.length < 2) out.push({ level: 'bad', text: 'A multisig wallet needs at least two xpubs, one per seed.' });
  if (cosigners.length > 15) out.push({ level: 'bad', text: 'At most 15 seeds.' });
  if (threshold < 1 || threshold > cosigners.length) out.push({ level: 'bad', text: `Signatures needed must be between 1 and the number of xpubs (${cosigners.length}).` });
  const seen = new Set();
  for (const c of cosigners) { const k = keyId(c.node); if (seen.has(k)) { out.push({ level: 'bad', text: 'The same key appears twice, even if it is written differently. Each seed must contribute its own key.' }); break; } seen.add(k); }
  if (cosigners.some((c) => c.net && c.net !== netName)) out.push({ level: 'bad', text: `An xpub belongs to a different network than the one selected (${netName}).` });
  if (cosigners.some((c) => c.isPrivate)) out.push({ level: 'bad', text: 'A private key (xprv) was pasted. Remove it and paste its xpub instead: a private key never belongs in a wallet configuration.' });
  if (cosigners.some((c) => c.originKnown === false)) out.push({ level: 'warn', text: 'An xpub was pasted without its origin ([fingerprint/path]). The descriptor uses the xpub\'s own fingerprint, so a hardware wallet may not recognise it as its own. Paste the full line the device exports if you can.' });
  // a key origin whose path is shorter or longer than the key's depth names the wrong key: a hardware wallet would not recognise it
  if (cosigners.some((c) => c.originKnown !== false && c.pathSteps !== undefined && c.pathSteps !== c.node.depth)) out.push({ level: 'warn', text: 'An xpub\'s key origin does not match its depth: its path has a different number of steps than the levels below the master key (often a missing Derivation line). Addresses are unaffected, but a hardware wallet may refuse to sign. Paste the full line the device exports.' });
  if (cosigners.some((c) => c.node.depth !== 4 && c.node.depth !== 0)) out.push({ level: 'warn', text: 'An xpub is not at the usual account depth (four levels, like m/48\'/0\'/0\'/2\'). Check it is the multisig xpub the device exported.' });
  // a BIP48 key's fourth level names its script type (1h nested, 2h native SegWit, 3h Taproot); a key made for another type
  // gives a wallet that restoring its seed with the chosen type never finds
  if (script) {
    const want = SCRIPT_INDEX[script], byIndex = Object.fromEntries(Object.entries(SCRIPT_INDEX).map(([k, v]) => [v, k]));
    const off = cosigners.find((c) => { const m = /^\/48h\/\d+h\/\d+h\/(\d+)h$/.exec(c.path || ''); return m && +m[1] !== want && byIndex[+m[1]]; });
    if (off) { const other = byIndex[+/(\d+)h$/.exec(off.path)[1]]; out.push({ level: 'warn', text: `An xpub comes from the BIP48 path for ${MS_FORMAT[other]} (m${off.path.replace(/h/g, "'")}), but the script type is ${MS_FORMAT[script]}. Restoring its seed as ${MS_FORMAT[script]} would derive a different key, so check the script type matches what each device exported.` }); }
  }
  if (threshold === 1 && cosigners.length > 1) out.push({ level: 'warn', text: '1-of-N means any single seed can spend alone.' });
  if (threshold === cosigners.length && cosigners.length > 1) out.push({ level: 'warn', text: 'N-of-N means losing any one seed loses the wallet. Most people choose 2-of-3 or 3-of-5.' });
  return out;
}
