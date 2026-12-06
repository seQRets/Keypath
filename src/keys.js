// Key, path, address and descriptor helpers shared by the page, the multisig module and the tests.
// One copy of each, so there is one path to review for everything that decides where coins go.
import { HDKey } from '@scure/bip32';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { hmac } from '@noble/hashes/hmac.js';
import { base58check as mkBase58check, bech32, bech32m, hex } from '@scure/base';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import * as bip39 from '@scure/bip39';
import { wordlist as english } from '@scure/bip39/wordlists/english.js';

export const H = 0x80000000; // BIP32 hardened offset
export const MAX_INDEX = H - 1;
export const base58check = mkBase58check(sha256);
export const hash160 = (b) => ripemd160(sha256(b));
export const concat = (...arrs) => { const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0)); let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; } return out; };
const bytesToBig = (b) => BigInt('0x' + hex.encode(b));
export const fpHex = (node) => node.fingerprint.toString(16).padStart(8, '0');

/* ---------------- networks ---------------- */
export const NETS = {
  mainnet: { name: 'Bitcoin mainnet', coin: 0, p2pkh: 0x00, p2sh: 0x05, hrp: 'bc', wif: 0x80,
    xprv: 0x0488ade4, xpub: 0x0488b21e, yprv: 0x049d7878, ypub: 0x049d7cb2, zprv: 0x04b2430c, zpub: 0x04b24746,
    slip: { bip49: ['yprv', 'ypub'], bip84: ['zprv', 'zpub'] } },
  testnet: { name: 'Bitcoin testnet / signet', coin: 1, p2pkh: 0x6f, p2sh: 0xc4, hrp: 'tb', wif: 0xef,
    xprv: 0x04358394, xpub: 0x043587cf, yprv: 0x044a4e28, ypub: 0x044a5262, zprv: 0x045f18bc, zpub: 0x045f1cf6,
    slip: { bip49: ['uprv', 'upub'], bip84: ['vprv', 'vpub'] } },
};

/* ---------------- indexes and paths ---------------- */
// A BIP32 index typed into a number box: digits only, from 0 to 2^31 - 1 (an empty box counts as 0), otherwise null.
// Anything else would silently change the path: -1 + H is the unhardened 2147483647, 2^31 + H overflows, and "1e3" or "0x10"
// are numbers to JavaScript but not what anyone means by an index.
export function uint31(v) {
  const s = String(v).trim();
  if (s === '') return 0;
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return n <= MAX_INDEX ? n : null;
}
const toH = (i) => (i >= H ? (i - H) + "'" : String(i));
export const pathToString = (idx) => 'm' + idx.map((i) => '/' + toH(i)).join('');
export const pathToDesc = (idx) => idx.map((i) => '/' + (i >= H ? (i - H) + 'h' : i)).join('');
// A path typed by the user: must start with m; each step a number below 2^31, optionally hardened with ', h or H.
export function parsePath(str) {
  const s = str.trim().replace(/\s+/g, '');
  if (!/^m(\/\d+['hH]?)*\/?$/.test(s)) return null;
  return parseSteps(s.slice(1));
}
// A path inside a key origin or setup file: the leading m is optional. Same bounds as parsePath, so an index of 2^31 or more
// is refused instead of silently becoming a hardened step.
export function parsePathStr(str) {
  const s = str.trim();
  if (!/^m?(\/?\d+['hH]?)?(\/\d+['hH]?)*$/.test(s)) return null;
  return parseSteps(s.replace(/^m/, ''));
}
function parseSteps(s) {
  const out = [];
  for (const p of s.split('/').filter(Boolean)) {
    const m = /^(\d+)(['hH])?$/.exec(p); if (!m) return null;
    const n = Number(m[1]);
    if (!Number.isSafeInteger(n) || n >= H) return null;
    out.push(m[2] ? n + H : n);
  }
  return out;
}
export function deriveIdx(node, idx) { let n = node; for (const i of idx) n = n.deriveChild(i); return n; }

/* ---------------- extended keys ---------------- */
export function serExt(node, version, priv) {
  if (priv && !node.privateKey) return null;
  const b = new Uint8Array(78); const dv = new DataView(b.buffer);
  dv.setUint32(0, version); b[4] = node.depth; dv.setUint32(5, node.parentFingerprint); dv.setUint32(9, node.index);
  b.set(node.chainCode, 13);
  if (priv) { b[45] = 0; b.set(node.privateKey, 46); } else b.set(node.publicKey, 45);
  return base58check.encode(b);
}
// Decode any extended key whose version is in `table` ([{net, private, public}]). Returns { node, net, isPrivate } or null.
export function decodeExtended(str, table) {
  for (const v of table) { try { const node = HDKey.fromExtendedKey(str.trim(), { private: v.private, public: v.public }); return { node, net: v.net, isPrivate: !!node.privateKey }; } catch (e) {} }
  return null;
}

/* ---------------- single-key addresses ---------------- */
export function wif(priv, n) { return base58check.encode(concat(new Uint8Array([n.wif]), priv, new Uint8Array([1]))); }
// BIP341 output key: the internal x-only key tweaked by TapTweak(key || merkle root), or by the key alone for a key-path-only output (BIP86).
export function taprootTweakedKey(internalX, merkleRoot) {
  const P = schnorr.utils.lift_x(bytesToBig(internalX));
  const t = schnorr.utils.taggedHash('TapTweak', merkleRoot ? concat(internalX, merkleRoot) : internalX);
  return schnorr.utils.pointToBytes(P.add(secp256k1.Point.BASE.multiply(bytesToBig(t))));
}
export function address(pub, script, n) {
  switch (script) {
    case 'p2pkh': return base58check.encode(concat(new Uint8Array([n.p2pkh]), hash160(pub)));
    case 'p2sh-p2wpkh': return base58check.encode(concat(new Uint8Array([n.p2sh]), hash160(concat(new Uint8Array([0x00, 0x14]), hash160(pub)))));
    case 'p2wpkh': return bech32.encode(n.hrp, [0, ...bech32.toWords(hash160(pub))]);
    case 'p2tr': return bech32m.encode(n.hrp, [1, ...bech32m.toWords(taprootTweakedKey(pub.slice(1), null))]);
  }
  throw new Error('unknown script ' + script);
}

/* ---------------- descriptors (Bitcoin Core checksum) ---------------- */
const INPUT_CHARSET = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(c, val) { const c0 = c >> 35n; c = ((c & 0x7ffffffffn) << 5n) ^ BigInt(val); if (c0 & 1n) c ^= 0xf5dee51989n; if (c0 & 2n) c ^= 0xa9fdca3312n; if (c0 & 4n) c ^= 0x1bab10e32dn; if (c0 & 8n) c ^= 0x3706b1677an; if (c0 & 16n) c ^= 0x644d626ffdn; return c; }
export function descChecksum(s) {
  let c = 1n, cls = 0, n = 0;
  for (const ch of s) { const pos = INPUT_CHARSET.indexOf(ch); if (pos < 0) return ''; c = polymod(c, pos & 31); cls = cls * 3 + (pos >> 5); if (++n === 3) { c = polymod(c, cls); cls = 0; n = 0; } }
  if (n > 0) c = polymod(c, cls);
  for (let j = 0; j < 8; j++) c = polymod(c, 0);
  c ^= 1n; let r = ''; for (let j = 0; j < 8; j++) r += CHECKSUM_CHARSET[Number((c >> (5n * BigInt(7 - j))) & 31n)];
  return r;
}
// Single-key descriptor with key origin and checksum.
export function descriptor(script, originFp, originPath, xpub, tail) {
  const key = `[${originFp}${originPath}]${xpub}${tail}`;
  const inner = { p2pkh: `pkh(${key})`, 'p2sh-p2wpkh': `sh(wpkh(${key}))`, p2wpkh: `wpkh(${key})`, p2tr: `tr(${key})` }[script];
  if (!inner) throw new Error('unknown script ' + script);
  return inner + '#' + descChecksum(inner);
}

/* ---------------- BIP85 child phrases ---------------- */
export const BIP85_LANG = { english: 0, japanese: 1, korean: 2, spanish: 3, simplifiedChinese: 4, traditionalChinese: 5, french: 6, italian: 7, czech: 8, portuguese: 9 };
export const bip85Path = (lang, words, index) => [83696968, 39, BIP85_LANG[lang], words, index].map((i) => i + H);
// The child phrase's entropy: HMAC-SHA512("bip-entropy-from-k", k) at m/83696968'/39'/lang'/words'/index', truncated to the word count.
export function bip85Entropy(root, lang, words, index) {
  const node = deriveIdx(root, bip85Path(lang, words, index));
  return hmac(sha512, new TextEncoder().encode('bip-entropy-from-k'), node.privateKey).slice(0, words * 4 / 3);
}

/* ---------------- SeedQR ---------------- */
// SeedQR is defined on the English wordlist only: a code made from another language's word positions restores the English
// phrase with the same entropy, which is a different wallet. So there is no payload for any other list.
export const seedQrSupported = (wl) => wl === english;
const latin1 = (bytes) => Array.from(bytes, (b) => String.fromCharCode(b)).join('');
const latin1Encoder = (t) => Uint8Array.from(t, (c) => c.charCodeAt(0));
// Standard: each word's index as four digits. Compact: the raw entropy bytes. Returns [text, qr options] or null.
export function seedQrPayload(words, wl, format) {
  if (!seedQrSupported(wl)) return null;
  return format === 'standard'
    ? [words.map((w) => String(wl.indexOf(w)).padStart(4, '0')).join(''), { encoding: 'numeric' }]
    : [latin1(bip39.mnemonicToEntropy(words.join(' '), wl)), { encoding: 'byte', textEncoder: latin1Encoder }];
}
