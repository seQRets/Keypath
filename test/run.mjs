// Test vectors for KeyPath. Run with `npm test` (builds first, then checks dist/lib.bundle.js).
import { readFileSync } from 'node:fs';
import * as btcSigner from '@scure/btc-signer'; // test-only reference implementation, not bundled
import decodeQR from 'qr/decode.js'; // test-only: read back the codes the bundle draws
const BTC = new Function(readFileSync(new URL('../dist/lib.bundle.js', import.meta.url), 'utf8') + '; return BTC;')();
const { bip39, wordlists, HDKey, schnorr, secp256k1, hash160, base58check, bech32, bech32m, hex, slip39, entropy, multisig, keys } = BTC;
const en = wordlists.english.words;
let pass = 0, fail = 0;
const check = (name, got, want) => { if (got === want) pass++; else { fail++; console.log(`FAIL ${name}\n  got:  ${got}\n  want: ${want}`); } };

/* ---- dice entropy: hardware-wallet convention when a word count is chosen ---- */
const phraseFrom = (rolls, len, type) => { const e = entropy.entropyFromString(rolls, type); const r = entropy.entropyBits(e, len); return r.entBytes ? bip39.entropyToMnemonic(r.entBytes, en) : null; };
const A = '5455166441346642362333165523212234151363253263223232553225134324163321663414';
check('A dice 12 words', phraseFrom(A, '12'), 'youth spot place private target office ice spike brave ginger improve shy');
check('A dice 15 words', phraseFrom(A, '15'), 'youth spot place private target office ice spike brave ginger improve shop security awesome rather');
check('A dice 18 words', phraseFrom(A, '18'), 'youth spot place private target office ice spike brave ginger improve shop security awesome raw melt charge beef');
check('A dice raw (unbiased base-6, no hash)', phraseFrom(A, 'raw'), 'document lift cool oven hen right vault roof voice review weekend grab');
const B = '123456'.repeat(9);
check('B dice 12 words (myseedphrase.app self-test)', phraseFrom(B, '12'), 'universe intact render tank net oval paddle thought trick movie chimney bullet');
const C = '123456'.repeat(16) + '1234';
check('C dice 21 words', phraseFrom(C, '21'), 'tornado cactus wheel picture target finish home neither trend picture shoulder endless deputy glide open oxygen another ability forum swear search');
check('C dice 24 words', phraseFrom(C, '24'), 'tornado cactus wheel picture target finish home neither trend picture shoulder endless deputy glide open oxygen another ability forum swear side alcohol devote random');
// digits 0-5 are base 6, not dice: hashed over cleanStr as typed
const A0 = A.replace(/6/g, '0');
check('A with 6->0 auto-detects base 6', entropy.entropyFromString(A0).base.str, 'base 6');
check('A with 6->0, 12 words (base 6 path)', phraseFrom(A0, '12'), 'rent chase subway they force exact hungry seed powder rice quiz spend');
check('A with 6->0, raw (base 6 path)', phraseFrom(A0, 'raw'), 'document lift cool oven hen right vault roof voice review weekend grab');
check('dice hashStr is the rolls as typed', entropy.entropyFromString(A).hashStr, A);
check('dice type label', entropy.entropyFromString(A).base.str, 'base 6 (dice)');
check('non-dice hashStr equals cleanStr', entropy.entropyFromString('4187a8bfd9c0ffee').hashStr, entropy.entropyFromString('4187a8bfd9c0ffee').cleanStr);
// event encodings
check('dice raw bits', entropy.entropyFromString('62535634').binaryStr, '0010111100110');
check('cards bits', entropy.entropyFromString('ahqs9dtc').binaryStr, '11010101010101001');
check('cards cleanStr', entropy.entropyFromString('ahqs9dtc').cleanStr, 'A♥ Q♠ 9♦ T♣');
check('base10 bits', entropy.entropyFromString('90834528').binaryStr, '100000111001010100');
check('auto hex', entropy.entropyFromString('4187a8bfd9').base.str, 'hexadecimal');
check('auto binary', entropy.entropyFromString('101010011').base.str, 'binary');

/* ---- BIP32/44/49/84/86 (abandon x11 about) ---- */
const seed = bip39.mnemonicToSeedSync('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', '');
const root = HDKey.fromMasterSeed(seed);
const cat = (...a) => new Uint8Array(a.flatMap((x) => [...x]));
const p2tr = (pub) => { const x = pub.slice(1); const P = schnorr.utils.lift_x(BigInt('0x' + hex.encode(x))); const t = schnorr.utils.taggedHash('TapTweak', x); return bech32m.encode('bc', [1, ...bech32m.toWords(schnorr.utils.pointToBytes(P.add(secp256k1.Point.BASE.multiply(BigInt('0x' + hex.encode(t))))))]); };
check('fingerprint', root.fingerprint.toString(16).padStart(8, '0'), '73c5da0a');
check('BIP44', base58check.encode(cat([0], hash160(root.derive("m/44'/0'/0'/0/0").publicKey))), '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');
check('BIP49', base58check.encode(cat([5], hash160(cat([0, 0x14], hash160(root.derive("m/49'/0'/0'/0/0").publicKey))))), '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');
check('BIP84', bech32.encode('bc', [0, ...bech32.toWords(hash160(root.derive("m/84'/0'/0'/0/0").publicKey))]), 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
check('BIP86', p2tr(root.derive("m/86'/0'/0'/0/0").publicKey), 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');

/* ---- multisig (BIP48 / BIP67 / descriptors); addresses cross-checked against an independent Python implementation ---- */
{
  const H = 0x80000000, netM = { hrp: 'bc', p2sh: 5 };
  const cos = [0, 1, 2].map((a) => multisig.cosignerFromNode(root, [48 + H, 0 + H, a + H, 2 + H]));
  check('BIP48 cosigner xpub (account 0, P2WSH)', keys.serExt(cos[0].node, 0x0488b21e, false), 'xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf');
  check('BIP48 Zpub prefix', keys.serExt(cos[0].node, multisig.MS_VERSIONS.mainnet.p2wsh.pub, false).slice(0, 4), 'Zpub');
  check('2-of-3 P2WSH address 0/0', multisig.multisigAddress(2, cos, 'p2wsh', 0, 0, netM), 'bc1q2sz6vvu6k7y9gtc6kfgfe0p6xkhmvmdlu97eecjkykpdktvps08scdjgr5');
  check('2-of-3 P2SH-P2WSH address 1/3', multisig.multisigAddress(2, cos, 'p2sh-p2wsh', 1, 3, netM), '3AdiZaJHF2NREUYbbhewvYWKgQ2d5zAqUz');
  check('BIP67: key order does not matter', multisig.multisigAddress(2, [...cos].reverse(), 'p2wsh', 0, 0, netM), multisig.multisigAddress(2, cos, 'p2wsh', 0, 0, netM));
  const d = multisig.buildDescriptors(2, cos, 'p2wsh', 0x0488b21e);
  check('descriptor form', d.combined.slice(0, 41), 'wsh(sortedmulti(2,[73c5da0a/48h/0h/0h/2h]');
  check('descriptor checksum', d.combined.split('#')[1], keys.descChecksum(d.combined.split('#')[0]));
  check('descriptor checksum reference (Core docs)', keys.descChecksum('wpkh([d34db33f/84h/0h/0h]xpub6DJ2dNUysrn5Vt36jH2KLBT2i1auw1tTSSomg8PhqNiUtx8QX2SvC9nrHu81fT41fvDUnhMjEzQgXnQjKEu3oaqMSzhSrHMxyyoEAmUHQbY/0/*)'), 'cjjspncu');
  const table = [{ net: 'mainnet', private: 0x0488ade4, public: 0x0488b21e }];
  const cc = multisig.coldcardConfig('KeyPath 2of3', 2, cos, 'p2wsh', 0x0488b21e);
  const back = multisig.parseCosigners(cc, table);
  check('setup file round trip: keys', back.cosigners.length, 3);
  check('setup file round trip: policy', back.meta.threshold, 2);
  check('setup file round trip: address', multisig.multisigAddress(2, back.cosigners, 'p2wsh', 0, 0, netM), 'bc1q2sz6vvu6k7y9gtc6kfgfe0p6xkhmvmdlu97eecjkykpdktvps08scdjgr5');
  const lines = cos.map((c) => `[${c.fp}${c.path}]${keys.serExt(c.node, 0x0488b21e, false)}`).join('\n');
  const back2 = multisig.parseCosigners(lines, table);
  check('origin lines round trip', back2.cosigners.map((c) => c.path).join(','), '/48h/0h/0h/2h,/48h/0h/1h/2h,/48h/0h/2h/2h');
  check('validate: too few keys', multisig.validate(2, cos.slice(0, 1), 'mainnet').some((p) => p.level === 'bad'), true);
  check('validate: duplicate key', multisig.validate(2, [cos[0], cos[0]], 'mainnet').some((p) => p.text.includes('twice')), true);
  check('validate: ok', multisig.validate(2, cos, 'mainnet').filter((p) => p.level === 'bad').length, 0);
  // the same private key behind a relabelled xpub (other depth, parent fingerprint, index) or another chain code must still
  // count as a duplicate: otherwise one party holds two of the keys while the wallet looks like 2 of 3
  const relabel = (c, chainCode) => ({ ...c, fp: 'deadbeef', node: new HDKey({ publicKey: c.node.publicKey, chainCode: chainCode || c.node.chainCode, depth: 3, index: 7 + H, parentFingerprint: 0x12345678 }) });
  check('validate: relabelled duplicate key', multisig.validate(2, [cos[0], cos[1], relabel(cos[1])], 'mainnet').some((p) => p.level === 'bad' && p.text.includes('twice')), true);
  check('validate: duplicate key with another chain code', multisig.validate(2, [cos[0], cos[1], relabel(cos[1], new Uint8Array(32).fill(7))], 'mainnet').some((p) => p.level === 'bad' && p.text.includes('twice')), true);
  check('validate: P2WSH keys under P2TR warn', multisig.validate(2, cos, 'mainnet', 'p2tr').some((p) => p.text.includes('BIP48 path for P2WSH')), true);
  check('validate: P2WSH keys under P2WSH do not', multisig.validate(2, cos, 'mainnet', 'p2wsh').some((p) => p.text.includes('BIP48 path')), false);

  /* ---- Taproot multisig (BIP48 3', tr(NUMS, sortedmulti_a)); addresses cross-checked against @scure/btc-signer ---- */
  const tr = [0, 1, 2].map((a) => multisig.cosignerFromNode(root, [48 + H, 0 + H, a + H, 3 + H]));
  check('BIP48 cosigner xpub (account 0, P2TR)', keys.serExt(tr[0].node, 0x0488b21e, false), 'xpub6DkFAXWQ2dHxr7LX1ByDVebj6u3C5KSKTVXWkiVKb3tdYfh9t7FhXzvUVSxNSikoVTRb2bGjvYoW8PqYBReMeswi3megtqDwRCeVs3vxMeH');
  check('NUMS key matches btc-signer', multisig.NUMS_HEX, hex.encode(btcSigner.TAPROOT_UNSPENDABLE_KEY));
  check('2-of-3 P2TR address 0/0', multisig.multisigAddress(2, tr, 'p2tr', 0, 0, netM), 'bc1pwwej59cyn4zmnp3pyjdmjtdn8ag9hm2wqhfc28tm7ntegzfcmzqst9w59z');
  check('2-of-3 P2TR address 0/1', multisig.multisigAddress(2, tr, 'p2tr', 0, 1, netM), 'bc1pealw8edu2t2hcwhehmts5hcqekf29qn6pluh3g574wjjgj5tvmhssmv6yd');
  check('2-of-3 P2TR address 1/0', multisig.multisigAddress(2, tr, 'p2tr', 1, 0, netM), 'bc1py9ncpfnn27uegp5p7xm9jveph2khcc05fv0fgx9ljj663cm3vrzsv3v7l6');
  check('2-of-3 P2TR address 1/7', multisig.multisigAddress(2, tr, 'p2tr', 1, 7, netM), 'bc1pnf8plqfdn5tt8q5jdq456t7y3rt0nse4awqk69f98zm5rgwvfmpqsu8dwu');
  check('2-of-3 P2TR testnet address 0/0', multisig.multisigAddress(2, tr, 'p2tr', 0, 0, { hrp: 'tb' }), 'tb1pwwej59cyn4zmnp3pyjdmjtdn8ag9hm2wqhfc28tm7ntegzfcmzqsudcmld');
  // live comparison with btc-signer's p2tr(NUMS, [multi_a leaf]) on x-only-sorted keys, including a leaf longer than 252 bytes (5-of-9)
  const xsort = (a, b) => { for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
  const refTr = (k, cs, chain, idx, network) => btcSigner.p2tr(undefined, btcSigner.p2tr_ms(k, cs.map((c) => c.node.deriveChild(chain).deriveChild(idx).publicKey.slice(1)).sort(xsort)), network).address;
  for (const [chain, idx] of [[0, 0], [0, 1], [1, 0], [1, 7], [0, 23]]) check(`btc-signer P2TR ${chain}/${idx}`, multisig.multisigAddress(2, tr, 'p2tr', chain, idx, netM), refTr(2, tr, chain, idx));
  const tr9 = Array.from({ length: 9 }, (_, a) => multisig.cosignerFromNode(root, [48 + H, 0 + H, a + H, 3 + H]));
  check('btc-signer 5-of-9 P2TR (leaf > 252 bytes)', multisig.multisigAddress(5, tr9, 'p2tr', 0, 0, netM), refTr(5, tr9, 0, 0));
  check('btc-signer P2TR testnet', multisig.multisigAddress(2, tr, 'p2tr', 0, 0, { hrp: 'tb' }), refTr(2, tr, 0, 0, btcSigner.TEST_NETWORK));
  check('sortedmulti_a: key order does not matter', multisig.multisigAddress(2, [tr[2], tr[0], tr[1]], 'p2tr', 0, 0, netM), multisig.multisigAddress(2, tr, 'p2tr', 0, 0, netM));
  check('multi_a leaf script 2-of-3', hex.encode(multisig.multiAScript(2, tr.map((c) => c.node.deriveChild(0).deriveChild(0).publicKey))).replace(/^20[0-9a-f]{64}ac20[0-9a-f]{64}ba20[0-9a-f]{64}ba529c$/, 'shape-ok'), 'shape-ok');
  // BIP341 wallet test vectors (single-leaf trees): leaf hash and tweak
  for (const [ipk, script, spk] of [
    ['187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27', '20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac', '5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3'],
    ['93478e9488f956df2396be2ce6c5cced75f900dfa18e7dabd2428aae78451820', '20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac', '5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e'],
  ]) check(`BIP341 vector ${ipk.slice(0, 8)}`, '5120' + hex.encode(keys.taprootTweakedKey(hex.decode(ipk), multisig.tapLeafHash(hex.decode(script)))), spk);
  const dt = multisig.buildDescriptors(2, tr, 'p2tr', 0x0488b21e);
  check('P2TR descriptor form', dt.combined.startsWith(`tr(${multisig.NUMS_HEX},sortedmulti_a(2,[73c5da0a/48h/0h/0h/3h]xpub`), true);
  check('P2TR descriptor combined', dt.combined, 'tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,[73c5da0a/48h/0h/0h/3h]xpub6DkFAXWQ2dHxr7LX1ByDVebj6u3C5KSKTVXWkiVKb3tdYfh9t7FhXzvUVSxNSikoVTRb2bGjvYoW8PqYBReMeswi3megtqDwRCeVs3vxMeH/<0;1>/*,[73c5da0a/48h/0h/1h/3h]xpub6DzhyrnFFYQ1KXnhK7D7U1sD9jf9Cq2E5Ut5HhXdXZFVgEpjz4jNsvEnL1FzP2p4RkMW7MTJC7GWK8CqEWdZsM4XR7Yn8BbbUieRkaTntL2/<0;1>/*,[73c5da0a/48h/0h/2h/3h]xpub6EGx8sPr9FxPQtmPagzaNqpcvG1JsN9m9tFyimaK4tUdfx3kxmJ76M25uDyZVD1mvrH8H1UcX24dVWLEqa51Li5x39WGpWc2eG2jTZdMzrR/<0;1>/*))#e47ahyq5');
  for (const [k, v] of Object.entries(dt)) check(`P2TR descriptor checksum verifies (${k})`, v.split('#')[1], keys.descChecksum(v.split('#')[0]));
  check('P2TR receive descriptor tail', dt.receive.includes('/0/*))#'), true);
  const cct = multisig.coldcardConfig('KeyPath 2of3 tr', 2, tr, 'p2tr', 0x0488b21e);
  check('setup file Format: P2TR', cct.includes('\nFormat: P2TR\n'), true);
  const backT = multisig.parseCosigners(cct, table);
  check('setup file round trip: P2TR script', backT.meta.script, 'p2tr');
  check('setup file round trip: P2TR address', multisig.multisigAddress(2, backT.cosigners, 'p2tr', 0, 0, netM), 'bc1pwwej59cyn4zmnp3pyjdmjtdn8ag9hm2wqhfc28tm7ntegzfcmzqst9w59z');
}

/* ---- QR codes (paulmillr/qr): SeedQR payloads round-trip through the library's own decoder ---- */
{
  const { encodeQR } = BTC;
  const B = 2; // the library draws its 2-module quiet zone into raw output too
  const toImage = (m, px = 4, pad = 4) => { const n = m.length, w = (n + 2 * pad) * px, data = new Uint8ClampedArray(w * w * 4).fill(255); for (let y = 0; y < w; y++) for (let x = 0; x < w; x++) { const my = Math.floor(y / px) - pad, mx = Math.floor(x / px) - pad; if (my >= 0 && my < n && mx >= 0 && mx < n && m[my][mx]) { const i = (y * w + x) * 4; data[i] = data[i + 1] = data[i + 2] = 0; } } return { width: w, height: w, data }; };
  const words = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'.split(' ');
  const digits = words.map((w) => String(en.indexOf(w)).padStart(4, '0')).join('');
  const std = encodeQR(digits, 'raw', { ecc: 'low', encoding: 'numeric', border: B });
  check('Standard SeedQR (12 words) is a 25×25 code', std.length - 2 * B, 25);
  check('Standard SeedQR decodes to the 48 digits', decodeQR(toImage(std)), digits);
  const ent = bip39.mnemonicToEntropy(words.join(' '), en);
  const l1 = Array.from(ent, (b) => String.fromCharCode(b)).join('');
  const compact = encodeQR(l1, 'raw', { ecc: 'low', encoding: 'byte', border: B, textEncoder: (t) => Uint8Array.from(t, (c) => c.charCodeAt(0)) });
  check('Compact SeedQR (16 bytes) is a 21×21 code', compact.length - 2 * B, 21);
  const back = decodeQR(toImage(compact));
  check('Compact SeedQR decodes to the entropy bytes', Array.from(back, (c) => c.charCodeAt(0)).map((b) => b.toString(16).padStart(2, '0')).join(''), hex.encode(ent));
  const dice = '5455166441346642362333165523212234151363253263223232553225134324163321663414';
  check('Entropy QR decodes to the typed rolls', decodeQR(toImage(encodeQR(dice, 'raw', { ecc: 'low', border: B }))), dice);
  check('SVG output is an svg element', encodeQR(dice, 'svg', { ecc: 'low', border: 2 }).startsWith('<svg'), true);
}

/* ---- keys.js: the page's own single-key functions against the official vectors ---- */
{
  const { NETS, H } = keys, mn = NETS.mainnet, tn = NETS.testnet;
  const r = HDKey.fromMasterSeed(seed), at = (p) => r.derive(p);
  // addresses (BIP44/49/84/86 test vectors, mainnet and testnet)
  check('keys BIP44', keys.address(at("m/44'/0'/0'/0/0").publicKey, 'p2pkh', mn), '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');
  check('keys BIP49', keys.address(at("m/49'/0'/0'/0/0").publicKey, 'p2sh-p2wpkh', mn), '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf');
  check('keys BIP84', keys.address(at("m/84'/0'/0'/0/0").publicKey, 'p2wpkh', mn), 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  check('keys BIP84 change', keys.address(at("m/84'/0'/0'/1/0").publicKey, 'p2wpkh', mn), 'bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el');
  check('keys BIP86', keys.address(at("m/86'/0'/0'/0/0").publicKey, 'p2tr', mn), 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
  check('keys BIP86 index 1', keys.address(at("m/86'/0'/0'/0/1").publicKey, 'p2tr', mn), 'bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh');
  check('keys BIP44 testnet', keys.address(at("m/44'/1'/0'/0/0").publicKey, 'p2pkh', tn), 'mkpZhYtJu2r87Js3pDiWJDmPte2NRZ8bJV');
  check('keys BIP49 testnet', keys.address(at("m/49'/1'/0'/0/0").publicKey, 'p2sh-p2wpkh', tn), '2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2');
  check('keys BIP84 testnet', keys.address(at("m/84'/1'/0'/0/0").publicKey, 'p2wpkh', tn), 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl');
  // WIF and extended keys, including SLIP-132 prefixes
  check('keys WIF (BIP84 0/0)', keys.wif(at("m/84'/0'/0'/0/0").privateKey, mn), 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d');
  check('keys zpub (BIP84 account)', keys.serExt(at("m/84'/0'/0'"), mn.zpub, false), 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs');
  check('keys ypub (BIP49 account)', keys.serExt(at("m/49'/0'/0'"), mn.ypub, false), 'ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP');
  check('keys vpub (BIP84 testnet account)', keys.serExt(at("m/84'/1'/0'"), tn.zpub, false), 'vpub5Y6cjg78GGuNLsaPhmYsiw4gYX3HoQiRBiSwDaBXKUafCt9bNwWQiitDk5VZ5BVxYnQdwoTyXSs2JHRPAgjAvtbBrf8ZhDYe2jWAqvZVnsc');
  check('keys xprv/xpub decode round trip', keys.serExt(keys.decodeExtended(keys.serExt(at("m/84'/0'/0'"), mn.zprv, true), [{ net: 'mainnet', private: mn.zprv, public: mn.zpub }]).node, mn.zpub, false), keys.serExt(at("m/84'/0'/0'"), mn.zpub, false));
  // the Master key preset: path m is the root itself, at depth 0
  check('keys master xpub (path m)', keys.serExt(keys.deriveIdx(r, keys.parsePath('m')), mn.xpub, false), 'xpub661MyMwAqRbcFkPHucMnrGNzDwb6teAX1RbKQmqtEF8kK3Z7LZ59qafCjB9eCRLiTVG3uxBxgKvRgbubRhqSKXnGGb1aoaqLrpMBDrVxga8');
  check('keys master xprv (path m)', keys.serExt(r, mn.xprv, true), 'xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu');
  check('keys master depth', r.depth, 0);
  // descriptors
  const acct = keys.serExt(at("m/84'/0'/0'"), mn.xpub, false), dsc = keys.descriptor('p2wpkh', '73c5da0a', keys.pathToDesc(keys.parsePath("m/84'/0'/0'")), acct, '/0/*');
  check('keys descriptor form', dsc.split('#')[0], `wpkh([73c5da0a/84h/0h/0h]${acct}/0/*)`);
  check('keys descriptor checksum', dsc.split('#')[1], keys.descChecksum(dsc.split('#')[0]));
  check('keys descriptor P2TR form', keys.descriptor('p2tr', '73c5da0a', '/86h/0h/0h', 'X', '/0/*').split('#')[0], 'tr([73c5da0a/86h/0h/0h]X/0/*)');
  // paths and indexes
  check('parsePath hardened forms', JSON.stringify(keys.parsePath("m/84'/0h/0H/1")), JSON.stringify([84 + H, H, H, 1]));
  check('parsePath m alone', JSON.stringify(keys.parsePath('m')), '[]');
  check('parsePath refuses 2^31', keys.parsePath('m/2147483648'), null);
  check('parsePath accepts 2^31 - 1', JSON.stringify(keys.parsePath("m/2147483647'")), JSON.stringify([2147483647 + H]));
  check('parsePath refuses no m', keys.parsePath('84/0'), null);
  check('parsePathStr origin', JSON.stringify(keys.parsePathStr('/48h/0h/0h/2h')), JSON.stringify([48 + H, H, H, 2 + H]));
  check('parsePathStr refuses 2^31 (no silent hardening)', keys.parsePathStr('/48h/0h/0h/2147483650'), null);
  check('parsePathStr refuses a huge hardened step', keys.parsePathStr("m/4294967298h"), null);
  for (const [v, want] of [['', 0], [' 5 ', 5], ['2147483647', 2147483647], ['2147483648', null], ['-1', null], ['1e3', null], ['0x10', null], ['1.5', null], ['abc', null]]) check(`uint31 ${JSON.stringify(v)}`, keys.uint31(v), want);
  // BIP85 (BIP39 application) spec vectors
  const b85 = HDKey.fromExtendedKey('xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb');
  check('BIP85 12 words', bip39.entropyToMnemonic(keys.bip85Entropy(b85, 'english', 12, 0), en), 'girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose');
  check('BIP85 18 words', bip39.entropyToMnemonic(keys.bip85Entropy(b85, 'english', 18, 0), en), 'near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token');
  check('BIP85 24 words', bip39.entropyToMnemonic(keys.bip85Entropy(b85, 'english', 24, 0), en), 'puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano');
  check('BIP85 path', keys.bip85Path('english', 12, 0).map((i) => i - H).join('/'), '83696968/39/0/12/0');
  // SeedQR: English only
  const tw = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'.split(' ');
  check('SeedQR standard payload', keys.seedQrPayload(tw, en, 'standard')[0], '0000'.repeat(11) + '0003');
  check('SeedQR compact payload is the entropy', keys.seedQrPayload(tw, en, 'compact')[0].length, 16);
  const es = bip39.entropyToMnemonic(new Uint8Array(16), wordlists.spanish.words).split(' ');
  check('SeedQR refuses a Spanish phrase', keys.seedQrPayload(es, wordlists.spanish.words, 'standard'), null);
  check('SeedQR refuses a Spanish phrase (compact)', keys.seedQrPayload(es, wordlists.spanish.words, 'compact'), null);
}

/* ---- the multisig lab's written-out keys match their test seeds ---- */
{
  const app = readFileSync(new URL('../src/app.js', import.meta.url), 'utf8');
  const lab = [...app.matchAll(/\{ fp: '([0-9a-f]{8})', xpub: '(xpub[1-9A-HJ-NP-Za-km-z]+)' \}/g)].map((m) => [m[1], m[2]]);
  check('lab: three written-out keys', lab.length, 3);
  lab.forEach(([fp, xpub], k) => {
    const e = new Uint8Array(16); e[15] = k;
    const c = multisig.cosignerFromNode(HDKey.fromMasterSeed(bip39.mnemonicToSeedSync(bip39.entropyToMnemonic(e, en), '')), [48 + keys.H, keys.H, keys.H, 2 + keys.H]);
    check(`lab seed ${k + 1} fingerprint`, c.fp, fp);
    check(`lab seed ${k + 1} xpub`, keys.serExt(c.node, 0x0488b21e, false), xpub);
  });
}

/* ---- setup files: exact formats, checked policies, origins in range ---- */
{
  const H = keys.H, table = [{ net: 'mainnet', private: 0x0488ade4, public: 0x0488b21e }];
  const cos = [0, 1, 2].map((a) => multisig.cosignerFromNode(root, [48 + H, 0 + H, a + H, 2 + H]));
  const keyLines = cos.map((c) => `${c.fp}: ${keys.serExt(c.node, 0x0488b21e, false)}`).join('\n');
  const file = (fmt, pol = '2 of 3') => `Policy: ${pol}\nDerivation: m/48'/0'/0'/2'\nFormat: ${fmt}\n${keyLines}`;
  check('Format: P2SH (legacy) is refused', multisig.parseCosigners(file('P2SH'), table).errors.some((e) => e.includes('legacy P2SH')), true);
  check('Format: P2PKH is refused', multisig.parseCosigners(file('P2PKH'), table).errors.length, 1);
  check('Format: P2WSH-P2SH reads as nested', multisig.parseCosigners(file('P2WSH-P2SH'), table).meta.script, 'p2sh-p2wsh');
  check('Format: P2SH-P2WSH reads as nested', multisig.parseCosigners(file('P2SH-P2WSH'), table).meta.script, 'p2sh-p2wsh');
  check('Format: p2wsh (any case)', multisig.parseCosigners(file('p2wsh'), table).meta.script, 'p2wsh');
  check('Policy: 0 of 3 is refused', multisig.parseCosigners(file('P2WSH', '0 of 3'), table).errors.length, 1);
  check('Policy: 4 of 3 is refused', multisig.parseCosigners(file('P2WSH', '4 of 3'), table).errors.length, 1);
  check('Policy: unreadable is refused', multisig.parseCosigners(file('P2WSH', 'two of three'), table).errors.length, 1);
  const short = multisig.parseCosigners(file('P2WSH').split('\n').slice(0, -1).join('\n'), table);
  check('Policy 2 of 3 with two keys is refused', multisig.validate(short.meta.threshold, short.cosigners, 'mainnet', 'p2wsh', short.meta).some((p) => p.level === 'bad' && p.text.includes('policy')), true);
  const full = multisig.parseCosigners(file('P2WSH'), table);
  check('Policy 2 of 3 with three keys passes', multisig.validate(2, full.cosigners, 'mainnet', 'p2wsh', full.meta).filter((p) => p.level === 'bad').length, 0);
  const x0 = keys.serExt(cos[0].node, 0x0488b21e, false);
  check('origin index 2^31 or more is refused', multisig.parseCosigners(`[73c5da0a/48h/0h/0h/2147483650]${x0}`, table).errors.length, 1);
  check('trailing /5/* is refused', multisig.parseCosigners(`[73c5da0a/48h/0h/0h/2h]${x0}/5/*`, table).errors.length, 1);
  check('trailing /0/* is accepted', multisig.parseCosigners(`[73c5da0a/48h/0h/0h/2h]${x0}/0/*`, table).errors.length, 0);
  check('trailing /<0;1>/* is accepted', multisig.parseCosigners(`[73c5da0a/48h/0h/0h/2h]${x0}/<0;1>/*`, table).errors.length, 0);
  const noPath = multisig.parseCosigners(`${cos[0].fp}: ${x0}\n${cos[1].fp}: ${keys.serExt(cos[1].node, 0x0488b21e, false)}`, table);
  check('a key origin without its path warns', multisig.validate(2, noPath.cosigners, 'mainnet', 'p2wsh', noPath.meta).some((p) => p.text.includes('does not match its depth')), true);
  check('full key origins do not warn', multisig.validate(2, cos, 'mainnet', 'p2wsh').some((p) => p.text.includes('does not match its depth')), false);
  check('a pasted xprv is refused', multisig.validate(2, [{ ...cos[0], isPrivate: true }, cos[1]], 'mainnet', 'p2wsh').some((p) => p.level === 'bad' && p.text.includes('private key')), true);
  // mixed paths: every key gets its own Derivation line, so none inherits its neighbour's
  const mixed = [cos[0], { ...cos[1], path: '' }, cos[2]];
  const cfg = multisig.coldcardConfig('mixed', 2, mixed, 'p2wsh', 0x0488b21e);
  check('mixed paths: one Derivation line per key', (cfg.match(/^Derivation:/gm) || []).length, 3);
  check('mixed paths: round trip keeps each path', multisig.parseCosigners(cfg, table).cosigners.map((c) => c.path).join(','), '/48h/0h/0h/2h,,/48h/0h/2h/2h');
}

/* ---- card entropy: cards from one deck cannot repeat ---- */
{
  const deck = 'ac 2c 3c 4c 5c 6c 7c 8c 9c tc jc qc kc ad 2d 3d 4d 5d 6d 7d 8d 9d td';
  const e23 = entropy.entropyFromString(deck);
  check('23 distinct cards are 122 bits, not 131', entropy.fullBitsOf(e23.base), 122);
  check('23 distinct cards are too few for 12 hashed words', entropy.entropyBits(e23, '12').weak, true);
  check('one more card from the deck reaches 128 bits', entropy.moreEventsFor(e23.base, 128), 2);
  check('a repeated card counts every card in full', entropy.fullBitsOf(entropy.entropyFromString('ac ac').base), 11);
  check('52 distinct cards are log2(52!) bits', entropy.fullBitsOf(entropy.entropyFromString('a23456789tjqk'.split('').flatMap((r) => 'cdhs'.split('').map((s) => r + s)).join(' ')).base), 225);
  check('dice still count 2.58 bits a roll', entropy.fullBitsOf(entropy.entropyFromString('123456'.repeat(9)).base), 139);
}

/* ---- SLIP-39: a crafted share with a huge iteration exponent is refused before the slow work ---- */
{
  const [m] = slip39.generateMnemonics(1, 1, new Uint8Array(16), '', true, 0);
  const s = slip39.mnemonicToShare(m); s.iterationExponent = 15;
  const t0 = Date.now(); let err = '';
  try { slip39.combineMnemonics([slip39.shareToMnemonic(s)]); } catch (e) { err = e.message; }
  check('SLIP-39 exponent 15 is refused', err.includes('iteration exponent 15'), true);
  check('SLIP-39 exponent 15 is refused quickly', Date.now() - t0 < 1000, true);
}

/* ---- SLIP-39 official vectors ---- */
const vectors = JSON.parse(readFileSync(new URL('./slip39-vectors.json', import.meta.url), 'utf8'));
for (const [desc, mnemonics, secret] of vectors) {
  let got = null; try { got = hex.encode(slip39.combineMnemonics(mnemonics, 'TREZOR')); } catch (e) {}
  check(`SLIP-39 ${desc}`, got, secret || null);
  if (secret) for (const m of mnemonics) check(`SLIP-39 re-encode ${desc}`, slip39.shareToMnemonic(slip39.mnemonicToShare(m)), m);
}

/* ---- release notes: every release opens with the explanation and the bare hash ---- */
{
  const { releaseNotes, HASH_LINE } = await import('../release-notes.mjs');
  const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  const tag = 'v' + JSON.parse(read('../package.json')).version, sums = read('../dist/SHA256SUMS.txt'), log = read('../CHANGELOG.md');
  const hash = sums.split('\n').find((l) => l.endsWith('  keypath.html')).split(' ')[0];
  let notes = ''; try { notes = releaseNotes(tag, sums, log); } catch (e) { notes = 'ERROR ' + e.message; }
  check('release notes open with the explanation and the bare hash', notes.split('\n').slice(0, 5).join('\n'), [HASH_LINE, '', '```', hash, '```'].join('\n'));
  check('release notes carry the changelog for ' + tag, notes.includes('## What changed\n\n- '), true);
  let refused = false; try { releaseNotes('v0.0.0', sums, log); } catch (e) { refused = true; }
  check('release notes refuse a tag without a changelog entry', refused, true);
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
