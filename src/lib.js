// Bundle entry: exposes audited primitives (noble / scure) as window.BTC.
import * as bip39 from '@scure/bip39';
import { wordlist as english } from '@scure/bip39/wordlists/english.js';
import { wordlist as japanese } from '@scure/bip39/wordlists/japanese.js';
import { wordlist as spanish } from '@scure/bip39/wordlists/spanish.js';
import { wordlist as simplifiedChinese } from '@scure/bip39/wordlists/simplified-chinese.js';
import { wordlist as traditionalChinese } from '@scure/bip39/wordlists/traditional-chinese.js';
import { wordlist as french } from '@scure/bip39/wordlists/french.js';
import { wordlist as italian } from '@scure/bip39/wordlists/italian.js';
import { wordlist as korean } from '@scure/bip39/wordlists/korean.js';
import { wordlist as czech } from '@scure/bip39/wordlists/czech.js';
import { wordlist as portuguese } from '@scure/bip39/wordlists/portuguese.js';
import { HDKey } from '@scure/bip32';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bech32, bech32m, hex } from '@scure/base';
import * as keys from './keys.js';
const { base58check, hash160 } = keys;

export const wordlists = {
  english: { name: 'English', words: english },
  japanese: { name: '日本語', words: japanese, sep: '　' },
  spanish: { name: 'Español', words: spanish },
  simplifiedChinese: { name: '中文(简体)', words: simplifiedChinese },
  traditionalChinese: { name: '中文(繁體)', words: traditionalChinese },
  french: { name: 'Français', words: french },
  italian: { name: 'Italiano', words: italian },
  korean: { name: '한국어', words: korean },
  czech: { name: 'Čeština', words: czech },
  portuguese: { name: 'Português', words: portuguese },
};

export {
  bip39, HDKey, secp256k1, schnorr, sha256,
  base58check, bech32, bech32m, hex, hash160, keys,
};
import * as slip39 from './slip39.js';
export { slip39 };
import encodeQR from 'qr';
export { encodeQR };
import * as entropy from './entropy.js';
export { entropy };
import * as multisig from './multisig.js';
export { multisig };
