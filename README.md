# KeyPath

**BIP39 seed phrase generator with Shamir backup, multisig wallet builder and Taproot support, in one offline HTML file.**

**Use it online:** [seqrets.github.io/Keypath](https://seqrets.github.io/Keypath/) (for real funds, download the file and use it offline).

KeyPath is a complete offline Bitcoin seed workbench, from dice rolls and Shamir backups to Taproot addresses and multisig wallets. It began as a re-imagining of Ian Coleman's [BIP39 tool](https://github.com/iancoleman/bip39), keeping what that tool got right and improving the rest; see [Dice rolls](#dice-rolls) for one example. Download `dist/index.html`, move it to an offline computer, open it in a browser, and you have everything needed to create, inspect, back up and verify a Bitcoin seed phrase.

## Download and verify

1. Download `keypath.html` and `SHA256SUMS.txt` from the [latest release](https://github.com/seQRets/Keypath/releases/latest). (Do not use the browser's "Save page as" on the hosted page; browsers rewrite the file and change its hash.)
2. Check the hash. The expected value is at the top of the release notes, in a box whose copy button gives just the hash (the Assets list copies it with a `sha256:` prefix, which hash checkers reject), and in `SHA256SUMS.txt`:
   - macOS / Linux: `shasum -a 256 -c SHA256SUMS.txt` (or `shasum -a 256 keypath.html` and compare by eye)
   - Windows PowerShell: `Get-FileHash keypath.html` and compare with the line for keypath.html in `SHA256SUMS.txt`
3. Copy the file to a computer that is disconnected from the internet and open it there in a fresh browser profile with no extensions.

`dist/keypath.html` and `dist/index.html` in this repository are byte-identical to the release asset; `dist/SHA256SUMS.txt` is the committed hash.

## Features

- Generate 12/15/18/21/24-word phrases in all ten BIP39 languages, or type/paste an existing one (per-word validation, checksum check, automatic language detection, re-encode a phrase in another language)
- Optional BIP39 passphrase
- **SLIP-39 Shamir backup**: split the entropy behind the phrase into T-of-N share mnemonics (Trezor's standard, 20 or 33 words each, optional share passphrase, extendable flag), recover the exact BIP39 phrase from any threshold of shares, one-click test of a fresh share set; each share has a plain-text QR code, a PNG download and the same print card as the seeds, marked with its share set
- "Show entropy details" panel, ported from the original: entropy input (binary, base 6, dice, base 10, hex, playing cards) with the same debiased bit encoding, time-to-crack estimate, event count, bits per event, raw binary, checksum bits and word indexes. Generate fills the panel with the bytes it drew; a typed phrase shows its own entropy. Raw mode keeps only the unbiased bits per event (1.67 per die roll, so about 77 rolls for 12 words); fixed lengths hash the input and count the full 2.58 bits per roll, so 50 rolls suffice. Cards are counted as draws from one shuffled deck without replacement, so 23 cards give 122 bits and 52 cards give 225
- SeedQR export (Standard and Compact SeedQR, as read by SeedSigner, Krux, Sparrow and Passport; English phrases only, because the format is defined on the English word list and a code made from another language would restore a different wallet) shown in a modal, downloadable as a PNG or printed as a card: Print card asks for a flat portrait card with the code large or a fold-over landscape card (the code in the top-left quarter, folded in half twice to close it inside), then opens the print dialog in that orientation on any paper. Each multisig seed gets the same PNG and print card as any seed, naming no wallet, policy or seed number, and the multisig descriptor prints as a wallet-configuration card listing every seed's fingerprint; the entropy box has its own copy and plain-text QR buttons. QR codes also for the public values — account xpub, key with origin, multisig xpubs, descriptor and setup file — and a SeedQR for each seed created in the multisig card
- BIP39 seed, BIP32 root key, master fingerprint shown prominently. Paste an xprv/xpub (or ypub/zpub/tpub…) to derive from a key instead of a phrase
- Derivation tabs: BIP44 (P2PKH), BIP49 (P2SH-P2WPKH), BIP84 (P2WPKH), **BIP86 (P2TR Taproot, bech32m)**, **BIP48 (multisig cosigner key for P2WSH, P2SH-P2WSH or Taproot multisig, with Zpub/Ypub prefixes and the key-origin line)**, Master key (path m, for services that ask for the master xpub), and Custom (any path plus any script type, covering the original BIP32 and BIP141 tabs)
- Account extended keys with optional SLIP-132 prefixes (ypub/zpub/upub/vpub), extended keys at the derivation path
- Output descriptors with checksums for Bitcoin Core / Sparrow
- Address table with path / address / public key / WIF columns, hardened children, paging, click-to-copy, CSV download and copy of the columns that are switched on (private keys go into the file only when Include private keys is ticked; it is off by default and Clear all turns it off)
- **Multisig wallet builder** with Build and Restore tabs: build from the xpubs each device exported or create the seeds here (always in English); restore from any mix of seeds, xpubs and a setup file (each seed in its own card with an optional passphrase, hidden until revealed, derived at the BIP48 path for the chosen account and script type); pick the threshold and P2WSH, P2SH-P2WSH or **P2TR (Taproot multisig)**, and get the `sortedmulti` or `tr(NUMS, sortedmulti_a(…))` descriptor with checksum, a hardware-wallet setup file, and the wallet's first addresses for cross-device verification (BIP48, BIP67, BIP341)
- **Multisig lab**: a sandbox 2-of-3 built from the public test seeds where you tick which seeds, xpubs and wallet configuration you still have and see whether the coins can be found and spent, to learn what a multisig backup must contain
- BIP85 child phrases (one master phrase, many independent child phrases by index)
- Bitcoin mainnet and testnet/signet, six themes chosen in the menu (Light, Paper, High contrast, Dark, Dim and Terminal; until one is chosen, the page follows the computer's light or dark setting), "Hide all private info" blur for screen sharing

One look across the themes: an amber → orange → red gradient on the brand mark, the title, primary actions, switches and step badges; the computer's own system fonts, with Avenir Next for the title; squared corners on every box and button. Dark is true black with glass cards; dim is warm charcoal with solid cards and a faint amber glow; light is white cards on an off-white page with an amber glow; paper is ruled notebook paper with a red header line, grain, uneven tone and a faint fold, anchored to the window so only the content scrolls; on wide screens the margins carry pencil marks (a key, a circled ₿, tally marks, two of three circles shaded), eraser patches, smudges and a large coffee-cup ring that runs under the cards; brown-black ink, dark-ink "?" buttons and underlined section headings; terminal is a green-phosphor screen, bright green monospace text on near-black with square corners and faint scanlines (kept out of the QR and print windows so codes scan clean); high contrast is black on white with black borders and no glow, shadows or gradients, every text colour at least 7:1 (WCAG AAA).

- Plain-language tooltips: a "?" beside every label that uses a technical term, plus a collapsible "KeyPath glossary" list. Both come from one glossary in `src/glossary.js`, so a definition is written once

## Project layout

- `dist/keypath.html` — the single-file application, the only file users need (`dist/index.html` is the identical copy GitHub Pages serves)
- `dist/SHA256SUMS.txt` — hash of the current build, for verification
- `.github/workflows/` — Pages deployment on every push, and a release on every `v*` tag that attaches `keypath.html` and `SHA256SUMS.txt`. Both first run a read-only job that installs from the lockfile, runs the tests, rebuilds and refuses to continue if the rebuilt `dist/` differs from the committed one; actions are pinned to commit hashes
- `src/` — page shell, markup, styles, application logic, glossary, SLIP-39 port, the library bundle entry, and `keys.js`, the one copy of the path, key, address, descriptor, BIP85 and SeedQR code shared by the page, the multisig module and the tests
- `build.mjs` — bundles the libraries with esbuild and assembles the single file

## Releasing

```bash
npm run build
git add -A && git commit -m "Release vX.Y.Z"
git tag vX.Y.Z && git push && git push --tags
```

The release workflow checks that the tag matches `package.json`, runs the tests, confirms the committed `dist/` is exactly what the source builds, verifies `dist/SHA256SUMS.txt` against `dist/keypath.html`, then creates the GitHub release with both files attached. Bump `version` in `package.json` first; it is stamped into the page footer.

## Build

```bash
npm install
npm run build
```

`src/slip39.js` is a port of the SLIP-39 reference implementation with the official 1024-word list embedded. `build.mjs` bundles `src/lib.js` (the [noble](https://paulmillr.com/noble/) and [scure](https://github.com/paulmillr/scure-bip39) libraries and the [qr](https://github.com/paulmillr/qr) encoder; see Libraries under Security for their audits) with esbuild and assembles `src/app.html`, `src/style.css`, `src/body.html`, `src/glossary.js` and `src/app.js` into `dist/index.html`. `src/keys.js` and `src/multisig.js` are bundled with the libraries.

## Dice rolls

Type your rolls into the entropy panel (digits 1 to 6; anything else is ignored). KeyPath hashes the rolls with SHA-256 exactly as typed, keeps the leading 128 to 256 bits for the word count chosen in the Words selector, and appends the BIP39 checksum. This is the convention followed by hardware wallets that accept dice, confirmed against a Krux device and against [myseedphrase.app](https://myseedphrase.app), which is the reference. A wallet that hashes dice the same way will reproduce the phrase. 50 rolls are enough for 12 words; 100 for 24.

The Mnemonic length menu can be switched to **Raw entropy (no hashing)**, an unbiased base-6 conversion that needs about 77 rolls for 12 words. No hardware wallet reproduces it, and the page says so when it is selected with dice.

## Security

- **No network.** A Content Security Policy in the page blocks every outbound connection (`default-src 'none'`, `connect-src 'none'`) and allows only the build's own inline scripts by SHA-256 hash, so an injected or modified script will not run. `referrer` is `no-referrer` and external links open in a new tab with `noopener noreferrer`.
- **No storage of secrets.** Only the theme and the tooltip preference are kept in `localStorage`. Secret fields turn off autocomplete, autocorrect, spell check and Grammarly, so the browser and its extensions are not invited to read or keep them. All fields are wiped on `pagehide`; anything pasted into a secret field is hidden before it is drawn on screen, even if it is incomplete or has a typo; private values also hide whenever a new real phrase or private key is generated or typed (the demo phrase stays visible), and again after five minutes idle. A private key pasted into the multisig xpubs box is refused and blurred.
- **Clipboard.** Copying a secret clears it from the clipboard after 60 seconds. Browsers only let a page write to the clipboard while it has focus, so if the page is in the background at that moment the clear happens as soon as it is focused again, and every copy notice says so. Copy buttons work while values are blurred, so a secret can be moved to a private place without being shown.
- **Hiding.** A hidden secret is never blurred itself: a blur keeps each word's length and outline, and with a 2,048-word list and a known font that is enough to match the words from a screenshot. Its text turns transparent and a strongly blurred paragraph of random letters shows instead, new on every load and the same length for every secret, so neither the words nor their lengths show. Printing the page leaves secrets and share words blank.
- **Saving the page.** "Save page as" writes every word, seed and key on screen into the saved file, hidden or not, so Cmd/Ctrl+S is stopped until Clear all has emptied the page. The browser's File menu cannot be stopped, and the page says so.
- **Frames and translation.** The page stays blank unless it is the top-level window (even in a sandboxed frame that blocks scripts), so another site cannot overlay or click-jack it. `translate="no"` keeps browser translation, which sends page text to a server, away from it.
- **Multisig keys.** Two xpubs with the same public key count as the same key however they are labelled (depth, parent fingerprint, index or chain code), so a setup file cannot give one party two of the keys.
- **XSS.** Every dynamic HTML insertion is escaped; the bundle contains no `eval` or `Function`.
- **Integrity.** `npm run build` writes `dist/SHA256SUMS.txt`. Tagging `vX.Y.Z` publishes a release whose assets are the committed file and that sums file; the workflow refuses to release if they disagree. Each release also carries a signed build attestation (Sigstore), so a download can be checked with `gh attestation verify keypath.html --repo seQRets/Keypath` without trusting the hash published next to it.
- **Out of scope.** Malware on the host, browser extensions, screen capture and clipboard sync are outside what a page can defend against; the page tells users to work offline in a fresh browser profile without extensions.

### Libraries

Everything cryptographic comes from Paul Miller's noble and scure libraries, chosen because they are small, dependency-free and independently audited. The QR encoder is by the same author. The audit list below is taken from each package's own README at the bundled version; the PDFs are in each package's `audit/` folder.

| Library | Used for | Audits |
|---|---|---|
| @noble/curves 2.4.0 | secp256k1 keys, Schnorr / Taproot tweaks | Trail of Bits, Feb 2023 (secp256k1 and the core modules) and Aug 2026 (everything); Cure53, Sep 2024; Kudelski, Sep 2023 |
| @noble/hashes 2.4.0 | SHA-256, SHA-512, HMAC, PBKDF2, RIPEMD-160 | Cure53, Jan 2022 (everything used here) |
| @scure/bip39 2.4.0 | phrases, checksums, seed derivation | Cure53, Jan 2022; author self-audit, Apr 2026 |
| @scure/bip32 2.4.0 | BIP32 keys and derivation paths | Cure53, Jan 2022; author self-audit, Apr 2026 |
| @scure/base 2.4.0 | base58check, bech32, bech32m, hex | Cure53, Jan 2022; author self-audit, Apr 2026 |
| qr 0.7.2 | SeedQR and entropy QR codes | Not independently audited. Zero dependencies, a few hundred lines, and it ships a decoder: the test suite reads every code the page draws back with it and checks the payload. A QR encoder never touches keys or randomness; a bug in it could only produce a code that fails to scan |

The SLIP-39 implementation is KeyPath's own port of the Trezor reference code, verified against all 45 official vectors. @scure/btc-signer is a test-only dependency used to cross-check Taproot multisig addresses; nothing of it is bundled.

## Tests

```bash
npm test
```

Builds, then runs the 231 checks in `test/run.mjs`: the key helpers in `src/keys.js` (BIP44/49/84/86 addresses on mainnet and testnet, WIF, SLIP-132 prefixes, master keys, descriptors, path and index parsing, BIP85 child phrases at 12, 18 and 24 words, SeedQR refusing non-English phrases), the multisig lab's written-out keys against their seeds, the setup-file rules, the card entropy counts, the dice vectors (hashed and raw), the event encodings for every input type, the BIP44/49/84/86 vectors, multisig (BIP48 keys, BIP67 sorting, P2WSH and P2SH-P2WSH addresses cross-checked against an independent Python implementation, Taproot multisig addresses cross-checked against `@scure/btc-signer` and the BIP341 wallet vectors, descriptor checksums, setup-file round trips), the QR codes (Standard and Compact SeedQR of the test phrase and an entropy string are encoded, then read back with the QR library's own decoder and checked for payload and symbol size), and all 45 official SLIP-39 vectors including share re-encoding.

## Verification

Address derivation was checked against the official test vectors in BIP44/49/84/86 (the `abandon … about` phrase), BIP85 (BIP39 application), the descriptor checksum example from Bitcoin Core's documentation, the BIP341 wallet test vectors (single-leaf script trees), `@scure/btc-signer` for Taproot multisig addresses (a test-only dependency; nothing of it is bundled), and all 45 SLIP-39 vectors from the trezor/python-shamir-mnemonic reference (the share encoder also reproduces every reference share string byte for byte).

## License

MIT. Cryptography by noble-curves, noble-hashes, scure-bip32, scure-bip39 and scure-base (MIT). QR codes by [paulmillr/qr](https://github.com/paulmillr/qr) (MIT), a zero-dependency encoder from the author of the noble and scure libraries; the test suite reads every code it draws back with the same library's decoder.
