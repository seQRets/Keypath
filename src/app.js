(() => {
'use strict';
const { bip39, wordlists, HDKey, sha256, hex, slip39, encodeQR, multisig, keys } = BTC;
// one copy of every key, path, address and descriptor helper, shared with the multisig module and the tests (src/keys.js)
const { H, MAX_INDEX, NETS, uint31, pathToString, pathToDesc, parsePath, deriveIdx, serExt, fpHex, seedQrPayload, seedQrSupported } = keys;
const $ = (id) => document.getElementById(id);
const nfkd = (s) => s.normalize('NFKD');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---------------- networks ---------------- */
// every extended-key version this page reads: plain and SLIP-132 single-key prefixes, then the multisig ones
const VERSION_TABLE = [];
for (const [netName, n] of Object.entries(NETS)) for (const [prv, pub] of [['xprv', 'xpub'], ['yprv', 'ypub'], ['zprv', 'zpub']]) VERSION_TABLE.push({ net: netName, private: n[prv], public: n[pub] });
for (const [netName, m] of Object.entries(multisig.MS_VERSIONS)) for (const v of Object.values(m)) VERSION_TABLE.push({ net: netName, private: v.prv, public: v.pub });

const TABS = {
  bip44: { purpose: 44, script: 'p2pkh', help: 'Legacy (P2PKH) addresses start with 1 (m or n on testnet); every wallet ever written understands them, but they pay the highest fees.' },
  bip49: { purpose: 49, script: 'p2sh-p2wpkh', help: 'SegWit wrapped in P2SH so that older wallets can pay to it; addresses start with 3 (2 on testnet).' },
  bip84: { purpose: 84, script: 'p2wpkh', help: 'Native SegWit (P2WPKH) addresses start with bc1q (tb1q on testnet); most wallets default to it, with lower fees than legacy.' },
  bip86: { purpose: 86, script: 'p2tr', help: 'Single-key Taproot (P2TR) addresses start with bc1p (tb1p on testnet) and are the cheapest, most private single-signature type. Bitcoin Core 22 and later, Sparrow, Ledger and Trezor support it.' },
  bip48: { purpose: 48, script: 'multisig', help: 'The seed\'s xpub for a multisig wallet: hand the line below to whoever sets up the wallet, or build it in the Multisig card.' },
  master: { help: 'The key at the top of the key tree. Some services, like BitGo, ask for its xpub when you supply your own backup key. Share it only for a seed used for nothing else.' },
  custom: { help: 'Any BIP32 path with any script type, covering the original tool\'s BIP32 and BIP141 tabs.' },
};

/* ---------------- state ---------------- */
const S = {
  net: 'mainnet', lang: 'english', prevLang: 'english', words: 12,
  phraseWords: [], phraseValid: false, seed: null,
  root: null, rootFromKey: false, rootPublicOnly: false, computedRootKey: '',
  tab: 'bip84', account: 0, change: 0, coin: 0, customPath: "m/0'/0", customScript: 'p2wpkh', slip132: false, origin: false,
  pathNode: null, pathIndices: null, script: 'p2wpkh',
  hardened: false, start: 0, count: 10, rows: [], renderToken: 0,
  shRecovered: null, // { phrase } from the Shamir recover panel, ready for "Use this phrase"
};
const net = () => NETS[S.net];

/* ---------------- small utils ---------------- */
let toastTimer;
// Save a blob under a file name through a temporary link.
function saveBlob(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }
// A copy button says "copied" for a moment.
function flashCopied(b) { b.classList.add('done'); b.textContent = 'copied'; setTimeout(() => { b.classList.remove('done'); b.textContent = 'copy'; }, 1100); }
function toast(msg, ms = 1400) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), ms); }
let clipTimer = null, clipPending = null; // clipPending: { text, due } while a copied secret still has to be cleared
// Secrets are cleared from the clipboard after 60 s, the way password managers do.
// The clipboard is read back only where reading is already allowed, so the clear never raises a permission prompt;
// elsewhere it cannot be checked, and the secret is assumed to still be there.
async function clipboardStillHolds(text) {
  try { const p = await navigator.permissions.query({ name: 'clipboard-read' }); if (p.state === 'granted') return (await navigator.clipboard.readText()) === text; } catch (e) {}
  return true;
}
// Browsers refuse clipboard writes while the page is not focused, and some only allow them right after a click or key press,
// which is exactly the moment a secret is being pasted into another app. A refused clear stays pending and is retried the
// next time the page is focused, shown or used, until it succeeds.
async function clipboardClearNow() {
  if (!clipPending || Date.now() < clipPending.due) return;
  const p = clipPending;
  try { if (await clipboardStillHolds(p.text)) await navigator.clipboard.writeText(' '); if (clipPending === p) clipPending = null; } catch (e) {}
}
function scheduleClipboardClear(text) {
  clearTimeout(clipTimer);
  clipPending = { text, due: Date.now() + 60000 };
  clipTimer = setTimeout(() => { clipTimer = null; clipboardClearNow(); }, 60000);
}
for (const ev of ['focus', 'pointerdown', 'keydown']) addEventListener(ev, clipboardClearNow, true);
document.addEventListener('visibilitychange', () => { if (!document.hidden) clipboardClearNow(); });
const CLIP_NOTE = 'the clipboard clears after 60 s, once this page has focus';
async function writeClipboard(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  try { const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove(); return ok; } catch (e) { return false; }
}
async function copyText(text, secret = false) {
  if (!text) return false;
  const ok = await writeClipboard(text);
  // a later copy of anything replaces the secret on the clipboard, so its pending clear is dropped and cannot wipe the new value
  if (ok) { if (secret) scheduleClipboardClear(text); else { clearTimeout(clipTimer); clipTimer = null; clipPending = null; } }
  return ok;
}
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
// Terminal boxes keep their copy button; the value lives in a span.val child.
function setBox(id, value, opts = {}) {
  const el = $(id); el.classList.remove('err');
  let v = el.querySelector('span.val');
  if (!v) { v = document.createElement('span'); v.className = 'val'; const ph = el.querySelector('span.ph'); if (ph) ph.remove(); el.appendChild(v); }
  if (value == null || value === '') { v.innerHTML = `<span class="ph">${esc(opts.empty || '—')}</span>`; el.dataset.value = ''; return; }
  if (opts.error) el.classList.add('err');
  v.textContent = value; el.dataset.value = opts.error ? '' : value;
}
function setMeter(id, html) { $(id).innerHTML = html; }
const count = (txt, cls = '') => `<span class="count ${cls}">${esc(txt)}</span>`;
const note = (txt) => `<span class="meter-note">${esc(txt)}</span>`;
const INDEX_ERR = `Use a whole number from 0 to ${MAX_INDEX}.`;

/* ---------------- keys & addresses (src/keys.js), on the selected network unless one is given ---------------- */
const address = (pub, script, n = net()) => keys.address(pub, script, n);
const wif = (priv, n = net()) => keys.wif(priv, n);
const descriptor = keys.descriptor;

/* ---------------- wordlists ---------------- */
const wordSets = {};
function wordSet(lang) { if (!wordSets[lang]) wordSets[lang] = new Set(wordlists[lang].words.map(nfkd)); return wordSets[lang]; }
function splitWords(raw) { return nfkd(raw).trim().toLowerCase().split(/\s+/).filter(Boolean); }
function detectLang(words) {
  for (const l of [S.lang, ...Object.keys(wordlists).filter((k) => k !== S.lang)]) if (words.every((w) => wordSet(l).has(w))) return l;
  return null;
}

/* ---------------- top-right menu ---------------- */
/* theme: until one is picked, the page follows the computer's light or dark setting live, and the picker lights Light or Dark
   to match; picking any theme in the menu saves it.
   Dim and Terminal are the dark theme with data-tone="dim" or "terminal"; Paper and High contrast are the light theme with data-tone="paper" or "contrast". */
const themeMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
const THEMES = ['light', 'paper', 'contrast', 'dark', 'dim', 'terminal'];
const TONES = { dim: 'dark', terminal: 'dark', paper: 'light', contrast: 'light' }; // each variant and the theme it builds on
function themeMode() { try { const s = localStorage.getItem('keypath-theme'); return THEMES.includes(s) ? s : 'system'; } catch (e) { return 'system'; } }
function applyTheme(mode) {
  // a downloaded copy (file:) defaults to dark: offline browsers often hide or block the system preference
  const base = TONES[mode] || mode;
  const dark = base === 'dark' || (base === 'system' && (location.protocol === 'file:' || (themeMedia && themeMedia.matches)));
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  if (TONES[mode]) document.documentElement.setAttribute('data-tone', mode); else document.documentElement.removeAttribute('data-tone');
  const shown = mode === 'system' ? (dark ? 'dark' : 'light') : mode; // following the computer: light up the theme it resolved to
  for (const b of $('themePick').querySelectorAll('.mode-btn')) b.setAttribute('aria-pressed', String(b.dataset.mode === shown));
  buildDecoys();
}
// What a hidden secret shows: a short paragraph of random letters under a strong blur, wrapped to the box's own width and
// in its own font, so it reads as blurred text. The letters are new on every load and the length is fixed (about two lines,
// one short line in a single-line field), so nothing about the real secret's words or length shows. The real text underneath
// turns transparent (style.css), so the blur never touches it: a blur of the real words keeps their lengths and outlines,
// enough to match them against the 2,048-word list. The Seed QR gets a blurred random code the same way.
const HIDDEN = '.sec-hidden .secret, .share.covered ol, .share.covered .share-pass input, .share.covered .rs-words';
// each box draws its own random words; newDecoys() throws them all away, so a fresh phrase also looks fresh while hidden
const decoyWords = (el) => {
  if (!el._decoy) {
    const r = new Uint32Array(400); crypto.getRandomValues(r); let i = 0; const next = (n) => r[i++] % n, out = [];
    for (let w = 0; w < 30; w++) { let t = ''; for (let k = 3 + next(6); k > 0; k--) t += String.fromCharCode(97 + next(26)); out.push(t); }
    el._decoy = out;
  }
  return el._decoy;
};
function newDecoys() {
  for (const el of document.querySelectorAll('[data-decoy-key]')) { delete el.dataset.decoyKey; el._decoy = null; }
  refreshDecoys();
}
const svgUrl = (svg) => `url("data:image/svg+xml,${encodeURIComponent(svg)}")`;
const svgSafe = (t) => t.replace(/[<>&"']/g, '');
let decoyInk = '#888', measure = null;
function decoyFor(el) {
  const cs = getComputedStyle(el), size = parseFloat(cs.fontSize) || 14, lh = parseFloat(cs.lineHeight) || size * 1.45;
  const padL = parseFloat(cs.paddingLeft) || 0, padR = parseFloat(cs.paddingRight) || 0, padT = parseFloat(cs.paddingTop) || 0;
  const width = el.clientWidth - padL - padR; if (width < 40) return null;
  measure = measure || document.createElement('canvas').getContext('2d');
  measure.font = `${size}px ${cs.fontFamily}`;
  const single = el.tagName === 'INPUT', budget = single ? 26 : 120; // characters of decoy, the same whatever the secret is
  const lines = [''], space = measure.measureText(' ').width; let used = 0, lineW = 0;
  for (const w of decoyWords(el)) {
    if (used >= budget) break;
    const ww = measure.measureText(w).width;
    if (lineW && lineW + space + ww > width) { if (single) break; lines.push(''); lineW = 0; }
    lines[lines.length - 1] += (lineW ? ' ' : '') + w; lineW += (lineW ? space : 0) + ww; used += w.length + 1;
  }
  const visible = Math.max(1, Math.floor((el.clientHeight - padT) / lh) || 1); lines.length = Math.min(lines.length, visible);
  const sd = (size * 0.42).toFixed(1), m = Math.ceil(size * 1.6), W = Math.ceil(width + 2 * m), H = Math.ceil(lines.length * lh + 2 * m);
  const text = lines.map((t, k) => `<text x='${m}' y='${(m + k * lh + lh * 0.72).toFixed(1)}' xml:space='preserve'>${svgSafe(t)}</text>`).join('');
  const fam = svgSafe(cs.fontFamily).replace(/,\s*/g, ',');
  return { img: svgUrl(`<svg xmlns='http://www.w3.org/2000/svg' width='${W}' height='${H}'><filter id='b' x='0' y='0' width='${W}' height='${H}' filterUnits='userSpaceOnUse'><feGaussianBlur stdDeviation='${sd}'/></filter><g filter='url(#b)' fill='${decoyInk}' fill-opacity='.8' font-family='${fam}' font-size='${size}'>${text}</g></svg>`), pos: `${(padL - m).toFixed(1)}px ${(padT - m).toFixed(1)}px` };
}
let decoyQueued = false;
function refreshDecoys() {
  if (decoyQueued) return; decoyQueued = true;
  requestAnimationFrame(() => {
    decoyQueued = false;
    for (const el of document.querySelectorAll(HIDDEN)) {
      const d = decoyFor(el), key = d ? d.img + d.pos : '';
      if (el.dataset.decoyKey === key) continue; el.dataset.decoyKey = key;
      if (d) { el.style.setProperty('--decoy-text', d.img); el.style.setProperty('--decoy-pos', d.pos); } else { el.style.removeProperty('--decoy-text'); el.style.removeProperty('--decoy-pos'); }
    }
  });
}
function buildDecoys() {
  decoyInk = getComputedStyle(document.documentElement).getPropertyValue('--ink').trim() || '#888';
  const r = new Uint32Array(640); crypto.getRandomValues(r);
  let cells = ''; for (let k = 0; k < 625; k++) if (r[k] & 1) cells += `<rect x='${(k % 25) * 8}' y='${Math.floor(k / 25) * 8}' width='8' height='8'/>`;
  document.documentElement.style.setProperty('--decoy-qr', svgUrl(`<svg xmlns='http://www.w3.org/2000/svg' width='200' height='200'><filter id='b'><feGaussianBlur stdDeviation='7'/></filter><g filter='url(#b)' fill='${decoyInk}' fill-opacity='.85'>${cells}</g></svg>`));
  for (const el of document.querySelectorAll('[data-decoy-key]')) delete el.dataset.decoyKey; // the ink changed: redraw them all
  refreshDecoys();
}
// redraw when something is hidden, a share appears, the theme changes or the window resizes
new MutationObserver(refreshDecoys).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['class'] });
new ResizeObserver(refreshDecoys).observe(document.body);
$('themePick').addEventListener('click', (e) => {
  const b = e.target.closest('.mode-btn'); if (!b) return;
  const mode = b.dataset.mode;
  try { localStorage.setItem('keypath-theme', mode); } catch (e2) {}
  applyTheme(mode);
});
if (themeMedia && themeMedia.addEventListener) themeMedia.addEventListener('change', () => { if (themeMode() === 'system') applyTheme('system'); });
applyTheme(themeMode()); // re-applied at boot so the theme is right even where storage is blocked (e.g. a downloaded file on file://)
/* every card that can show a secret hides on its own; the eye in its header toggles just that card, the menu item sets them all */
const SECRET_CARDS = ['phrase-card', 'shamir-card', 'seed-card', 'derivation-card', 'addresses-card', 'multisig-card'];
function allHidden() { return SECRET_CARDS.every((id) => $(id).classList.contains('sec-hidden')); }
function setCardHidden(id, on) {
  $(id).classList.toggle('sec-hidden', on);
  const b = $(id).querySelector('.barbtn.eye'); // the multisig card has no header eye: its seeds carry their own reveal buttons
  if (b) { b.setAttribute('aria-pressed', on); b.querySelector('span').textContent = on ? 'Reveal' : 'Hide'; }
  // hiding a card also covers the shares or seeds created in it; revealing them stays deliberate and per share
  if (on && id === 'shamir-card') shSharesCover(true);
  if (on && id === 'multisig-card') { msGenCover(true); msRsCover(true); }
  const all = allHidden();
  $('menuHide').setAttribute('aria-pressed', all); $('menuHide').querySelector('span').textContent = all ? 'Reveal private info' : 'Hide private info';
}
// an open QR window showing a secret (its eye is visible) counts as private info too: hiding everything covers it
function qrSecretRevealed() { return !$('qrModal').hidden && !$('qrEye').classList.contains('hidden') && !document.querySelector('.qr-stage').classList.contains('covered'); }
function setHidden(on) { for (const id of SECRET_CARDS) setCardHidden(id, on); if (on && qrSecretRevealed()) qrCover(true); }
document.querySelectorAll('.barbtn.eye').forEach((b) => b.addEventListener('click', () => {
  const card = b.closest('.console'); setCardHidden(card.id, !card.classList.contains('sec-hidden'));
}));
$('menuHide').addEventListener('click', () => setHidden(!allHidden()));
function menuOpen(open) { $('menuBtn').setAttribute('aria-expanded', open); $('menuPanel').hidden = !open; }
$('menuBtn').addEventListener('click', () => menuOpen($('menuPanel').hidden));
document.addEventListener('click', (e) => { if (!$('menuPanel').hidden && !e.target.closest('#menuWrap')) menuOpen(false); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('menuPanel').hidden) menuOpen(false); });
// Saving the page writes every phrase word, seed and key on screen into the saved file (hiding them does not change that), so
// Cmd/Ctrl+S only goes ahead once Clear all has emptied the page. The browser's File menu cannot be stopped; Your part says so.
function pageHoldsData() {
  return ['phrase', 'passphrase', 'entropy', 'shPass', 'shInput', 'shPassR', 'msKeys'].some((id) => $(id).value.trim() !== '')
    || $('rootOut').textContent.trim() !== '' || $('msGen').childElementCount > 0
    || [...$('msRs').querySelectorAll('input, textarea')].some((el) => el.value.trim() !== '');
}
document.addEventListener('keydown', (e) => {
  if (!((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 's') || !pageHoldsData()) return;
  e.preventDefault(); toast('Click Clear all before saving the page: saving now would write the keys on screen into the file.', 4500);
}, true);
$('menuPanel').querySelectorAll('a').forEach((a) => a.addEventListener('click', () => menuOpen(false)));
$('fpValue').addEventListener('click', async () => { if (S.root && (await copyText(fpHex(S.root)))) toast('Fingerprint copied'); });
$('phraseFpVal').addEventListener('click', async () => { if (S.root && (await copyText(fpHex(S.root)))) toast('Fingerprint copied'); });
$('pathOut').addEventListener('click', async () => { const p = $('pathOut').textContent; if (p.startsWith('m') && (await copyText(p))) toast('Path copied'); });
$('clearBtn').addEventListener('click', () => {
  clearSecrets();
  $('entropyLen').value = 'raw'; $('entropyType').value = 'auto'; entropyLenTouched = false; $('startIdx').value = '0';
  setHidden(false); toast('Everything on the page cleared'); // nothing private is left, so the blur comes off too
});
$('warnMore').addEventListener('click', () => { const open = $('warnDetail').hidden; $('warnDetail').hidden = !open; $('warnMore').setAttribute('aria-expanded', open); $('warnMore').textContent = open ? 'Show less' : 'Read more'; });
$('network').addEventListener('change', () => { S.net = $('network').value; S.coin = net().coin; $('coin').value = S.coin; slipUI(); rebuildRoot(); });
document.addEventListener('click', async (e) => {
  const btn = e.target.closest('.copy[data-copy]'); if (!btn) return; // share and seed cards carry their own copy handler
  const el = $(btn.dataset.copy); const v = el.dataset.value || '';
  if (!v) return toast('Nothing to copy');
  if (await copyText(v, el.classList.contains('secret'))) { flashCopied(btn); if (el.classList.contains('secret')) toast(`Copied · ${CLIP_NOTE}`); }
});
if (!(window.crypto && crypto.getRandomValues)) { $('rngWarn').classList.remove('hidden'); $('generateBtn').disabled = true; }

/* ---------------- entropy: see src/entropy.js ---------------- */
const { entropyFromString, entropyBits, fullBitsOf, fullBitsExact, oneDeck, moreEventsFor } = BTC.entropy;

function crackTime(bits, events) {
  // Attacker who knows the method, trying every possibility at 1e10 guesses per second.
  const seconds = Math.pow(2, bits) / 1e10;
  const r = (n) => Math.round(n);
  let t;
  if (seconds < 1) t = 'less than a second';
  else if (seconds < 60) t = `${r(seconds)} seconds`;
  else if (seconds < 3600) t = `${r(seconds / 60)} minutes`;
  else if (seconds < 86400) t = `${r(seconds / 3600)} hours`;
  else if (seconds < 2678400) t = `${r(seconds / 86400)} days`;
  else if (seconds < 32140800) t = `${r(seconds / 2678400)} months`;
  else if (seconds < 3214080000) t = `${r(seconds / 32140800)} years`;
  else t = 'centuries';
  const s = events.join('').toLowerCase();
  if (s.length >= 4) {
    if (new Set(s).size === 1) t += ' — repeats like "aaaa" are easy to guess';
    else { for (let l = 1; l <= s.length / 2; l++) { if (s.length % l === 0 && s === s.slice(0, l).repeat(s.length / l)) { t += ' — repeated patterns are easy to guess'; break; } } }
  }
  return t;
}
const spaceEvery11 = (b) => b.replace(/(.{11})/g, '$1 ').trim();
function checksumBits(entBytes) {
  const cs = entBytes.length * 8 / 32;
  return parseInt(hex.encode(sha256(entBytes)).slice(0, 2), 16).toString(2).padStart(8, '0').slice(0, cs);
}

// Rebuild the phrase from whatever is in the entropy box (user typed entropy).
// The entropy box stays readable while it is being typed by hand; the moment it holds enough for a phrase, everything private
// hides. It stays hidden if the phrase disappears again: only Reveal, Clear all and the demo ever uncover anything.
function setMnemonicFromEntropy() {
  const wasValid = S.phraseValid, before = lastValidPhrase;
  setMnemonicFromEntropyInner();
  if (isNewRealPhrase(wasValid, before)) setHidden(true);
}
function setMnemonicFromEntropyInner() {
  const raw = $('entropy').value;
  const typeSel = $('entropyType').value;
  const e = entropyFromString(raw, typeSel === 'auto' ? undefined : typeSel);
  // Until the user picks a mode, dice get hashed the way hardware wallets do (word count from the Words selector); everything else stays raw.
  if (!entropyLenTouched && e.binaryStr.length) { const want = e.base.str === 'base 6 (dice)' ? String(S.words) : 'raw'; if ($('entropyLen').value !== want) $('entropyLen').value = want; }
  const lenSel = $('entropyLen').value;
  $('diceRawNote').classList.toggle('hidden', !(lenSel === 'raw' && e.base.str === 'base 6 (dice)' && e.binaryStr.length));
  if (!e.binaryStr.length) { $('phrase').value = ''; renderEntropyDetails(e, null); onPhraseInput(true); return; }
  const r = entropyBits(e, lenSel);
  if (r.weak) {
    // A fixed word count with fewer real bits than it needs: no phrase until the threshold is reached, so nothing looks safer than it is.
    const need = parseInt(lenSel, 10) * 32 / 3, more = moreEventsFor(e.base, need);
    renderEntropyDetails(e, null, `${r.fullBits} of the ${need} bits needed for ${lenSel} words: about ${more} more ${(e.base.str === 'card' ? 'card' : e.base.str === 'base 6 (dice)' ? 'roll' : 'event') + (more === 1 ? '' : 's')}.`);
    $('phrase').value = ''; onPhraseInput(true); return;
  }
  if (!r.entBytes) {
    const hashedOk = r.fullBits >= 128;
    renderEntropyDetails(e, null, `Raw mode has ${Math.min(r.bits.length, r.fullBits)} usable bits and needs 128 for 12 words: about ${r.needMore} more ${e.base.str === 'card' ? 'cards' : 'events'}.` + (hashedOk ? ` Or choose "12 words" above: hashing counts every bit of the input, and its ${r.fullBits} bits are already enough.` : ''));
    $('phrase').value = ''; onPhraseInput(true); return;
  }
  $('phrase').value = bip39.entropyToMnemonic(r.entBytes, wordlists[S.lang].words);
  renderEntropyDetails(e, r.entBytes);
  onPhraseInput(true);
}
function filteredRow(e, filtered) {
  const discarded = filtered ? ' <span class="cs">(some characters were discarded)</span>' : '';
  if (e.base.str !== 'base 6 (dice)') return e.cleanHtml + discarded;
  const hashed = $('entropyLen').value !== 'raw';
  return hashed ? `${esc(e.hashStr)} <span class="cs">(rolls as typed; this is what is hashed)</span>${discarded}` : `${e.cleanHtml} <span class="cs">(each 6 written as 0 for the raw base-6 conversion)</span>${discarded}`;
}
function renderEntropyDetails(e, entBytes, error) {
  const el = $('entropyInfo');
  if (!e || !e.binaryStr.length) { el.innerHTML = ''; setMeter('entropyStatus', error ? count(error, 'bad') : ''); return; }
  const events = e.base.events;
  const rawNoSpaces = $('entropy').value.replace(/\s/g, ''); const filtered = rawNoSpaces.length !== e.cleanStr.replace(/\s/g, '').length && e.base.asInt !== 52;
  const rows = [
    ['Time to crack', crackTime(e.binaryStr.length, events), 'sans', 'crack'],
    ['Event count', events.length, '', 'events'],
    ['Entropy type', e.base.str, 'sans', 'etype'],
    ['Bits per event', `${e.bitsPerEvent.toFixed(2)} unbiased (raw mode) · ${(fullBitsExact(e.base) / events.length).toFixed(2)} full (hashed)${oneDeck(e.base) && events.length > 1 ? ', on average for cards from one deck' : ''}`, '', 'bitsper'],
    ['Raw entropy words', Math.floor(Math.min(e.binaryStr.length, fullBitsOf(e.base)) / 32) * 3, '', 'rawwords'],
    ['Total bits', `${e.binaryStr.length} unbiased · ${fullBitsOf(e.base)} full`, '', 'totalbits'],
    ['Filtered entropy', filteredRow(e, filtered), 'html', 'filtered'],
    ['Raw binary', spaceEvery11(e.binaryStr), '', 'rawbinary'],
  ];
  if (entBytes) {
    const words = splitWords($('phrase').value); const wl = wordlists[S.lang].words; // normalized like the phrase check, so capitals, accents and stray spaces still find their index
    rows.push(['Binary checksum', checksumBits(entBytes), '', 'checksumbits'], ['Word indexes', words.map((w) => wl.indexOf(w)).join(', '), '', 'indexes']);
  }
  const tipBtn = (k) => (k ? `<button type="button" class="tip" data-tip="${k}" aria-label="What does this mean?">?</button>` : '');
  const SECRET_ROWS = new Set(['filtered', 'rawbinary', 'checksumbits', 'indexes']); // these rows are the entropy in another form
  el.innerHTML = rows.map(([k, v, m, t]) => `<dt>${esc(k)}${tipBtn(t)}</dt><dd class="${m === 'sans' ? 'sans' : ''}${SECRET_ROWS.has(t) ? ' secret' : ''}">${m === 'html' ? v : esc(v)}</dd>`).join('');
  if (error) setMeter('entropyStatus', count(error, 'bad'));
  else {
    const hashed = $('entropyLen').value !== 'raw'; const shown = hashed ? fullBitsOf(e.base) : Math.min(e.binaryStr.length, fullBitsOf(e.base));
    const auto = hashed && e.base.str === 'base 6 (dice)' && !entropyLenTouched ? ' · dice hashed the way hardware wallets do; the word count follows the Words selector' : '';
    setMeter('entropyStatus', count(`${shown} bits${hashed ? ' (hashed)' : ''}`, shown >= 128 ? 'ok' : 'warn') + note((entBytes ? `${entBytes.length * 8} bits used → ${entBytes.length * 8 * 3 / 32} words` : '') + auto));
  }
}
// When the phrase itself is the source, show its entropy in the panel.
function setEntropyFromPhrase() {
  if (!S.phraseValid) { $('entropy').value = ''; renderEntropyDetails(null); return; }
  const ent = bip39.mnemonicToEntropy(S.phraseWords.join(' '), wordlists[S.lang].words);
  $('entropy').value = hex.encode(ent); $('entropyLen').value = 'raw';
  renderEntropyDetails(entropyFromString($('entropy').value, $('entropyType').value === 'auto' ? undefined : $('entropyType').value), ent);
}
$('showEntropy').addEventListener('click', () => { const on = $('showEntropy').getAttribute('aria-pressed') !== 'true'; $('showEntropy').setAttribute('aria-pressed', on); $('entropyPanel').classList.toggle('hidden', !on); $('showEntropy').textContent = on ? 'Hide entropy details' : 'Show entropy details'; });
$('entropy').addEventListener('input', debounce(setMnemonicFromEntropy, 200));
$('entropyType').addEventListener('change', setMnemonicFromEntropy);
let entropyLenTouched = false; // once the user picks a mode, stop choosing for them
$('entropyLen').addEventListener('change', () => { entropyLenTouched = true; setMnemonicFromEntropy(); });

/* ---------------- mnemonic ---------------- */
for (const [k, v] of Object.entries(wordlists)) {
  $('lang').insertAdjacentHTML('beforeend', `<option value="${k}">${esc(v.name)}</option>`);
  $('bip85Lang').insertAdjacentHTML('beforeend', `<option value="${k}">${esc(v.name)}</option>`);
}
$('lang').addEventListener('change', () => {
  S.lang = $('lang').value;
  if (S.phraseValid) {
    try { const ent = bip39.mnemonicToEntropy(S.phraseWords.join(' '), wordlists[S.prevLang].words); $('phrase').value = bip39.entropyToMnemonic(ent, wordlists[S.lang].words); } catch (e) {}
  }
  S.prevLang = S.lang; onPhraseInput();
  if ($('shInput').value.trim()) shamirRecover(); // recovered shares are spelled in the language chosen here
});
document.querySelectorAll('#wordCount button').forEach((b) => b.addEventListener('click', () => { markWordCount(+b.dataset.n); S.words = +b.dataset.n; if (!entropyLenTouched && $('entropy').value.trim() && entropyFromString($('entropy').value).base.str === 'base 6 (dice)') setMnemonicFromEntropy(); }));
function markWordCount(n) { document.querySelectorAll('#wordCount button').forEach((x) => x.setAttribute('aria-pressed', +x.dataset.n === n ? 'true' : 'false')); }
// the section picker under the title: go to the chosen section, then show the prompt again so the same one can be picked twice
$('jumpTo').addEventListener('change', (e) => {
  const id = e.target.value; e.target.value = '';
  if (id) { location.hash = ''; location.hash = id; }
});
$('generateBtn').addEventListener('click', () => {
  newDecoys();
  const strength = S.words * 32 / 3;
  const data = crypto.getRandomValues(new Uint8Array(strength / 8));
  $('phrase').value = bip39.entropyToMnemonic(data, wordlists[S.lang].words);
  // Like the original: show the drawn entropy, in raw mode, so the details panel describes this phrase.
  $('entropy').value = hex.encode(data); $('entropyLen').value = 'raw';
  renderEntropyDetails(entropyFromString($('entropy').value, $('entropyType').value === 'auto' ? undefined : $('entropyType').value), data);
  onPhraseInput(true);
  setHidden(true); // a freshly generated phrase is private from the first moment
});
// The moment a typed or pasted phrase becomes valid, or a different valid phrase replaces the one shown (a real phrase pasted
// over the demo, say), it is real money: hide everything private. The demo phrase stays visible.
let lastValidPhrase = ''; // the valid phrase last shown, kept by onPhraseInput
function isNewRealPhrase(wasValid, before) {
  if (!S.phraseValid) return false;
  const cur = S.phraseWords.join(' ');
  return cur !== DEMO_PHRASE && (!wasValid || cur !== before);
}
$('phrase').addEventListener('input', debounce(() => {
  const wasValid = S.phraseValid, before = lastValidPhrase; onPhraseInput(false);
  if (isNewRealPhrase(wasValid, before)) setHidden(true);
}, 220));
// A phrase typed by hand is private from its first letter, and a pasted one from the instant it lands, not 220 ms later.
// Only an empty box triggers this, so a deliberate Reveal while typing is not undone at the next keystroke.
$('phrase').addEventListener('input', () => {
  if (!S.phraseWords.length && $('phrase').value.trim() && splitWords($('phrase').value).join(' ') !== DEMO_PHRASE) setHidden(true);
});
// Paste guard. The handlers that read the boxes wait for a pause in typing, which would leave a pasted secret on screen until
// then. This one runs inside the input event itself, before the browser can draw the new text, for every box that can hold a
// secret. Anything that is not plain typing counts as a paste: drop, undo, autofill, dictation, text replacement. It does not
// wait for the secret to be valid, so half a phrase or a key with a typo hides too. Public text stays readable: the demo
// phrase, xpubs and setup files.
let lenBefore = null;
const boxText = (el) => (el.isContentEditable ? el.textContent : el.value);
const guardedBox = (t) => (t && t.closest ? t.closest('input.secret, textarea.secret, #rootOut, #msKeys, .rs-words, #msGen .share-pass input, #msRs .share-pass input') : null);
document.addEventListener('beforeinput', (e) => { const el = guardedBox(e.target); lenBefore = el ? boxText(el).length : null; }, true);
document.addEventListener('input', (e) => {
  const el = guardedBox(e.target); if (!el) return;
  const v = boxText(el), grew = lenBefore === null ? Infinity : v.length - lenBefore; lenBefore = null;
  if (el.id === 'msKeys') { msKeysGuard(); return; } // decided by what the text is, typed or pasted
  if (!v.trim() || (/^(insertText|insertCompositionText|insertLineBreak|insertParagraph|delete\w*)$/.test(e.inputType || '') && grew <= 2)) return;
  const share = el.closest('.share');
  if (share) { shareCover(share, true); if (share.closest('#msGen')) shareEyeSync('msGen', 'msGenEye', 'seeds'); else shareEyeSync('msRs', 'msRsEye', 'seeds'); return; }
  if (el.id === 'phrase' && splitWords(v).join(' ') === DEMO_PHRASE) return;
  if (el.id === 'rootOut') { const d = keys.decodeExtended(v.trim(), VERSION_TABLE); if (d && !d.isPrivate) return; }
  setHidden(true);
}, true);
// Demo: the well-known BIP39 test phrase, so people can explore every feature without creating a real seed.
const DEMO_PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
$('demoBtn').addEventListener('click', () => {
  newDecoys();
  $('lang').value = 'english'; S.lang = S.prevLang = 'english'; $('passphrase').value = '';
  $('phrase').value = DEMO_PHRASE; onPhraseInput(false); revealForDemo();
  toast('Demo phrase loaded: explore freely, never fund it');
});
// The demo replaces the phrase and everything derived from it, so those cards open. A card that may still hold something
// else private (Shamir shares being recovered, multisig seeds or keys) keeps its blur.
function revealForDemo() {
  for (const id of ['phrase-card', 'seed-card', 'derivation-card', 'addresses-card']) setCardHidden(id, false);
  if (!$('shInput').value.trim() && !$('shPassR').value) setCardHidden('shamir-card', false);
}
$('passphrase').addEventListener('input', debounce(() => { S.rootFromKey = false; recompute(); }, 250));

function onPhraseInput(fromEntropy) {
  S.rootFromKey = false;
  const words = splitWords($('phrase').value);
  S.phraseWords = words; S.phraseValid = false;
  $('phraseList').classList.toggle('hidden', !words.length);
  if (!words.length) {
    $('phraseOl').innerHTML = '';
    setMeter('phraseStatus', ''); $('phrase').classList.remove('bad'); if (!fromEntropy) setEntropyFromPhrase();
    return recompute();
  }
  const detected = detectLang(words);
  if (detected && detected !== S.lang) { S.lang = detected; S.prevLang = detected; $('lang').value = detected; }
  const set = wordSet(S.lang);
  const badWords = words.filter((w) => !set.has(w));
  $('phraseOl').innerHTML = words.map((w, i) => `<li${set.has(w) ? '' : ' class="bad"'}><i>${i + 1}</i><b title="${esc(w)}">${esc(w)}</b></li>`).join('');
  $('phraseListSummary').textContent = `Show as a numbered list (${words.length} words)`;
  let msg;
  if (badWords.length) msg = count(`${badWords.length} word${badWords.length > 1 ? 's' : ''} not in the ${wordlists[S.lang].name} list`, 'bad') + `<span class="meter-note">Not recognised: <span class="secret">${esc(badWords.slice(0, 6).join(', '))}${badWords.length > 6 ? '…' : ''}</span> (${words.length} words entered)</span>`; // the unrecognised words are the phrase being typed, so they blur with it
  else if (![12, 15, 18, 21, 24].includes(words.length)) msg = count(`${words.length} words`, 'bad') + note('A phrase needs 12, 15, 18, 21 or 24 words.');
  else if (!bip39.validateMnemonic(words.join(' '), wordlists[S.lang].words)) msg = count('checksum failed', 'bad') + note('The last word does not match the rest of the phrase.');
  else {
    S.phraseValid = true; markWordCount(words.length); S.words = words.length; lastValidPhrase = words.join(' ');
    msg = words.join(' ') === DEMO_PHRASE
      ? count('demo phrase', 'warn') + note('The well-known test phrase. Everyone on earth knows it, so never send coins to its addresses. Everything else on the page works normally.')
      : count('valid', 'ok') + note(`${words.length} words · ${words.length * 32 / 3} bits of entropy · ${wordlists[S.lang].name}`);
    // SeedQR is defined on the English wordlist only: a code of this phrase would restore a different wallet
    if (!seedQrSupported(wordlists[S.lang].words)) msg += note('SeedQR supports English phrases only, so its button is off for this language.');
  }
  $('phrase').classList.toggle('bad', !S.phraseValid);
  setMeter('phraseStatus', msg);
  if (!fromEntropy) setEntropyFromPhrase();
  recompute();
  shamirPhraseChanged();
  $('seedQrBtn').disabled = !S.phraseValid || !seedQrSupported(wordlists[S.lang].words); $('phraseCopy').disabled = !S.phraseValid;
  const hasEnt = !!$('entropy').value.trim(); $('entropyCopy').disabled = !hasEnt; $('entropyQrBtn').disabled = !hasEnt;
}

/* ---------------- seed & root ---------------- */
function recompute() {
  if (S.rootFromKey) return rebuildRoot();
  S.seed = null; S.root = null; S.rootPublicOnly = false;
  if (S.phraseValid) S.seed = bip39.mnemonicToSeedSync(S.phraseWords.join(' '), $('passphrase').value);
  rebuildRoot();
}
function rebuildRoot() {
  const n = net();
  if (!S.rootFromKey) {
    S.root = S.seed ? HDKey.fromMasterSeed(S.seed, { private: n.xprv, public: n.xpub }) : null;
    setBox('seedOut', S.seed ? hex.encode(S.seed) : '', { empty: 'Waiting for a valid phrase…' });
    S.computedRootKey = S.root ? serExt(S.root, n.xprv, true) : '';
    $('rootOut').textContent = S.computedRootKey;
    setMeter('rootStatus', '');
  } else {
    setBox('seedOut', '', { empty: 'Not applicable: the root key was entered directly.' });
  }
  renderRootInfo(); derive(); bip85();
}
function renderRootInfo() {
  const el = $('rootInfo');
  $('fpValue').textContent = S.root ? fpHex(S.root) : '—';
  // Under the phrase: the fingerprint of the phrase (plus passphrase) currently entered.
  const showFp = !!(S.root && S.phraseValid && !S.rootFromKey);
  $('phraseFp').classList.toggle('hidden', !showFp);
  if (showFp) { $('phraseFpVal').textContent = fpHex(S.root); $('phraseFpNote').textContent = $('passphrase').value ? 'with the passphrase entered below. Check it matches your wallet.' : 'Check it matches what your wallet shows.'; }
  if (!S.root) { el.innerHTML = ''; return; }
  const rows = [['Key material', S.rootPublicOnly ? 'public only: addresses and public keys, no private keys, no hardened paths' : 'private (full derivation)']];
  if (S.rootFromKey) rows.push(['Depth', S.root.depth + (S.root.depth ? ' (not a master key: paths below are relative to it)' : '')]);
  el.innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
}
let lastPastedKey = ''; // the extended key last read from the root key box
$('rootOut').addEventListener('input', debounce(() => {
  const v = $('rootOut').textContent.trim();
  if (!v || v === S.computedRootKey) { lastPastedKey = ''; if (S.rootFromKey) { S.rootFromKey = false; recompute(); } return; }
  const d = keys.decodeExtended(v, VERSION_TABLE);
  if (!d) {
    // nothing below may keep showing the previous key's addresses as if they belonged to this one
    lastPastedKey = ''; S.rootFromKey = true; S.root = null; S.rootPublicOnly = false; S.seed = null; rebuildRoot();
    setMeter('rootStatus', count('not a valid extended key', 'bad') + note('Nothing below is derived until the key is corrected or the box is emptied.'));
    return;
  }
  const switched = d.net !== S.net;
  S.rootFromKey = true; S.root = d.node; S.rootPublicOnly = !d.isPrivate; S.seed = null;
  // the network follows the key; the change event updates every card that depends on it (multisig, SLIP-132 names, coin type)
  if (switched) { $('network').value = d.net; $('network').dispatchEvent(new Event('change')); } else rebuildRoot();
  setMeter('rootStatus', count(`using pasted ${S.rootPublicOnly ? 'public' : 'private'} key`, 'ok') + note(`${switched ? `Switched to ${net().name}. ` : ''}Edit the phrase to go back to deriving from it.`));
  if (d.isPrivate && v !== lastPastedKey) setHidden(true); // a pasted private key is real money from the first moment
  lastPastedKey = v;
}, 300));

/* ---------------- derivation ---------------- */
$('tabs').addEventListener('change', () => selectTab($('tabs').value));
function selectTab(tab) {
  S.tab = tab;
  $('tabs').value = tab;
  $('tabHelp').textContent = TABS[tab].help;
  const master = tab === 'master', std = tab !== 'custom' && !master;
  $('stdFields').classList.toggle('hidden', !std); $('customFields').classList.toggle('hidden', tab !== 'custom');
  // the master key has no account level, and a descriptor built on it is no standard wallet, so neither is shown
  $('accountBlock').classList.toggle('hidden', !std); $('customDescWrap').classList.toggle('hidden', tab !== 'custom');
  // the menu already names the master key and its path, so the path line and the keys heading are not repeated
  $('pathLine').classList.toggle('hidden', master); $('pathKeysHead').classList.toggle('hidden', master);
  $('pathXpubTip').dataset.tip = master ? 'masterxpub' : 'xpub';
  $('pathDepth').classList.toggle('hidden', !master);
  if (std) $('purpose').value = TABS[tab].purpose + "'";
  const ms = tab === 'bip48';
  $('msScriptWrap').classList.toggle('hidden', !ms); $('changeWrap').classList.toggle('hidden', ms);
  $('cosignerWrap').classList.toggle('hidden', !ms); $('descWrap').classList.toggle('hidden', ms); $('pathKeysBlock').classList.toggle('hidden', ms);
  slipUI();
  derive();
}
// The SLIP-132 option and its names depend on the tab, the multisig script type and the network.
function slipUI() {
  const tab = S.tab, ms = tab === 'bip48', std = tab !== 'custom' && tab !== 'master';
  const slip = ms ? (multisig.MS_VERSIONS[S.net][$('msScript').value] || {}).names : (std && net().slip[tab]);
  $('slipWrap').classList.toggle('hidden', !slip);
  $('msTrNote48').classList.toggle('hidden', !(ms && $('msScript').value === 'p2tr'));
  if (slip) $('slipNames').textContent = `xpub ↔ ${slip[1]}`;
}
for (const id of ['coin', 'account', 'change']) $(id).addEventListener('input', debounce(() => { S.coin = uint31($('coin').value); S.account = uint31($('account').value); S.change = uint31($('change').value); derive(); }, 200));
$('customPreset').addEventListener('change', () => { const v = $('customPreset').value; if (v !== 'custom') { $('customPath').value = v; S.customPath = v; derive(); } });
$('customPath').addEventListener('input', debounce(() => { S.customPath = $('customPath').value; $('customPreset').value = 'custom'; derive(); }, 250));
$('customScript').addEventListener('change', () => { S.customScript = $('customScript').value; derive(); });
$('slip132').addEventListener('change', () => { S.slip132 = $('slip132').checked; derive(); });
$('originBox').addEventListener('change', () => { S.origin = $('originBox').checked; derive(); });
$('msScript').addEventListener('change', () => selectTab('bip48'));

// every key and descriptor box in the derivation card
const DERIVED_BOXES = ['acctXprv', 'acctXpub', 'descRecv', 'descChange', 'pathXprv', 'pathXpub', 'descPath', 'cosignerLine'];
function derive() {
  const n = net(), master = S.tab === 'master', std = S.tab !== 'custom' && !master;
  const clear = (msg) => { for (const id of DERIVED_BOXES) setBox(id, '', { empty: msg }); setMeter('pathDepth', ''); S.pathNode = null; renderRows(); };
  $('pathWarn').classList.add('hidden');
  let idx, script, acctIdx = null;
  const ms = S.tab === 'bip48';
  const idxFields = ms ? ['coin', 'account'] : std ? ['coin', 'account', 'change'] : [];
  for (const id of ['coin', 'account', 'change']) $(id).classList.toggle('bad', idxFields.includes(id) && uint31($(id).value) === null);
  if (idxFields.some((id) => uint31($(id).value) === null)) { $('pathOut').textContent = '(invalid path)'; return clear(`Invalid coin, account or change number. ${INDEX_ERR}`); }
  if (ms) { script = 'multisig'; acctIdx = [48 + H, S.coin + H, S.account + H, multisig.SCRIPT_INDEX[$('msScript').value] + H]; idx = acctIdx; }
  else if (master) { script = null; idx = []; }
  else if (std) { const p = TABS[S.tab].purpose; script = TABS[S.tab].script; acctIdx = [p + H, S.coin + H, S.account + H]; idx = [...acctIdx, S.change]; }
  else {
    idx = parsePath(S.customPath); script = S.customScript;
    $('customPath').classList.toggle('bad', !idx);
    if (!idx) { $('pathOut').textContent = '(invalid path)'; return clear("Invalid path. Use the form m/0'/1/2h"); }
  }
  S.script = script; S.pathIndices = idx;
  $('pathOut').textContent = pathToString(idx); $('pathLbl2').textContent = pathToString(idx);
  if (!S.root) return clear('Waiting for a root key…');
  const fp = fpHex(S.root);
  const shown = new Set(ms ? ['acctXprv', 'acctXpub', 'cosignerLine'] : std ? ['acctXprv', 'acctXpub', 'descRecv', 'descChange', 'pathXprv', 'pathXpub'] : master ? ['pathXprv', 'pathXpub'] : ['pathXprv', 'pathXpub', 'descPath']);
  for (const id of DERIVED_BOXES) if (!shown.has(id)) setBox(id, '');
  if (!master) setMeter('pathDepth', '');
  let pathNode;
  try {
    const og = S.origin && acctIdx ? `[${fp}${pathToDesc(acctIdx)}]` : ''; // the key origin, same bracket the descriptors use
    const withOg = (s) => (s ? og + s : s);
    if (ms) {
      const acct = deriveIdx(S.root, acctIdx);
      $('accountPathLbl').textContent = pathToString(acctIdx);
      const mv = S.slip132 && multisig.MS_VERSIONS[S.net][$('msScript').value]; // no SLIP-132 prefix for Taproot: xpub only
      setBox('acctXprv', withOg(serExt(acct, mv ? mv.prv : n.xprv, true)), { empty: 'Not available from a public key.' });
      setBox('acctXpub', withOg(serExt(acct, mv ? mv.pub : n.xpub, false)));
      setBox('cosignerLine', `[${fp}${pathToDesc(acctIdx)}]${serExt(acct, n.xpub, false)}`);
      S.pathNode = null; renderRows(); return;
    }
    if (std) {
      const acct = deriveIdx(S.root, acctIdx);
      $('accountPathLbl').textContent = pathToString(acctIdx);
      const slip = S.slip132 && n.slip[S.tab];
      setBox('acctXprv', withOg(serExt(acct, slip ? n[slip[0]] : n.xprv, true)), { empty: 'Not available from a public key.' });
      setBox('acctXpub', withOg(serExt(acct, slip ? n[slip[1]] : n.xpub, false)));
      const xpub = serExt(acct, n.xpub, false);
      setBox('descRecv', descriptor(script, fp, pathToDesc(acctIdx), xpub, '/0/*'));
      setBox('descChange', descriptor(script, fp, pathToDesc(acctIdx), xpub, '/1/*'));
      pathNode = acct.deriveChild(S.change);
    } else if (master) {
      pathNode = S.root;
      // a check that the right level was copied, without knowing that a master xpub starts xpub661MyMwAq
      setMeter('pathDepth', S.root.depth === 0 ? count('Depth 0 · master key', 'ok') : count(`Depth ${S.root.depth} · not the master key`, 'warn') + note('The key entered above is below the master, so this is not the master key.'));
    } else {
      pathNode = deriveIdx(S.root, idx);
      setBox('descPath', descriptor(script, fp, pathToDesc(idx), serExt(pathNode, n.xpub, false), S.hardened ? '/*h' : '/*'));
    }
    setBox('pathXprv', serExt(pathNode, n.xprv, true), { empty: 'Not available from a public key.' });
    setBox('pathXpub', serExt(pathNode, n.xpub, false));
  } catch (e) {
    $('pathWarn').querySelector('p').innerHTML = '<strong>Hardened step on a public key.</strong> This path contains a hardened step, which cannot be derived from a public key. Paste the private key (xprv) or use a non-hardened path.';
    $('pathWarn').classList.remove('hidden');
    return clear('Hardened derivation needs a private key.');
  }
  S.pathNode = master ? null : pathNode; // no address table under the master key: no standard wallet uses its children directly
  S.start = startOf();
  renderRows();
}

/* ---------------- address table ---------------- */
document.querySelectorAll('.cols .chip').forEach((c) => c.addEventListener('click', () => {
  const on = c.getAttribute('aria-pressed') !== 'true'; c.setAttribute('aria-pressed', on ? 'true' : 'false');
  $('tableWrap').classList.toggle('hidecol-' + c.dataset.col, !on);
}));
$('hardened').addEventListener('change', () => { S.hardened = $('hardened').checked; derive(); });
// the first row's index, kept low enough that the last row is still a valid index (an index of 2^31 or more would be a hardened child)
function startOf() { const v = Math.min(H - S.count, Math.max(0, parseInt($('startIdx').value, 10) || 0)); if (String(v) !== $('startIdx').value && $('startIdx').value !== '') $('startIdx').value = v; return v; }
$('startIdx').addEventListener('input', debounce(() => { S.start = startOf(); renderRows(); }, 250));
$('rowCount').addEventListener('input', debounce(() => { S.count = Math.min(1000, Math.max(1, parseInt($('rowCount').value, 10) || 10)); S.start = startOf(); renderRows(); }, 250));
$('moreBtn').addEventListener('click', () => { if (S.start + 2 * S.count > H) return toast(`No more rows: the last index is ${MAX_INDEX}`); S.start += S.count; $('startIdx').value = S.start; renderRows(true); });

function renderRows(append = false) {
  const body = $('addrBody'); const token = ++S.renderToken;
  if (!append) { body.innerHTML = ''; S.rows = []; }
  const node = S.pathNode;
  $('addrNone').textContent = S.tab === 'master' ? 'The master key has no addresses of its own in standard wallets. Choose a wallet path above to see addresses.' : S.tab === 'bip48' ? 'A multisig xpub has no addresses of its own. The wallet\'s addresses are built from the xpubs of all its seeds in the Multisig wallet card below.' : 'Nothing to show yet.';
  $('addrNone').classList.toggle('hidden', !!node);
  if (!node) { setMeter('addrStatus', ''); return; }
  if (S.hardened && !node.privateKey) { setMeter('addrStatus', count('hardened children need a private key', 'bad')); return; }
  const start = S.start, cnt = S.count, n = net(), base = pathToString(S.pathIndices);
  let i = 0;
  setMeter('addrStatus', '<span class="busy"></span>');
  const step = () => {
    if (token !== S.renderToken) return;
    const frag = document.createDocumentFragment(); const t0 = performance.now();
    while (i < cnt && performance.now() - t0 < 12) {
      const k = start + i;
      const child = node.deriveChild(S.hardened ? k + H : k);
      const row = { path: `${base}/${k}${S.hardened ? "'" : ''}`, address: address(child.publicKey, S.script, n), pub: hex.encode(child.publicKey), priv: child.privateKey ? wif(child.privateKey, n) : '' };
      S.rows.push(row);
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="path col-path">${esc(row.path)}</td><td class="addr col-addr"><span data-c="${esc(row.address)}">${esc(row.address)}</span></td><td class="pub col-pub"><span data-c="${esc(row.pub)}">${esc(row.pub)}</span></td><td class="priv col-priv secret">${row.priv ? `<span data-c="${esc(row.priv)}">${esc(row.priv)}</span>` : '<span class="na">n/a</span>'}</td>`;
      frag.appendChild(tr); i++;
    }
    body.appendChild(frag);
    if (i < cnt) requestAnimationFrame(step);
    else setMeter('addrStatus', note(`${S.rows.length} rows, indexes ${S.rows[0].path.split('/').pop()} to ${S.rows[S.rows.length - 1].path.split('/').pop()}`));
  };
  requestAnimationFrame(step);
}
$('addrBody').addEventListener('click', async (e) => {
  const s = e.target.closest('span[data-c]'); if (!s) return;
  if (s.closest('.sec-hidden') && s.closest('.secret')) return;
  const isSecret = !!s.closest('.secret'); if (await copyText(s.dataset.c, isSecret)) toast(isSecret ? `Copied · ${CLIP_NOTE}` : 'Copied');
});
const CSV_COLS = [['path', 'path'], ['addr', 'address'], ['pub', 'public key'], ['priv', 'private key (WIF)']];
// private keys go into a CSV only when Include private keys is ticked; otherwise the file holds paths, addresses and public keys
const csvCols = () => CSV_COLS.filter(([c]) => !$('tableWrap').classList.contains('hidecol-' + c) && (c !== 'priv' || $('csvPriv').checked));
const csvLeftOut = () => !$('csvPriv').checked && !$('tableWrap').classList.contains('hidecol-priv') && S.rows.some((r) => r.priv);
// true when the file would hold private keys: the column is on and at least one row has one
const csvHasPriv = () => csvCols().some(([c]) => c === 'priv') && S.rows.some((r) => r.priv);
function csv() {
  const q = (s) => '"' + String(s).replace(/"/g, '""') + '"', cols = csvCols(), field = { path: 'path', addr: 'address', pub: 'pub', priv: 'priv' };
  return [cols.map(([, h]) => h).join(','), ...S.rows.map((r) => cols.map(([c]) => q(r[field[c]])).join(','))].join('\n');
}
$('csvBtn').addEventListener('click', () => {
  if (!S.rows.length) return toast('No rows yet');
  if (!csvCols().length) return toast('Switch on at least one column');
  saveBlob(new Blob([csv()], { type: 'text/csv' }), `keypath-${S.tab}-${S.net}.csv`);
  toast(csvHasPriv() ? 'CSV saved; the file holds private keys' : csvLeftOut() ? 'CSV saved without the private keys' : 'CSV saved');
});
$('csvCopyBtn').addEventListener('click', async () => {
  if (!S.rows.length) return toast('No rows yet');
  if (!csvCols().length) return toast('Switch on at least one column');
  const secret = csvHasPriv(); if (await copyText(csv(), secret)) toast(secret ? `CSV copied · ${CLIP_NOTE}` : csvLeftOut() ? 'CSV copied without the private keys' : 'CSV copied');
});

/* ---------------- BIP85: child phrases ---------------- */
for (const id of ['bip85Lang', 'bip85Words', 'bip85Index']) $(id).addEventListener('input', bip85);
function bip85() {
  const index = uint31($('bip85Index').value);
  const words = +$('bip85Words').value, lang = $('bip85Lang').value;
  $('bip85Index').classList.toggle('bad', index === null);
  // the output is cleared before anything can fail, so a child phrase is never left showing under another index
  setBox('bip85Out', '', { empty: 'Needs a private root key.' });
  if (index === null) { $('bip85Path').textContent = '(invalid index)'; return setBox('bip85Out', '', { empty: `Invalid index. ${INDEX_ERR}` }); }
  $('bip85Path').textContent = pathToString(keys.bip85Path(lang, words, index));
  if (!S.root || !S.root.privateKey) return;
  setBox('bip85Out', bip39.entropyToMnemonic(keys.bip85Entropy(S.root, lang, words, index), wordlists[lang].words));
}

/* ---------------- Shamir backup (SLIP-39) ---------------- */
function shamirInit() {
  for (let i = 1; i <= 16; i++) { $('shThreshold').insertAdjacentHTML('beforeend', `<option>${i}</option>`); $('shCount').insertAdjacentHTML('beforeend', `<option>${i}</option>`); }
  $('shThreshold').value = '2'; $('shCount').value = '3';
  $('shSplit').addEventListener('click', () => shamirMode('split'));
  $('shRecover').addEventListener('click', () => shamirMode('recover'));
  $('shThreshold').addEventListener('change', () => { if (+$('shCount').value < +$('shThreshold').value) $('shCount').value = $('shThreshold').value; shamirClear(); });
  $('shCount').addEventListener('change', () => { if (+$('shThreshold').value > +$('shCount').value) $('shThreshold').value = $('shCount').value; shamirClear(); });
  $('shPass').addEventListener('input', shamirClear); $('shExt').addEventListener('change', shamirClear);
  $('shMake').addEventListener('click', shamirMake);
  $('shSharesEye').addEventListener('click', () => shSharesCover(!$('shShares').classList.contains('covered')));
  $('shInput').addEventListener('input', debounce(shamirRecover, 250));
  $('shPassR').addEventListener('input', debounce(shamirRecover, 250));
  $('shUse').addEventListener('click', () => { if (!S.shRecovered) return; $('phrase').value = S.shRecovered.phrase; onPhraseInput(false); setHidden(true); $('phrase-card').scrollIntoView({ behavior: 'smooth' }); toast('Phrase loaded'); });
  document.addEventListener('click', async (e) => { const b = e.target.closest('.share .copy'); if (!b) return; if (await copyText(b.dataset.text, true)) flashCopied(b); });
  shamirPhraseChanged();
}
function shamirMode(m) {
  $('shSplit').setAttribute('aria-pressed', m === 'split'); $('shRecover').setAttribute('aria-pressed', m === 'recover');
  $('shamirSplit').classList.toggle('hidden', m !== 'split'); $('shamirRecover').classList.toggle('hidden', m !== 'recover');
}
function shamirClear() { $('shShares').innerHTML = ''; $('shNote').classList.add('hidden'); shamirPhraseChanged(); }
function shamirPhraseChanged() {
  $('shShares').innerHTML = ''; $('shNote').classList.add('hidden'); $('shSharesEye').classList.add('hidden');
  const ok = S.phraseValid; $('shMake').disabled = !ok;
  setMeter('shStatus', ok ? note(`Ready to split the ${S.phraseWords.length * 32 / 3}-bit entropy behind the current phrase into ${$('shThreshold').value}-of-${$('shCount').value} shares.`) : count('enter or generate a valid phrase first', 'warn'));
}
function shamirMake() {
  if (!S.phraseValid) return;
  const t = +$('shThreshold').value, n = +$('shCount').value, pass = $('shPass').value;
  if (t === 1 && n > 1) return setMeter('shStatus', count('a threshold of 1 only makes sense as 1-of-1', 'bad') + note('With threshold 1 every share is the whole secret. Choose 2 or more.'));
  let shares;
  try { shares = slip39.generateMnemonics(t, n, bip39.mnemonicToEntropy(S.phraseWords.join(' '), wordlists[S.lang].words), pass, $('shExt').checked); }
  catch (e) { return setMeter('shStatus', count(e.message, 'bad')); }
  const info = slip39.describeShare(shares[0]);
  setMeter('shStatus', count(`${t} of ${n} shares`, 'ok') + note(`${shares[0].split(' ').length} words each · `) + `<span class="meter-note gloss" data-tip="setid">set identifier ${info.identifier}</span>` + (pass ? note(' · passphrase protected') : '')
    + (S.lang !== 'english' ? note(`The shares hold the phrase's entropy, not its words. Write down that the phrase is in ${wordlists[S.lang].name}: recovering it in any other language gives a different wallet.`) : ''));
  $('shShares').innerHTML = `<div class="share-list">${shares.map((m, i) => `<div class="share"><button class="copy" type="button" data-text="${esc(m)}">copy</button><button class="reveal" type="button" aria-pressed="true">reveal</button><button class="qr" type="button" aria-label="Show this share as a QR code">${QR_ICON}</button><h4>Share ${i + 1} of ${n}<small>any ${t} recover</small></h4><ol>${m.split(' ').map((w, j) => `<li><i>${j + 1}</i><b>${esc(w)}</b></li>`).join('')}</ol></div>`).join('')}</div>
    <div class="share-actions"><button type="button" class="btn small" id="shCopyAll">Copy all shares</button><button type="button" class="btn small" id="shTest">Test recovery with these shares</button></div>`;
  shSharesCover(S.phraseWords.join(' ') !== DEMO_PHRASE); $('shSharesEye').classList.remove('hidden'); // shares of a real phrase start covered; demo shares stay open
  $('shCopyAll').addEventListener('click', async () => { if (await copyText(shares.map((m, i) => `Share ${i + 1} of ${n} (${t} needed): ${m}`).join('\n'), true)) toast(`All shares copied · ${CLIP_NOTE}`); });
  $('shTest').addEventListener('click', () => { $('shInput').value = shares.slice(0, t).join('\n'); $('shPassR').value = pass; shamirMode('recover'); shamirRecover(); });
  $('shNote').classList.remove('hidden');
}
let shLastPhrase = null; // the last phrase recovered, kept across failed attempts while the shares are edited
function shamirRecover() {
  S.shRecovered = null; $('shUse').classList.add('hidden');
  // a label before a colon, like "Share 1 of 3 (2 needed): " from Copy all shares, is dropped: share words never contain one
  const lines = $('shInput').value.split(/\n+/).map((l) => l.replace(/^[^:]*:/, '').trim()).filter(Boolean);
  const clear = (msg, cls = 'bad') => { setBox('shRecHex', '', { empty: 'Paste enough shares above.' }); setBox('shRecPhrase', ''); $('shRecLang').textContent = ''; setMeter('shRecStatus', msg ? count(msg, cls) : ''); };
  if (!lines.length) return clear('');
  const good = [], bad = [];
  lines.forEach((l, i) => { try { good.push(slip39.describeShare(l)); } catch (e) { bad.push(`line ${i + 1}: ${e.message}`); } });
  if (bad.length) return clear(bad[0]);
  const need = good[0].memberThreshold, ids = new Set(good.map((g) => g.identifier));
  if (ids.size > 1) return clear('These shares come from different sets (different identifiers) and cannot be combined.');
  const distinct = new Set(good.map((g) => `${g.groupIndex}/${g.index}`)).size;
  if (good[0].groupCount === 1 && distinct < need) return clear(`${distinct} of ${need} shares so far. Paste ${need - distinct} more.`, 'warn');
  let ent;
  try { ent = slip39.combineMnemonics(lines, $('shPassR').value); } catch (e) { return clear(e.message); }
  if (![16, 20, 24, 28, 32].includes(ent.length)) return clear(`Recovered a ${ent.length * 8}-bit secret, which is not a BIP39 entropy size.`);
  const phrase = bip39.entropyToMnemonic(ent, wordlists[S.lang].words);
  S.shRecovered = { phrase };
  if (phrase !== shLastPhrase && phrase !== DEMO_PHRASE) setHidden(true); // a newly recovered phrase is private from the first moment; the same one again keeps a deliberate Reveal
  shLastPhrase = phrase;
  setMeter('shRecStatus', count('recovered', 'ok') + note(`${ent.length * 8} bits from ${distinct} shares (set ${good[0].identifier}). A wrong share passphrase gives a different, valid-looking phrase, so check it against what you expect.`)
    + note(`The phrase is spelled in ${wordlists[S.lang].name}, the language chosen in the Seed phrase card. If the original phrase was in another language, choose that language there: the same shares then give the original phrase.`));
  setBox('shRecHex', hex.encode(ent)); setBox('shRecPhrase', phrase); $('shRecLang').textContent = wordlists[S.lang].name;
  $('shUse').classList.remove('hidden');
}

/* ---------------- Seed QR ---------------- */
let qrFormat = 'standard';
let qrMode = 'seed'; // 'seed' (SeedQR of the phrase), 'entropy' (typed entropy as text), 'msseed' (SeedQR of a generated multisig seed), 'text' (a public value as text)
let qrTextData = null; // for 'text': { text }
let qrSeedData = null; // for 'msseed': { words, wl, fp }
const QR_NOTES = {
  seed: 'Scan with SeedSigner, Krux, Sparrow, Passport or any wallet that reads SeedQR. <strong>This code is your entire phrase.</strong> Anyone who photographs it owns your coins.',
  entropy: 'The entropy exactly as typed, as a plain text QR code, for moving it to another device. <strong>This code is the seed of your phrase.</strong> Anyone who photographs it owns your coins.',
  msseed: 'Scan with SeedSigner, Krux, Sparrow, Passport or any wallet that reads SeedQR. <strong>This code is this seed in full.</strong> Anyone who photographs it holds one of the wallet\'s seeds.',
  text: 'This is public information: it can watch, never spend. Scan it where the other wallet asks for it.',
  share: 'This share\'s words as a plain text QR code. <strong>This code is one share of the seed phrase.</strong> Enough shares from the same set rebuild the whole phrase.',
};
let qrShareData = null; // for 'share': { text, id, n }
function qrOpen(mode, opts = {}) {
  qrMode = mode;
  $('qrTitle').textContent = opts.title || (mode === 'seed' ? 'Seed QR' : 'Entropy QR'); $('qrNote').innerHTML = QR_NOTES[mode]; $('qrFormats').classList.toggle('hidden', mode !== 'seed' && mode !== 'msseed');
  // public codes open in the clear and need no Reveal
  const secret = opts.secret !== false;
  // seeds (the main phrase, each multisig seed) and Shamir shares can be saved and printed; the multisig descriptor prints as a wallet-configuration card
  const seedish = mode === 'seed' || mode === 'msseed' || mode === 'share', config = mode === 'text' && qrTextData.source === 'msDesc' && !!msLast;
  $('qrPng').classList.toggle('hidden', !seedish); $('qrPrint').classList.toggle('hidden', !seedish && !config);
  $('qrEye').classList.toggle('hidden', !secret); $('qrActions').classList.toggle('hidden', !secret && !config); $('qrPrintChoice').classList.add('hidden');
  if (mode === 'seed') seedQrRender(); else if (mode === 'msseed') msSeedQrRender(); else if (mode === 'share') shareQrRender(); else plainQrRender(mode === 'text' ? qrTextData.text : $('entropy').value.trim());
  qrCover(secret);
  $('qrModal').hidden = false; $('qrModal').querySelector('[data-close]:not(.modal-backdrop)').focus();
}
function seedQrOpen() { if (S.phraseValid && seedQrSupported(wordlists[S.lang].words)) qrOpen('seed'); }
function qrCover(on) {
  document.querySelector('.qr-stage').classList.toggle('covered', on);
  $('qrEye').setAttribute('aria-pressed', on); $('qrEye').querySelector('span').textContent = on ? 'Reveal' : 'Hide';
}
// SVG for the modal: paulmillr/qr, error correction L, 1-module quiet zone (the white tile's padding adds the rest). Returns the module count too,
// read from the SVG's own viewBox (which includes the quiet zone) so the code is encoded once.
function qrSvg(text, opts) {
  const o = { ecc: 'low', border: 1, ...opts }, svg = encodeQR(text, 'svg', o);
  return { svg, modules: +/viewBox="0 0 (\d+) /.exec(svg)[1] - 2 * o.border };
}
// Plain text as a QR code: the entropy, an xpub, a descriptor or the wallet configuration.
function plainQrRender(text) {
  const q = qrSvg(text, {});
  $('qrWrap').innerHTML = q.svg;
  $('qrFoot').textContent = `${text.length} characters as text · ${q.modules}×${q.modules}`;
  $('qrFp').innerHTML = '';
}
// What a SeedQR encodes (keys.seedQrPayload): Standard is each word's index as four digits, Compact the raw entropy bytes.
function renderSeedQr(words, wl, fpLine) {
  const q = qrSvg(...seedQrPayload(words, wl, qrFormat));
  $('qrWrap').innerHTML = q.svg;
  $('qrFoot').textContent = qrFormat === 'standard' ? `${words.length} words as ${words.length * 4} digits · ${q.modules}×${q.modules}` : `${words.length * 32 / 3 / 8} raw entropy bytes · ${q.modules}×${q.modules}`;
  $('qrFp').innerHTML = fpLine;
  $('qrStd').setAttribute('aria-pressed', qrFormat === 'standard'); $('qrCompact').setAttribute('aria-pressed', qrFormat !== 'standard');
}
function seedQrRender() { renderSeedQr(S.phraseWords, wordlists[S.lang].words, S.root ? `Master fingerprint${$('passphrase').value ? ' (with your passphrase)' : ''}<b>${esc(fpHex(S.root))}</b>` : ''); }
function msSeedQrRender() { renderSeedQr(qrSeedData.words, qrSeedData.wl, `Fingerprint${qrSeedData.pass ? ' (with its passphrase; the code holds the words only)' : ''}<b>${esc(qrSeedData.fp)}</b>`); }
function shareQrRender() {
  const q = qrSvg(qrShareData.text, {});
  $('qrWrap').innerHTML = q.svg;
  $('qrFoot').textContent = `${qrShareData.text.split(' ').length} words as text · ${q.modules}×${q.modules}`;
  $('qrFp').innerHTML = `Share set<b>[${esc(String(qrShareData.id))}]</b>`;
}
// any element with data-qr shows the named box's public value as a QR code
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-qr]'); if (!b) return;
  const el = $(b.dataset.qr); const v = (el.dataset.value || el.value || '').trim();
  if (!v) return toast('Nothing to show yet');
  qrTextData = { text: v, source: b.dataset.qr };
  qrOpen('text', { title: b.dataset.qrtitle, secret: false });
});
// each Shamir share has its own QR: its words as plain text, since there is no SeedQR standard for SLIP-39 shares
document.addEventListener('click', (e) => {
  const b = e.target.closest('#shShares .qr'); if (!b) return;
  const share = b.closest('.share'), text = share.querySelector('.copy').dataset.text;
  qrShareData = { text, id: slip39.describeShare(text).identifier, n: share.querySelector('h4').firstChild.textContent.match(/\d+/)[0] };
  qrOpen('share', { title: `${share.querySelector('h4').firstChild.textContent} · QR` });
});
// each generated multisig seed has its own SeedQR
document.addEventListener('click', (e) => {
  const b = e.target.closest('#msGen .qr, #msRs .qr'); if (!b) return;
  const share = b.closest('.share');
  if (!share.querySelector('.copy').dataset.text) return toast('Enter a valid seed first');
  const words = splitWords(share.querySelector('.copy').dataset.text), wl = wordlists[detectLang(words) || 'english'].words;
  if (!seedQrSupported(wl)) return toast('SeedQR supports English seeds only');
  qrSeedData = { words, wl, fp: b.dataset.fp, pass: b.dataset.pass === '1' };
  qrOpen('msseed', { title: `${share.querySelector('h4').firstChild.textContent} · SeedQR` });
});
$('seedQrBtn').addEventListener('click', seedQrOpen);
$('entropyQrBtn').addEventListener('click', () => { if ($('entropy').value.trim()) qrOpen('entropy'); });
$('entropyCopy').addEventListener('click', async () => {
  const b = $('entropyCopy'), v = $('entropy').value.trim(); if (!v) return;
  if (await copyText(v, true)) { b.classList.add('done'); toast(`Entropy copied · ${CLIP_NOTE}`); setTimeout(() => b.classList.remove('done'), 1100); }
});
$('entropy').addEventListener('input', () => { const has = !!$('entropy').value.trim(); $('entropyCopy').disabled = !has; $('entropyQrBtn').disabled = !has; });
$('phraseCopy').addEventListener('click', async () => {
  const b = $('phraseCopy');
  if (await copyText(S.phraseWords.join(wordlists[S.lang].sep || ' '), true)) { b.classList.add('done'); toast(`Phrase copied · ${CLIP_NOTE}`); setTimeout(() => b.classList.remove('done'), 1100); }
});
$('qrEye').addEventListener('click', () => qrCover(!document.querySelector('.qr-stage').classList.contains('covered')));
$('qrStd').addEventListener('click', () => { qrFormat = 'standard'; qrMode === 'msseed' ? msSeedQrRender() : seedQrRender(); });
$('qrCompact').addEventListener('click', () => { qrFormat = 'compact'; qrMode === 'msseed' ? msSeedQrRender() : seedQrRender(); });
// The words and wordlist of the seed whose SeedQR is open: the main phrase, or one multisig seed.
function qrSeedWords() { return qrMode === 'msseed' ? { words: qrSeedData.words, wl: qrSeedData.wl } : { words: S.phraseWords, wl: wordlists[S.lang].words }; }
// The open seed's or share's code as a PNG: black modules on white, a four-module quiet zone, sixteen pixels a module.
$('qrPng').addEventListener('click', () => {
  if (!(qrMode === 'seed' && S.phraseValid) && qrMode !== 'msseed' && qrMode !== 'share') return;
  const share = qrMode === 'share', { words, wl } = share ? {} : qrSeedWords(), payload = share ? [qrShareData.text, {}] : seedQrPayload(words, wl, qrFormat);
  if (!payload) return;
  const [text, opts] = payload;
  const m = encodeQR(text, 'raw', { ecc: 'low', border: 4, ...opts }), px = 16;
  const c = document.createElement('canvas'); c.width = c.height = m.length * px;
  const g = c.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height); g.fillStyle = '#000';
  m.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect(x * px, y * px, px, px); }));
  c.toBlob((blob) => {
    saveBlob(blob, share ? `keypath-share-${qrShareData.id}-${qrShareData.n}.png` : `keypath-seedqr-${qrFormat}-${wordsFp(words, wl)}.png`); // named by set or fingerprint, never by wallet, seed number or count
    toast(share ? 'Share QR saved as a PNG; the image holds the whole share' : qrMode === 'msseed' ? 'SeedQR saved as a PNG; the image holds the whole seed' : 'SeedQR saved as a PNG; the image holds the whole phrase');
  }, 'image/png');
});
// Print cards, built only while printing and removed when the print dialog closes. Seeds (the main phrase or a multisig seed)
// ask which card first, then open the print dialog already set to that card's orientation, on whatever paper is chosen there:
// flat (portrait): one centred column with the code large, like a backup card; nothing assumes it is folded.
// folded (landscape): the code centred in the top-left quarter with fold lines through the middle, so folding the page in
//   half and in half again closes the code inside.
// The multisig descriptor prints straight to a flat wallet-configuration card: it is public, so there is nothing to fold away.
const WARN_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5 23 21.5H1Z" fill="#f5c518" stroke="#1a1a1a" stroke-width="1.2" stroke-linejoin="round"/><path d="M12 9v6" stroke="#1a1a1a" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="18.2" r="1.4" fill="#1a1a1a"/></svg>';
function qrPrintStep(on) { $('qrActions').classList.toggle('hidden', on); $('qrPrintChoice').classList.toggle('hidden', !on); if (on) $('qrPrintChoice').querySelector('.print-opt').focus(); }
$('qrPrint').addEventListener('click', () => {
  if (qrMode === 'text' && qrTextData.source === 'msDesc' && msLast) printCard('flat', configCard());
  else if ((qrMode === 'seed' && S.phraseValid && seedQrSupported(wordlists[S.lang].words)) || qrMode === 'msseed' || qrMode === 'share') qrPrintStep(true);
});
$('qrPrintBack').addEventListener('click', () => { qrPrintStep(false); $('qrPrint').focus(); });
$('qrPrintChoice').addEventListener('click', (e) => { const b = e.target.closest('.print-opt'); if (b) printCard(b.dataset.layout, qrMode === 'share' ? shareCard() : seedCard()); });
function seedCard() {
  // A multisig seed's card is the same as any seed's: naming its wallet, policy or seed number would tell a finder that one more
  // seed might be enough, and how many others to look for. The fingerprint is the quiet link to the wallet's configuration card.
  const { words, wl } = qrSeedWords(), [text, opts] = seedQrPayload(words, wl, qrFormat), fp = wordsFp(words, wl);
  const fmt = qrFormat === 'standard' ? 'Standard SeedQR' : 'Compact SeedQR', made = new Date().toLocaleDateString('en-CA');
  return {
    text, opts, head: 'Seed Phrase Backup', title: fmt,
    flatMeta: [`Made ${made}`, `Fingerprint <span class="pc-mono">[${fp}]</span>`], foldMeta: [`Fingerprint [${fp}]`, `Made ${made}`],
    warnFlat: 'This code is the whole seed phrase. Store it securely.', warnFold: 'This code is the whole seed phrase. Keep the page folded and out of sight.',
    foot: 'Scan it with any wallet that reads SeedQR to recover the phrase.',
  };
}
// A Shamir share's card. Like a seed card it names no count or threshold (the words already hold the threshold and position).
// The set identifier, in brackets, tells which shares belong together: shares from different sets cannot be combined.
function shareCard() {
  const made = new Date().toLocaleDateString('en-CA'), id = esc(String(qrShareData.id));
  return {
    text: qrShareData.text, opts: {}, head: 'Shamir Share Backup', title: 'Shamir share',
    flatMeta: [`Made ${made}`, `Share set <span class="pc-mono">[${id}]</span>`], foldMeta: [`Share set [${id}]`, `Made ${made}`],
    warnFlat: 'This code is one share of a seed phrase. Store it securely.', warnFold: 'This code is one share of a seed phrase. Keep the page folded and out of sight.',
    foot: 'Scan it, or type its words, into any app that recovers SLIP-39 shares; enough shares from the same set rebuild the phrase.',
  };
}
// The words' own fingerprint: a SeedQR carries no passphrase, and naming one on paper would tell a finder it exists.
function wordsFp(words, wl) {
  const lang = Object.keys(wordlists).find((k) => wordlists[k].words === wl) || 'english';
  return fpHex(HDKey.fromMasterSeed(bip39.mnemonicToSeedSync(words.join(wordlists[lang].sep || ' '), '')));
}
// The wallet configuration: the descriptor, with the policy and every seed's fingerprint, so each seed card can be matched to it.
function configCard() {
  const L = msLast, made = new Date().toLocaleDateString('en-CA');
  return {
    text: L.desc, opts: {}, public: true, head: 'Multisig Wallet Configuration', title: L.name,
    flatMeta: [`${L.threshold} of ${L.n} · ${L.format} · ${L.net === 'mainnet' ? 'mainnet' : 'testnet'} · Made ${made}`, `Seed fingerprints <span class="pc-mono">${L.fps.map((f) => `[${f}]`).join(' ')}</span>`],
    warnFlat: 'This is public: it can watch the wallet but never spend. Keep a copy with every seed.',
    foot: 'Import it into any wallet that reads output descriptors to rebuild the wallet.',
  };
}
function printCard(layout, c) {
  const qr = (border) => encodeQR(c.text, 'svg', { ecc: 'low', border, ...c.opts });
  const brand = '<div class="pc-brand"><span>Key</span>Path</div>', title = esc(c.title);
  $('printSheet').innerHTML = layout === 'flat'
    ? `<div class="pc-flat${c.public ? ' pc-public' : ''}">${brand}<div class="pc-head">${c.head}</div><div class="pc-qr">${qr(2)}</div><div class="pc-title">${title}</div>`
      + c.flatMeta.map((m) => `<div class="pc-meta">${m}</div>`).join('')
      + (c.public ? `<p class="pc-note">${c.warnFlat}</p>` : `<p class="pc-warn">${WARN_ICON}${c.warnFlat}</p>`)
      + `<p class="pc-foot">${c.foot}<br>seqrets.github.io/Keypath</p></div>`
    : `<div class="pc-folded"><div class="pc-fold pc-fold-v"></div><div class="pc-fold pc-fold-h"></div>`
      + `<div class="pc-quarter"><div class="pc-card"><div class="pc-qr">${qr(3)}</div><div class="pc-info">${brand}<div class="pc-title">${title}</div>`
      + `<div class="pc-meta">${c.foldMeta.join('<br>')}</div><p class="pc-warn">${c.warnFold}</p></div></div></div>`
      + `<p class="pc-how">Fold along the dashed lines so the code ends up inside: first in half side to side, then top to bottom.</p></div>`;
  const page = document.createElement('style'); page.textContent = `@page { size: ${layout === 'flat' ? 'portrait' : 'landscape'}; margin: 0; }`; document.head.appendChild(page);
  document.body.classList.add('printing-card');
  const done = () => { document.body.classList.remove('printing-card'); $('printSheet').innerHTML = ''; page.remove(); qrPrintStep(false); window.removeEventListener('afterprint', done); };
  window.addEventListener('afterprint', done);
  window.print();
}
// closing the window drops the code and the words or share behind it, not just the picture
function qrClose() { $('qrModal').hidden = true; $('qrWrap').innerHTML = ''; qrSeedData = qrShareData = qrTextData = null; }
$('qrModal').addEventListener('click', (e) => { if (e.target.closest('[data-close]')) qrClose(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('qrModal').hidden) qrClose(); });

/* ---------------- multisig wallet (BIP48 / BIP67 / descriptors) ---------------- */
let msLast = null, msKeysSeen = '', msDemoKeys = null, msModeV = 'build', msAddrKey = '', msKeysPrivate = '';
let msGenState = null; // seeds created here: { script, netc, seeds: [{ phrase, pass, fp, line }] }, so a passphrase can re-derive one seed's key
// Restore: each seed card's words and passphrase, derived at m/48'/coin'/account'/script'. Returns { cosigners, errors },
// and keeps each card's fingerprint line, copy text and SeedQR in step with what it holds.
// Each card remembers its last derivation, so a change elsewhere in the card (name, rows, threshold) does not re-run PBKDF2 for every seed.
const msRsCache = new WeakMap(); // card -> { key, c }
function msSeedCosigners(script, account) {
  const cosigners = [], errors = [], netc = net();
  $('msRs').querySelectorAll('.share').forEach((card, i) => {
    // NFKD like the phrase card: the wordlists are stored that way, and typed accents (Spanish, French) or kana (Japanese) arrive as NFC
    const raw = nfkd(card.querySelector('.rs-words').value).trim().toLowerCase(), pass = card.querySelector('.share-pass input').value;
    const small = card.querySelector('h4 small'), copy = card.querySelector('.copy'), qr = card.querySelector('.qr');
    copy.dataset.text = ''; qr.dataset.fp = ''; qr.dataset.pass = ''; small.textContent = '';
    if (!raw) return;
    const words = raw.split(/\s+/);
    if (![12, 15, 18, 21, 24].includes(words.length)) { small.textContent = `${words.length} word${words.length === 1 ? '' : 's'}`; errors.push(`seed ${i + 1}: a seed has 12, 15, 18, 21 or 24 words (it has ${words.length})`); return; }
    const lang = detectLang(words);
    if (!lang || !bip39.validateMnemonic(words.join(' '), wordlists[lang].words)) { small.textContent = 'not a valid seed'; errors.push(`seed ${i + 1}: not a valid seed (check every word and the last one, which carries the checksum)`); return; }
    const phrase = words.join(wordlists[lang].sep || ' ');
    const key = [phrase, pass, script, account, S.net].join('\n'), hit = msRsCache.get(card);
    const c = hit && hit.key === key ? hit.c : multisig.cosignerFromNode(HDKey.fromMasterSeed(bip39.mnemonicToSeedSync(phrase, pass), { private: netc.xprv, public: netc.xpub }), [48 + H, netc.coin + H, account + H, multisig.SCRIPT_INDEX[script] + H]);
    msRsCache.set(card, { key, c });
    cosigners.push({ ...c, net: S.net });
    small.textContent = `fingerprint ${c.fp}${pass ? ' · with passphrase' : ''}`;
    copy.dataset.text = phrase; qr.dataset.fp = c.fp; qr.dataset.pass = pass ? '1' : '';
  });
  return { cosigners, errors };
}
const QR_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v2M17 20h4M14 20h1"/></svg>';
// A Restore seed card, laid out like the cards of seeds created here; it starts covered, so words typed into it hide from the first letter.
function msRsAdd(words = '', focus = true) {
  const d = document.createElement('div'); d.className = 'share';
  d.innerHTML = `<button class="copy" type="button" data-text="">copy</button><button class="reveal" type="button" aria-pressed="true">reveal</button><button class="qr" type="button" data-fp="" aria-label="Show this seed as a QR code">${QR_ICON}</button><h4>Seed<small></small></h4><textarea class="rs-words mono" rows="3" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" data-gramm="false" placeholder="Type or paste this seed's words"></textarea><div class="rs-foot"><label class="share-pass"><input type="text" placeholder="Optional passphrase" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" data-gramm="false"></label><button type="button" class="barbtn rs-remove">Remove</button></div>`;
  d.querySelector('.rs-words').value = words;
  $('msRs').appendChild(d); shareCover(d, true); msRsRenumber(); shareEyeSync('msRs', 'msRsEye', 'seeds');
  if (focus) d.querySelector('.rs-words').focus();
  return d;
}
function msRsRenumber() { $('msRs').querySelectorAll('.share h4').forEach((h, i) => { h.firstChild.textContent = `Seed ${i + 1}`; }); }
function msRsCover(on) { for (const s of $('msRs').querySelectorAll('.share')) shareCover(s, on); shareEyeSync('msRs', 'msRsEye', 'seeds'); }
function msRsClear() { $('msRs').innerHTML = ''; if (msModeV === 'restore') msRsAdd('', false); }
// Everything in the card back to its empty state: keys, seeds, name, address check, policy.
function msReset() {
  $('msKeys').value = ''; $('msKeys').classList.remove('secret'); msKeysPrivate = ''; msAddrKey = ''; $('msAddrBody').innerHTML = ''; $('msAccount').value = '0'; msGenCover(false); $('msGen').innerHTML = ''; $('msGenEye').classList.add('hidden'); msRsClear();
  $('msName').value = 'KeyPath multisig'; $('msThreshold').value = '2'; $('msGenCount').value = '3'; $('msGenWords').value = '12'; $('msScript2').value = 'p2wsh';
  msDemoKeys = null; msKeysSeen = ''; msGenState = null;
}
function msMode(m) {
  if (m !== msModeV) { msModeV = m; msReset(); } // a fresh slate for each panel; Restore opens with one empty seed card
  for (const [id, v] of [['msModeBuild', 'build'], ['msModeRestore', 'restore']]) $(id).setAttribute('aria-pressed', m === v);
  const card = $('multisig-card');
  for (const v of ['build', 'restore']) card.querySelectorAll('.ms-' + v).forEach((el) => el.classList.toggle('hidden', !el.classList.contains('ms-' + m)));
  msUpdate();
}
function msInit() {
  for (const [id, v] of [['msModeBuild', 'build'], ['msModeRestore', 'restore']]) $(id).addEventListener('click', () => msMode(v));
  $('msAccount').addEventListener('input', debounce(msUpdate, 250));
  const rsUpdate = debounce(msUpdate, 250);
  $('msRs').addEventListener('input', (e) => {
    const ta = e.target.closest('.rs-words');
    // Several seeds pasted at once, one per line: the first stays, each other line gets its own card. Only a paste or drop
    // splits, so typing is never moved under the caret, and only when every line is a whole seed, so one seed written
    // a word per line stays one seed.
    if (ta && /^insertFrom(Paste|Drop)$/.test(e.inputType || '')) {
      const lines = ta.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length > 1 && lines.every((l) => l.split(/\s+/).length >= 12)) { ta.value = lines[0]; let after = ta.closest('.share'); for (const l of lines.slice(1)) { const c = msRsAdd(l, false); after.after(c); after = c; } msRsRenumber(); }
    }
    rsUpdate();
  });
  $('msRs').addEventListener('click', (e) => {
    const rm = e.target.closest('.rs-remove'); if (!rm) return;
    rm.closest('.share').remove(); if (!$('msRs').children.length) msRsAdd('', false);
    msRsRenumber(); shareEyeSync('msRs', 'msRsEye', 'seeds'); msUpdate();
  });
  $('msRsAdd').addEventListener('click', () => msRsAdd());
  $('msRsEye').addEventListener('click', () => msRsCover(!$('msRs').classList.contains('covered')));
  for (let i = 1; i <= 15; i++) $('msThreshold').insertAdjacentHTML('beforeend', `<option>${i}</option>`);
  $('msThreshold').value = '2';
  $('msKeys').addEventListener('input', debounce(msUpdate, 250));
  for (const id of ['msThreshold', 'msScript2', 'msChain']) $(id).addEventListener('change', msUpdate);
  $('msName').addEventListener('input', debounce(msUpdate, 250)); // the setup file follows the name as it is typed
  $('msRows').addEventListener('input', debounce(msUpdate, 250));
  $('cosignerToMs').addEventListener('click', () => {
    const line = $('cosignerLine').dataset.value; if (!line) return toast('Enter a phrase first');
    if ($('msKeys').value.includes(line)) { toast('Already in the list'); }
    else { if (msModeV !== 'build') msMode('build'); $('msKeys').value = ($('msKeys').value.trim() ? $('msKeys').value.trim() + '\n' : '') + line; $('msScript2').value = $('msScript').value; msUpdate(); toast('Xpub added to the multisig wallet'); }
    $('multisig-card').scrollIntoView({ behavior: 'smooth' });
  });
  $('msDownload').addEventListener('click', () => {
    if (!msLast) return;
    saveBlob(new Blob([msLast.config], { type: 'text/plain' }), `${msLast.name.replace(/[^A-Za-z0-9_-]+/g, '-').toLowerCase() || 'multisig'}.txt`);
  });
  $('msAddrBody').addEventListener('click', async (e) => { const sp = e.target.closest('span[data-c]'); if (sp && (await copyText(sp.dataset.c))) toast('Copied'); });
  $('network').addEventListener('change', msUpdate);
  for (let i = 2; i <= 15; i++) $('msGenCount').insertAdjacentHTML('beforeend', `<option>${i}</option>`);
  $('msGenCount').value = '3';
  $('msGenBtn').addEventListener('click', () => msGenerate(false));
  $('msDemoBtn').addEventListener('click', () => msGenerate(true));
  for (const id of ['msClearBtn', 'msClearBtn2']) $(id).addEventListener('click', () => { msReset(); msUpdate(); toast('Multisig wallet cleared'); });
  $('msGenEye').addEventListener('click', () => msGenCover(!$('msGen').classList.contains('covered')));
  $('msGenCount').addEventListener('change', () => { if (+$('msThreshold').value > +$('msGenCount').value) $('msThreshold').value = $('msGenCount').value; msUpdate(); });
  document.addEventListener('click', async (e) => { const b = e.target.closest('#msGen .copy, #msRs .copy'); if (!b) return; if (!b.dataset.text) return toast('Enter a valid seed first'); if (await copyText(b.dataset.text, true)) flashCopied(b); });
  document.addEventListener('click', (e) => {
    const b = e.target.closest('#msGen .reveal, #msRs .reveal, #shShares .reveal'); if (!b) return;
    const s = b.closest('.share'); shareCover(s, !s.classList.contains('covered'));
    if (b.closest('#msGen')) shareEyeSync('msGen', 'msGenEye', 'seeds'); else if (b.closest('#msRs')) shareEyeSync('msRs', 'msRsEye', 'seeds'); else shareEyeSync('shShares', 'shSharesEye', 'shares');
  });
  const passApply = debounce(msPassApply, 250);
  document.addEventListener('input', (e) => { const inp = e.target.closest('#msGen .share-pass input'); if (inp) passApply(inp); });
  msMode('build');
}
// The generated phrases have their own cover, independent of the page-wide Hide private info, so revealing
// the page (for example with the demo phrase) never exposes them by accident.
function shareCover(share, on) {
  share.classList.toggle('covered', on);
  const b = share.querySelector('.reveal'); b.setAttribute('aria-pressed', on); b.textContent = on ? 'reveal' : 'hide';
}
// "covered" on the container means every share in it is covered; its eye button reveals all when that holds, hides all when it does not
function shareEyeSync(boxId, eyeId, noun) {
  const shares = $(boxId).querySelectorAll('.share');
  const all = shares.length > 0 && [...shares].every((s) => s.classList.contains('covered'));
  $(boxId).classList.toggle('covered', all);
  const b = $(eyeId); b.setAttribute('aria-pressed', all); b.lastChild.textContent = all ? `Reveal ${noun}` : `Hide ${noun}`;
}
function msGenCover(on) { for (const s of $('msGen').querySelectorAll('.share')) shareCover(s, on); shareEyeSync('msGen', 'msGenEye', 'seeds'); }
function shSharesCover(on) { for (const s of $('shShares').querySelectorAll('.share')) shareCover(s, on); shareEyeSync('shShares', 'shSharesEye', 'shares'); }
// A complete wallet: one fresh phrase per cosigner, keys filled in, threshold kept sensible.
// demo: the well-known all-"abandon" test phrases (entropy 0, 1, 2 … so each ends in a different checksum word), shown unblurred.
// The seeds are always English: it is the only language every hardware wallet accepts, and the only one SeedQR can carry.
function msGenerate(demo) {
  const n = +$('msGenCount').value, words = +$('msGenWords').value, script = $('msScript2').value, netc = net();
  const wl = wordlists.english.words, cosigners = [];
  for (let i = 0; i < n; i++) {
    const ent = new Uint8Array(words * 4 / 3); if (demo) ent[ent.length - 1] = i; else crypto.getRandomValues(ent);
    const phrase = bip39.entropyToMnemonic(ent, wl);
    cosigners.push({ phrase, pass: '', ...msSeedKey(phrase, '', script, netc) });
  }
  msGenState = { script, netc, seeds: cosigners };
  const t = Math.min(Math.max(1, +$('msThreshold').value || 2), n); // the policy chosen above, clamped to the number of seeds
  $('msThreshold').value = String(t);
  $('msName').value = `KeyPath ${demo ? 'demo ' : ''}${t}-of-${n}`;
  $('msKeys').value = cosigners.map((c) => c.line).join('\n'); msDemoKeys = demo ? $('msKeys').value : null;
  $('msGen').innerHTML = `<div class="share-list">${cosigners.map((c, i) => `<div class="share"><button class="copy" type="button" data-text="${esc(c.phrase)}">copy</button><button class="reveal" type="button" aria-pressed="true">reveal</button><button class="qr" type="button" data-fp="${esc(c.fp)}" aria-label="Show this seed as a QR code">${QR_ICON}</button><h4>Seed ${i + 1} of ${n}<small>fingerprint ${esc(c.fp)}</small></h4><ol>${c.phrase.split(' ').map((w, j) => `<li><i>${j + 1}</i><b>${esc(w)}</b></li>`).join('')}</ol><label class="share-pass"><input type="text" data-seed="${i}" placeholder="Optional passphrase" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" data-gramm="false"></label></div>`).join('')}</div>`;
  msGenCover(!demo); $('msGenEye').classList.remove('hidden');
  msUpdate();
  // new real seeds hide the whole page; the demo seeds are public, so only this card opens and nothing else private is uncovered
  if (demo) setCardHidden('multisig-card', false); else setHidden(true);
  toast(demo ? 'Demo wallet loaded: explore freely, never fund it' : `${n} seeds created and hidden`);
}
// A seed's multisig key at the BIP48 path for the chosen script type; the passphrase, if any, changes fingerprint and xpub alike.
function msSeedKey(phrase, pass, script, netc) {
  const root = HDKey.fromMasterSeed(bip39.mnemonicToSeedSync(phrase, pass), { private: netc.xprv, public: netc.xpub });
  const c = multisig.cosignerFromNode(root, [48 + H, netc.coin + H, 0 + H, multisig.SCRIPT_INDEX[script] + H]);
  return { fp: c.fp, line: `[${c.fp}${c.path}]${serExt(c.node, netc.xpub, false)}` };
}
// A passphrase typed on a created seed re-derives that seed's key and swaps its line in the xpubs box, so the wallet follows.
function msPassApply(inp) {
  if (!msGenState) return;
  const s = msGenState.seeds[+inp.dataset.seed], pass = inp.value;
  if (!s || pass === s.pass) return;
  const k = msSeedKey(s.phrase, pass, msGenState.script, msGenState.netc), box = $('msKeys');
  box.value = box.value.includes(s.line) ? box.value.replace(s.line, k.line) : (box.value.trim() ? box.value.replace(/\s*$/, '\n') + k.line : k.line);
  Object.assign(s, { pass, fp: k.fp, line: k.line });
  const share = inp.closest('.share');
  share.querySelector('h4 small').textContent = `fingerprint ${k.fp}${pass ? ' · with passphrase' : ''}`;
  const q = share.querySelector('.qr'); q.dataset.fp = k.fp; q.dataset.pass = pass ? '1' : '';
  msUpdate();
}
// The seeds created here re-derive their keys when the script type or network changes, each with its own passphrase:
// keys left at the old BIP48 script level (2' for P2WSH, 3' for P2TR) would build a wallet that restoring the same seeds
// with the new script type never finds.
function msGenRederive() {
  const script = $('msScript2').value, netc = net(), box = $('msKeys'), cards = $('msGen').querySelectorAll('.share');
  msGenState.seeds.forEach((s, i) => {
    const k = msSeedKey(s.phrase, s.pass, script, netc);
    box.value = box.value.includes(s.line) ? box.value.replace(s.line, k.line) : box.value;
    Object.assign(s, { fp: k.fp, line: k.line });
    const card = cards[i]; if (!card) return;
    card.querySelector('h4 small').textContent = `fingerprint ${k.fp}${s.pass ? ' · with passphrase' : ''}`;
    card.querySelector('.qr').dataset.fp = k.fp;
  });
  Object.assign(msGenState, { script, netc });
  if (msDemoKeys !== null) msDemoKeys = box.value; // the demo wallet stays the demo wallet
}
// any extended private key (xprv, tprv, yprv, zprv, Yprv, Zprv, uprv, vprv, Uprv, Vprv), whole or with a typo
const PRIVATE_KEY_RE = /\b[xtyzuvYZUV]prv[1-9A-HJ-NP-Za-km-z]{20,}/;
// A private key or a seed phrase in the xpub box hides with the card like any secret (and the wallet is refused until it is
// replaced by its xpub). A seed counts on one line, or as 12 or more words over several lines when there is no xpub among them.
// A changed text hides again even after a Reveal. Called from the input event, so nothing is drawn first, and from msUpdate.
function msKeysGuard() {
  const text = $('msKeys').value;
  const hasPrivate = PRIVATE_KEY_RE.test(text) || text.split('\n').some((l) => { const w = l.trim().split(/\s+/u); return w.length >= 12 && w.every((x) => /^\p{L}+$/u.test(x)); })
    || (!/[xtyzuvYZUV]pub/.test(text) && (text.match(/\p{L}{2,}/gu) || []).length >= 12);
  $('msKeys').classList.toggle('secret', hasPrivate);
  if (hasPrivate && text !== msKeysPrivate) setCardHidden('multisig-card', true);
  msKeysPrivate = hasPrivate ? text : '';
}
function msUpdate() {
  msLast = null; $('msOut').classList.add('hidden'); $('msWarnings').innerHTML = '';
  $('msTrNote').classList.toggle('hidden', $('msScript2').value !== 'p2tr');
  if (msGenState && (msGenState.script !== $('msScript2').value || msGenState.netc !== net())) msGenRederive(); // created seeds follow the script type and network
  const text = $('msKeys').value;
  const account = uint31($('msAccount').value);
  $('msAccount').classList.toggle('bad', account === null);
  if (account === null) { $('msPathLbl').textContent = '(invalid account)'; setMeter('msStatus', count('invalid account', 'bad') + note(INDEX_ERR)); return; }
  $('msPathLbl').textContent = `m/48'/${net().coin}'/${account}'/${multisig.SCRIPT_INDEX[$('msScript2').value]}'`;
  // runs before the empty check so every seed card's fingerprint line stays current, even as the last one is emptied
  const fromSeeds = msModeV === 'restore' ? msSeedCosigners($('msScript2').value, account) : { cosigners: [], errors: [] };
  const hasSeeds = msModeV === 'restore' && [...$('msRs').querySelectorAll('.rs-words')].some((t) => t.value.trim());
  if (!text.trim() && !hasSeeds) {
    const msg = msModeV === 'restore' ? 'Waiting for the wallet\'s seeds, xpubs or setup file.' : 'Waiting for the xpubs: paste them from each device, or press Create the seeds here.';
    setMeter('msStatus', note(msg)); return;
  }
  const parsed = multisig.parseCosigners(text, VERSION_TABLE);
  msKeysGuard();
  // a seed and its own xpub both entered count once
  const seedKeys = new Set(fromSeeds.cosigners.map((c) => multisig.keyId(c.node)));
  const dup = parsed.cosigners.filter((c) => seedKeys.has(multisig.keyId(c.node))).length;
  parsed.cosigners = [...fromSeeds.cosigners, ...parsed.cosigners.filter((c) => !seedKeys.has(multisig.keyId(c.node)))];
  parsed.errors = [...fromSeeds.errors, ...parsed.errors];
  if (dup) parsed.errors.push(`${dup === 1 ? 'one xpub line is' : dup + ' xpub lines are'} the xpub of a seed entered above, so it is counted once (level: note)`);
  if (parsed.meta.threshold >= 1 && parsed.meta.threshold <= 15) $('msThreshold').value = String(parsed.meta.threshold);
  if (text !== msKeysSeen) { msKeysSeen = text; if (parsed.cosigners.length >= 2 && parsed.cosigners.length <= 15) $('msGenCount').value = String(parsed.cosigners.length); } // "of N" follows newly pasted keys, but never overrides a later choice
  // a setup file's Format sets the script type; start again so the seeds above are derived for it too, not for the old type
  if (parsed.meta.script && parsed.meta.script !== $('msScript2').value) { $('msScript2').value = parsed.meta.script; return msUpdate(); }
  if (parsed.meta.name && $('msName').value === 'KeyPath multisig') $('msName').value = parsed.meta.name;
  const threshold = +$('msThreshold').value, script = $('msScript2').value, cos = parsed.cosigners, n = net();
  $('msTrNote').classList.toggle('hidden', script !== 'p2tr');
  const problems = [...parsed.errors.map((e) => (e.endsWith('(level: note)') ? { level: 'warn', text: e.replace(' (level: note)', '.') } : { level: 'bad', text: e })), ...multisig.validate(threshold, cos, S.net, script, parsed.meta)];
  $('msWarnings').innerHTML = problems.map((p) => `<div class="inputwarn${p.level === 'bad' ? ' bad' : ''}"><p>${esc(p.text)}</p></div>`).join('');
  if (problems.some((p) => p.level === 'bad')) { setMeter('msStatus', count(`${cos.length} key${cos.length === 1 ? '' : 's'} read`, 'bad')); return; }
  const d = multisig.buildDescriptors(threshold, cos, script, n.xpub);
  const name = $('msName').value.trim() || 'KeyPath multisig';
  const config = multisig.coldcardConfig(name, threshold, cos, script, n.xpub);
  msLast = { config, name, threshold, n: cos.length, fps: cos.map((c) => c.fp), format: multisig.MS_FORMAT[script], net: S.net, desc: d.combined };
  setBox('msDesc', d.combined); setBox('msDescRecv', d.receive); setBox('msDescChange', d.change); setBox('msConfig', config);
  const chain = +$('msChain').value, rows = Math.min(100, Math.max(1, parseInt($('msRows').value, 10) || 5));
  const demo = text.trim() === msDemoKeys;
  // the address check is rebuilt only when something it depends on changed; typing the wallet's name only changes the setup file
  const addrKey = [threshold, script, chain, rows, S.net, d.combined].join('|');
  if (addrKey !== msAddrKey || !$('msAddrBody').children.length) {
    $('msAddrBody').innerHTML = Array.from({ length: rows }, (_, i) => { const a = multisig.multisigAddress(threshold, cos, script, chain, i, n); return `<tr><td class="idx">${chain}/${i}</td><td><span data-c="${esc(a)}">${esc(a)}</span></td></tr>`; }).join('');
    msAddrKey = addrKey;
  }
  const nS = fromSeeds.cosigners.length, nX = cos.length - nS;
  const what = msModeV === 'restore' ? `rebuilt from ${nS ? nS + ' seed' + (nS === 1 ? '' : 's') : ''}${nS && nX ? ' and ' : ''}${nX ? nX + ' xpub' + (nX === 1 ? '' : 's') : ''}` : demo || $('msGen').children.length ? `built from the ${cos.length} seeds created here` : `built from the ${cos.length} pasted xpubs`;
  setMeter('msStatus', count(`${threshold} of ${cos.length} · ${multisig.MS_FORMAT[script]} · ${S.net === 'mainnet' ? 'mainnet' : 'testnet'}${demo ? ' · demo' : ''}`, demo ? 'warn' : 'ok') + note(demo ? `Demo wallet ${what}, from the public test seeds: explore it, never fund it.` : `Wallet ${what}.`));
  $('msOut').classList.remove('hidden');
}

/* ---------------- multisig lab: what do you need to keep? ---------------- */
// The lab's three public test seeds (entropy 0, 1 and 2) and their P2WSH multisig keys at m/48'/0'/0'/2'. The keys are written out
// rather than derived, which would cost three PBKDF2 runs at every page load; test/run.mjs re-derives them from the seeds.
const LAB_SEEDS = [
  { fp: '73c5da0a', xpub: 'xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf' },
  { fp: '88528570', xpub: 'xpub6DoGe48oaqUZqN2XCWSA92wmBW8veSMNn23eCt76bi5sxHUoHjHPQweJy4VJV293e8yNW9cbWMkSWX9TybwbuaFuo6UQFjBTg2TMGfkXsgt' },
  { fp: 'd0e9e0c4', xpub: 'xpub6ExMwu3iRkDjWLMR6eXdqq85uAGCezZMXUnWhW8NhF3KN5pMDghg4qtfqtwZzmwXGxcAJ6J8Dhau1DrYcUnLj5qkzwQYUYPYt5rhVk7yGZD' },
];
function labInit() {
  const netc = NETS.mainnet;
  const seeds = LAB_SEEDS.map(({ fp, xpub }, k) => {
    const ent = new Uint8Array(16); ent[15] = k;
    return { phrase: bip39.entropyToMnemonic(ent, wordlists.english.words), fp, node: HDKey.fromExtendedKey(xpub, { private: netc.xprv, public: netc.xpub }), xpub };
  });
  const target = multisig.multisigAddress(2, seeds, 'p2wsh', 0, 0, netc);
  $('labRows').innerHTML = seeds.map((sd, i) => `<tr><td><strong>Seed ${i + 1}</strong><small>abandon × 11, ${esc(sd.phrase.split(' ').pop())}</small><span class="xk" data-lab-xk="${i}"></span></td><td><label><input type="checkbox" data-lab-seed="${i}"> the 12 words<small>fingerprint ${esc(sd.fp)}</small></label></td><td><label><input type="checkbox" data-lab-xpub="${i}"> its xpub<small>${esc(sd.xpub.slice(0, 12))}…</small></label></td></tr>`).join('');
  const have = () => ({ seed: [0, 1, 2].map((i) => $('labRows').querySelector(`[data-lab-seed="${i}"]`).checked), xpub: [0, 1, 2].map((i) => $('labRows').querySelector(`[data-lab-xpub="${i}"]`).checked), def: $('labDef').checked });
  const YES = '<span class="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M7.5 12.5l3 3 6-7"/></svg></span>';
  const NO = '<span class="mark"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7"/></svg></span>';
  const box = (level, tag, html) => `<div class="limit verdict ${level}">${level === 'good' ? YES : level === 'no' ? NO : '<span class="mark"></span>'}<span class="lm-tag">${tag}</span><p>${html}</p></div>`;
  const update = (e) => {
    // a seed implies its xpub: the xpub box follows the seed box and is greyed out while the seed is ticked
    [0, 1, 2].forEach((i) => { const sd = $('labRows').querySelector(`[data-lab-seed="${i}"]`), xp = $('labRows').querySelector(`[data-lab-xpub="${i}"]`); if (sd.checked || (e && e.target === sd)) xp.checked = sd.checked; xp.disabled = sd.checked; });
    const h = have();
    const known = seeds.map((_, i) => h.def || h.seed[i] || h.xpub[i]);
    const how = seeds.map((_, i) => (h.seed[i] ? 'comes from its seed' : h.def ? 'comes from the configuration' : h.xpub[i] ? 'was kept on its own' : 'is missing'));
    const nSeeds = h.seed.filter(Boolean).length, nKnown = known.filter(Boolean).length, missing = seeds.map((_, i) => i).filter((i) => !known[i]);
    const canFind = nKnown === 3, canSpend = canFind && nSeeds >= 2;
    seeds.forEach((_, i) => { const el = $('labRows').querySelector(`[data-lab-xk="${i}"]`); el.className = 'xk ' + (known[i] ? 'ok' : 'bad'); el.textContent = known[i] ? '✓ xpub known' : '✗ xpub missing'; });
    let out = box('', 'Xpubs known', `<strong>${nKnown} of 3</strong> are known. ` + seeds.map((_, i) => `Seed ${i + 1}'s xpub ${how[i]}`).join('. ') + '.');
    if (canFind) out += box('good', 'Find the coins', `<strong>Yes.</strong> All three xpubs are known, so the wallet's addresses can be rebuilt. First address: <code>${esc(target)}</code>`);
    else {
      let alt = '';
      if (nKnown >= 2) { const partial = seeds.filter((_, i) => known[i]); alt = ` Building a wallet from only the ${nKnown} xpubs you have gives <code>${esc(multisig.multisigAddress(Math.min(2, nKnown), partial, 'p2wsh', 0, 0, netc))}</code>: a different wallet, with no coins in it.`; }
      out += box('no', 'Find the coins', `<strong>No.</strong> The xpub of seed ${missing.map((i) => i + 1).join(' and seed ')} is unknown, so the wallet's addresses cannot be rebuilt and the coins cannot even be located.${alt}`);
    }
    if (canSpend) out += box('good', 'Spend', `<strong>Yes.</strong> ${nSeeds} of 3 seeds can sign, and the wallet can be rebuilt. Enter the seeds into wallets, load the configuration, and spend.`);
    else if (!canFind && nSeeds >= 2) out += box('no', 'Spend', `<strong>No.</strong> ${nSeeds} seeds are enough to sign, but the wallet cannot be rebuilt, so there is nothing to sign.`);
    else out += box('no', 'Spend', `<strong>No.</strong> ${nSeeds === 0 ? 'No seed' : 'Only 1 seed'} present; 2 of 3 must sign.${nSeeds === 0 && canFind ? ' Xpubs alone can only watch the coins, never move them.' : ''}`);
    if (!canSpend) {
      const fixes = [];
      if (missing.length) fixes.push(`the xpub of seed ${missing.map((i) => i + 1).join(' and of seed ')} (its 12 words would do, since an xpub derives from its seed) or else the wallet configuration`);
      if (nSeeds < 2) fixes.push(`${2 - nSeeds} more seed${2 - nSeeds > 1 ? 's' : ''}`);
      out += box('', 'To recover', `You still need ${fixes.join(', and ')}.`);
    }
    out += box('', 'Lesson', 'Keep the wallet configuration with every seed backup. Then any 2 of the 3 seeds, plus that one public file, recover the wallet.');
    $('labVerdict').innerHTML = out;
    // the scenario button matching the current boxes stays highlighted
    // (an xpub implied by its seed is ignored on both sides, since ticking a seed ticks its xpub)
    const norm = (spec) => { const [sd, xp, df] = spec.split('|'); const S = sd.split(','), X = xp.split(','); return S.join(',') + '|' + X.map((v, i) => (S[i] === '1' ? '0' : v)).join(',') + '|' + df; };
    const cur = norm([h.seed, h.xpub].map((a) => a.map((v) => (v ? '1' : '0')).join(',')).join('|') + '|' + (h.def ? '1' : '0'));
    $('lab-card').querySelectorAll('[data-lab]').forEach((b) => b.setAttribute('aria-pressed', norm(b.dataset.lab) === cur));
  };
  const set = (spec) => { const [sd, xp, df] = spec.split('|'); sd.split(',').forEach((v, i) => { $('labRows').querySelector(`[data-lab-seed="${i}"]`).checked = v === '1'; }); xp.split(',').forEach((v, i) => { $('labRows').querySelector(`[data-lab-xpub="${i}"]`).checked = v === '1'; }); $('labDef').checked = df === '1'; update(); };
  $('lab-card').addEventListener('change', update);
  $('lab-card').querySelectorAll('[data-lab]').forEach((b) => b.addEventListener('click', () => set(b.dataset.lab)));
  $('labClear').addEventListener('click', () => set('0,0,0|0,0,0|0'));
  set('0,0,0|0,0,0|0');
}

/* ---------------- tooltips & definitions ---------------- */
const GLOSS = window.KEYPATH_GLOSSARY || {};
function initTips() {
  const box = $('tipBox'); let pinned = null, current = null;
  const show = (el) => {
    if (document.documentElement.classList.contains('no-tips')) return;
    const g = GLOSS[el.dataset.tip]; if (!g) return;
    current = el; box.innerHTML = `<strong>${esc(g.t)}</strong>${esc(g.d)}`; box.hidden = false;
    const r = el.getBoundingClientRect(); const bw = box.offsetWidth, bh = box.offsetHeight;
    let left = Math.min(Math.max(8, r.left + r.width / 2 - bw / 2), innerWidth - bw - 8);
    let top = r.bottom + 8; if (top + bh > innerHeight - 8) top = r.top - bh - 8;
    box.style.left = left + 'px'; box.style.top = Math.max(8, top) + 'px';
  };
  const hide = () => { box.hidden = true; current = null; if (pinned) { pinned.removeAttribute('aria-expanded'); pinned = null; } };
  // On touch there is no hover: only the "?" buttons open tips (tap to pin, tap again or elsewhere to close).
  document.addEventListener('pointerover', (e) => { if (pinned) return; const el = e.target.closest('[data-tip]'); if (!el || el === current) return; if (e.pointerType === 'touch' && !el.classList.contains('tip')) return; show(el); });
  document.addEventListener('pointerout', (e) => { if (pinned) return; const el = e.target.closest('[data-tip]'); if (el && !el.contains(e.relatedTarget)) hide(); });
  document.addEventListener('focusin', (e) => { const el = e.target.closest('.tip[data-tip]'); if (el && !pinned) show(el); });
  document.addEventListener('focusout', (e) => { if (!pinned && e.target.closest && e.target.closest('.tip[data-tip]')) hide(); });
  document.addEventListener('click', (e) => {
    const el = e.target.closest('.tip[data-tip]');
    if (el) { e.preventDefault(); if (pinned === el) { hide(); return; } if (pinned) pinned.removeAttribute('aria-expanded'); pinned = el; el.setAttribute('aria-expanded', 'true'); show(el); return; }
    if (pinned) hide();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') hide(); });
  $('tipsBtn').setAttribute('aria-pressed', !document.documentElement.classList.contains('no-tips'));
  $('tipsBtn').querySelector('span:last-child').textContent = document.documentElement.classList.contains('no-tips') ? 'Tooltips off' : 'Tooltips on';
  $('tipsBtn').addEventListener('click', () => {
    const off = document.documentElement.classList.toggle('no-tips'); hide();
    $('tipsBtn').setAttribute('aria-pressed', !off); $('tipsBtn').querySelector('span:last-child').textContent = off ? 'Tooltips off' : 'Tooltips on'; try { localStorage.setItem('keypath-tips', off ? 'off' : 'on'); } catch (e) {}
    toast(off ? 'Tooltips off' : 'Tooltips on');
  });
  addEventListener('scroll', () => { if (!box.hidden) hide(); }, { passive: true });
  // Definitions list, generated from the same glossary (deduplicated by title).
  const seen = new Set();
  $('defList').innerHTML = Object.values(GLOSS).filter((g) => !seen.has(g.t) && seen.add(g.t)).sort((a, b) => a.t.localeCompare(b.t)).map((g) => `<div><dt>${esc(g.t)}</dt><dd>${esc(g.d)}</dd></div>`).join('');
}

/* ---------------- session hygiene ---------------- */
// Every secret on the page and in memory: the fields, the multisig card (seeds created or entered, and the state behind them),
// recovered phrases and the QR window's data. Clear all and leaving the page share it, so neither can miss a part.
function clearSecrets() {
  for (const id of ['phrase', 'passphrase', 'entropy', 'shPass', 'shInput', 'shPassR']) $(id).value = '';
  msReset(); msUpdate();
  $('rootOut').textContent = ''; S.rootFromKey = false; S.seed = null; S.root = null; S.shRecovered = null; shLastPhrase = null;
  lastPastedKey = ''; lastValidPhrase = ''; $('csvPriv').checked = false; // so the same key or phrase pasted again blurs again, and no copy stays in memory
  onPhraseInput(false); shamirClear(); shamirRecover();
  qrClose();
}
function wipeAll() { $('printSheet').innerHTML = ''; clearSecrets(); }
// Leaving the page (navigation, tab close, back/forward cache) wipes every secret from the DOM.
addEventListener('pagehide', wipeAll);
// Five minutes without activity re-blurs private values; nothing is deleted.
let idleTimer;
function idleReset() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => { if (!allHidden() || qrSecretRevealed()) { setHidden(true); toast('Private info hidden after 5 minutes idle'); } }, 5 * 60 * 1000);
}
for (const ev of ['pointerdown', 'keydown', 'scroll', 'input']) addEventListener(ev, idleReset, { passive: true });
idleReset();
// Connection indicator. navigator.onLine can say "online" without real internet, but "offline" is reliable.
function netStatus() {
  const off = navigator.onLine === false; const el = $('netStatus');
  el.hidden = false; el.classList.toggle('off', off);
  $('netStatusText').textContent = off ? 'This computer is offline. Good.' : 'This computer is connected to a network. For real funds, disconnect before generating or entering a seed phrase.';
}
addEventListener('online', netStatus); addEventListener('offline', netStatus); netStatus();

/* ---------------- init ---------------- */
$('coin').value = S.coin;
selectTab('bip84');
shamirInit();
msInit(); labInit();
initTips();
})();
