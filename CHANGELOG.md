# Changelog

## v2.20.7 — 2026-12-28

- **Security fix: pasted secrets are hidden before they are drawn on screen.** Before, entropy, a private key, or a phrase pasted over another one showed for up to about 300 ms before hiding. Incomplete or mistyped secrets, passphrases and single Shamir shares stayed visible after a paste. Now anything pasted, dropped, autofilled or restored by undo into a secret field hides at once, valid or not. The demo phrase and xpubs stay readable, because they are public.
- The page no longer uncovers itself when new entropy does not make a valid phrase. Only Reveal, Clear all and the demos uncover anything.
- The multisig xpub box now also hides a private key when the account number is invalid, and a seed pasted over several lines.

## v2.20.6 — 2026-12-14

- The footer now describes KeyPath as a complete offline Bitcoin seed workbench, from dice rolls and Shamir backups to Taproot addresses and multisig wallets, instead of a re-imagining of Ian Coleman's BIP39 tool with Taproot. The Original tool link still credits his tool, and the README says where KeyPath began.

## v2.20.5 — 2026-12-13

- The row of section buttons under the title is now a Jump to dropdown, with a Download app button beside it that goes to the Download section, where the file and its hash are. Both fit on one line on a phone.
- The Download item is no longer in the menu.

## v2.20.4 — 2026-12-13

- In the Paper theme, narrow windows and phones now get two pencil doodles beside the logo, the tally marks and the coin, which scroll with the page. From 1100 px wide the margin doodles take over as before.
- The orange network dot stays round when its sentence wraps on narrow screens, and now sits at the start of the sentence.

## v2.20.3 — 2026-12-13

- Hidden secrets now show a short, strongly blurred paragraph of random letters, wrapped to each box in its own font, instead of a cover that filled the whole field. The letters are fake, the same length for every secret, and new each time Generate or Try the demo phrase is pressed, so a screenshot shows nothing of the real words or their lengths. The real text stays invisible underneath. The Seed QR shows a blurred random code.
- Each box shows its own random letters, so the phrase box and the numbered list no longer look identical.
- In the Paper theme, the pencil marks in the margins now show on windows from 1100 px wide, sliding off the window edge as it narrows so they stay clear of the text.

## v2.20.2 — 2026-12-13

- Hidden secrets are no longer blurred. A blur keeps each word's length and outline, and with only 2,048 possible words that is enough to guess a phrase from a screenshot. The real text now turns invisible and a ready-blurred decoy shows in its place; the Seed QR code is hidden the same way.
- A multisig setup file can no longer list one key twice in disguise. Keys are compared by their public key, so a relabelled copy or one with a different chain code is caught, where before one party could hold two of three keys unnoticed.
- The page stays blank inside another site's frame, so it cannot be overlaid or clicked through, and it asks the browser not to translate it, because translating sends the page's text away.
- Cmd/Ctrl+S saves the page only after Clear all: a saved page holds every word, seed and key on screen. Printing the page leaves secrets and share words blank.
- Download CSV and Copy CSV leave out private keys unless Include private keys is ticked.
- The content is narrower on smaller screens: 1280 px on a 2560-wide screen, about 1100 on 1920 and 980 on laptops.
- Smaller fixes: a setup file that changes the script type re-derives the seeds for it; pasting the same xprv again after Clear hides it again; a seed phrase pasted into the xpub box is hidden; a mistyped Shamir share word is no longer repeated in the error; shares with an iteration exponent above 8, which would freeze the page for minutes, are refused.
- Releases are immutable and carry a signed build attestation: check a download with `gh attestation verify keypath.html --repo seQRets/Keypath`.

## v2.20.1 — 2026-12-07

- Release notes now open with the SHA-256 of keypath.html in a box whose copy button gives just the hash. The Assets list copies it with a "sha256:" prefix, which hash checkers reject. The changelog for the version follows, and a release without a changelog entry is refused.
- The Verify item in the security details links to the latest release page and says where to copy the hash from.
- The security details match the security review: the blur also covers a real phrase or private key that is pasted or typed (the demo phrase stays visible), secret fields turn off autocomplete, autocorrect, spell check and Grammarly, the clipboard clear waits until the page is back in front, and every release is rebuilt from source and refused unless it matches.
- The entropy notes are written in full sentences.
- Paper theme: the coffee ring is three times larger and sits partly under the cards, and the "?" buttons fill with dark ink instead of rust brown when open.

## v2.20.0 — 2026-12-06

- Six themes, chosen from a picker in the menu: Light, Paper and High contrast on the top row, Dark, Dim and Terminal below. Until one is picked, the page follows the computer's light or dark setting and the picker lights Light or Dark to match; a choice is saved and applied before the page appears.
  - Dim is the dark theme lifted from black to warm charcoal, with solid cards and a faint amber glow.
  - Paper is ruled notebook paper with a red header line, grain, uneven tone and a faint fold, anchored to the window so only the content scrolls. On wide screens the margins carry pencil marks (a key, a circled ₿, tally marks, two of three circles shaded), eraser patches, smudges and coffee-cup rings, and section headings get a pencil underline.
  - Terminal is a green-phosphor screen: bright green monospace text on near-black, square corners, solid green buttons and faint scanlines. The scanlines stay out of the QR and print windows, so codes scan clean.
  - High contrast is black on white with black borders and no glow, shadows or gradients; every text colour except the brand title is at least 7:1 (WCAG AAA).
- The page is wider on large screens: content now runs up to 1280 px instead of 840 px, so xpubs, descriptors and setup files wrap onto fewer lines, while paragraphs keep a comfortable reading width. On screens at least 1024 px wide, each address in the address table stays on one line.
- The note under the download buttons spans the width of its box.
- The Cards item in the entropy notes now matches how cards are counted: drawn one after another from one shuffled deck with none put back, so a full deck gives 225 bits. If any card repeats, every card counts in full.

## v2.19.1 — 2026-12-06

- The QR code library is updated from qr 0.7.0 to 0.7.2, by the same author and with no new dependencies. The new version draws codes faster; 6,000 random SeedQR, Compact SeedQR and text codes came out exactly the same as before, and the tests still read every code the page draws back and check it.

## v2.19.0 — 2026-12-06

Security review. Nothing here changes any phrase, key or address KeyPath produces; the 231 tests confirm the standard vectors still match.

- One copy of the code that decides where coins go. Paths, keys, addresses, descriptors, BIP85 child phrases and SeedQR now live in one shared module that the page, the multisig builder and the tests all use, so there is one place to review.
- Index and path boxes refuse anything that would quietly change the path: negative numbers, numbers of 2^31 or more, and forms such as "1e3" or "0x10".
- Multisig setup files are read more strictly. Only exact format names are accepted (a legacy P2SH file gets an error explaining that it would give different addresses), the policy must be readable and match the number of keys entered, origin paths must be valid, and only the standard /0/*, /1/* and /<0;1>/* endings are allowed.
- A private key pasted into the multisig xpubs box is refused, and the card is blurred straight away.
- SeedQR is offered for English phrases only. The format is defined on the English word list, so a code made from another language would restore a different wallet; the Seed QR button is turned off with a note explaining why. Seeds created in the multisig card are always English.
- Shamir backup names the phrase's language when splitting and when recovering, because the phrase must be restored in the language it was written in. Changing the language menu re-spells a recovered phrase straight away.
- The page hides itself whenever a new real phrase or private key is generated, pasted or typed. The demo phrase stays visible, and the multisig demo opens only its own card.
- A root key from the other network switches the page to that network. An invalid root key clears everything derived from the previous one, and switching between derivation paths leaves no old values behind.
- The clipboard clear after 60 seconds now waits until the page has focus if it is in the background at that moment, because browsers only allow it then. Every copy notice says so.
- CSV downloads and copies include only the columns that are switched on, so private keys go into the file only when their column is on.
- Card entropy is counted as cards drawn from one shuffled deck without repeats: 23 cards give 122 bits, and 52 give 225.
- Secret fields turn off autocomplete, autocorrect, spell check and Grammarly.
- Unused styles, element ids, library exports and a leftover debug hook were removed. The bundled libraries went from 351 KB to 232 KB.
- The deployment and release workflows first run a read-only check: a clean install from the lockfile, the tests, and a rebuild that must match the committed file exactly. Each job has only the permissions it needs, and every GitHub Action is pinned to an exact commit.

## v2.18.0 — 2026-12-06

- Squared corners everywhere. Cards, boxes and fields have small, square corners, and buttons, switches, chips and the section links at the top are no longer pill-shaped. Only the round "?" buttons, the numbered step badges, the menu button and the network dot stay circular.
- New "Master key · m" option in the Derivation card's Choose path menu, for services such as BitGo that ask for the master xpub when you supply your own backup key. It shows the master private and public keys, with a "Depth 0 · master key" check under the xpub so it is clear the right key was copied. The "?" beside the xpub warns that anyone who has it can see every address on the seed, and that if any single child private key below it ever leaks, the master private key can be calculated from the two. No descriptor and no address table are shown at this level, because no standard wallet uses them.

## v2.17.5 — 2026-11-05

- The warning at the top of the page is clearer. Its first line says "seed phrase" instead of "phrase", and its Read more text now names what never to paste or share (the seed phrase or keys). "Download this file" is now a link to the latest release's keypath.html.

## v2.17.4 — 2026-11-05

- The page uses the computer's own system fonts: SF Pro and SF Mono on a Mac, Segoe UI and Consolas on Windows, with Avenir Next for the title. IBM Plex is gone from the font lists. It was never built into the file, so it only appeared on computers that already had it installed.
- The status messages under each card, such as "enter or generate a valid phrase first", "checksum failed" and "2 of 3 · P2WSH · mainnet", use the regular text font instead of the monospace font used for keys and addresses, and are slightly larger and lighter, to match the notes beside them.
- The Security section's Randomness item now names the random number generator. Every random value comes from the browser's crypto.getRandomValues() (the Web Crypto API), which draws on the operating system's secure random source; the code contains no Math.random and no generator of its own, and Generate is turned off rather than weakened when the browser has no secure source.

## v2.17.3 — 2026-11-04

- Buttons no longer have a blurred glow or shadow around them. The orange buttons had an orange glow in both themes, the selected side of each switch had one in light mode, and the round menu button had a soft grey shadow in light mode. All of them now have clean edges.

## v2.17.2 — 2026-10-24

**Fixes from a full code review: multisig script types, Restore in every language, and tighter privacy.**

- Seeds created in the multisig card follow the script type and network. Before, switching the script type after "Create the seeds here" (for example from P2WSH to P2TR) kept keys made for the old type, which built a wallet that restoring the same seeds with the new type would never find. Each seed now re-derives its key, with its passphrase, whenever the script type or network changes. A pasted xpub whose path belongs to a different script type now gets a warning.
- Restoring a multisig wallet accepts Spanish, French and Japanese seeds typed with accents or kana. Before, most of them were refused as "not a valid seed".
- Hiding private info, from the menu or after five idle minutes, also covers an open QR window that shows a secret. Before, a revealed SeedQR stayed on screen above the hidden cards. Closing the window now also discards the words or share behind the code.
- The clipboard clear no longer erases something copied later: any later copy cancels it. The page reads the clipboard back only where the browser already allows it, so no permission prompt appears.
- Clear all, and leaving the page, reset the whole multisig card, including the seeds created there, and the last recovered Shamir phrase. Before, a Hide seeds button and the created seeds stayed behind.
- Shamir Recover accepts the lines that Copy all shares writes ("Share 1 of 3 (2 needed): …"), and hides the page again whenever it recovers a different phrase.
- Coin, account, change, the BIP85 index and the multisig account accept only whole numbers from 0 to 2147483647, and say so when a number is out of range. Before, a negative account quietly gave a non-standard path, and a large BIP85 index left the previous child phrase on screen. The address table's starting index stays in range.
- The entropy panel's word indexes no longer show -1 when the phrase has capitals or extra spaces.
- Restoring a multisig wallet no longer recalculates every seed when only the name, the number of rows or the signatures needed changes.
- The BIP48 key line clears along with the other results, and fields with an invalid entry show a red border in both themes.

## v2.17.1 — 2026-10-14

- Light mode has the same bold look as dark mode. It used to keep the older parchment colours; now it has white cards on an off-white page with a soft amber glow at the top, light code boxes with dark text, and darker amber text that is easy to read on white. It shares dark mode's brand mark, the gradient "Key" in the title, the gradient primary buttons, switches, step badges and eye, the rounded cards, a dark tooltip and a blurred backdrop behind the QR window. The QR tile has a thin edge so it stands out on the white window.
- The menu at the top right is solid black in dark mode. Before, the page showed through it when it was open.
- The orange buttons no longer have a thin pale ring around them. It showed most in light mode, between the button and its glow.

## v2.17.0 — 2026-10-10

**Shamir shares get QR codes and backup cards, and section 1 is "Seed phrase".**

- Each Shamir share has a QR button beside reveal and copy. Its window shows the share's words as a plain-text QR code, since SLIP-39 shares have no SeedQR-style format; it is covered until revealed and offers Download PNG and Print card, with the same flat or fold-over choice as the seeds. The share card shows Shamir Share Backup, the date and the share set in brackets, like [3050], which tells which shares belong together. Like the seed cards, it names no share number, count or threshold.
- The first card is titled Seed phrase instead of Recovery phrase, and its "?" notes that it is also known as a mnemonic phrase or a recovery phrase. The page now uses "seed phrase" throughout: the intro, the glossary and the page description.

## v2.16.0 — 2026-10-10

**Multisig seeds get backup cards, and the wallet's configuration gets its own.**

- Each multisig seed's SeedQR window has Download PNG and Print card, with the same flat or fold-over choice as the main seed. A multisig seed's card is deliberately the same as any seed's: it names no wallet, policy or seed number, which would tell a finder that one more seed might be enough and how many others to look for.
- The Descriptor's QR window prints a Multisig Wallet Configuration card: the descriptor as a QR, the wallet name, policy, script type and network, and every seed's fingerprint. It is marked public, since it can watch the wallet but never spend, and a copy belongs with every seed.
- Seed cards show less: Seed Phrase Backup, the SeedQR format, the date and the fingerprint of the words alone, printed in brackets like [73c5da0a] so it can be matched against the configuration card. The word count is gone. A seed's PNG is named by format and fingerprint.
- Cards no longer name devices or wallets, which would go out of date: they say to scan with any wallet that reads SeedQR, or to import into any wallet that reads output descriptors.
- "Wallet definition" is now "wallet configuration" everywhere: the multisig card, the Multisig lab, the glossary and the printed card.
- The derivation path card's six tabs, whose labels had shrunk to fragments, are now one "Choose path" menu: BIP84 Native SegWit, BIP86 Taproot, BIP49 Nested SegWit, BIP44 Legacy, BIP48 Multisig key and Custom.
- Every menu on the page shows its dropdown arrow again. Since v2.10 the arrow vanished in dark mode, and in both themes while a menu was focused.

## v2.15.1 — 2026-10-10

- Print card now asks which card to print before the print dialog opens. In v2.15.0 the layout followed the orientation chosen in the print dialog, and nothing on screen said so, so the fold-over card was easy to miss. Pressing Print card shows two choices with a sketch of each, a flat card (portrait, with the code large and nothing to fold) and a fold-over card (landscape, folded twice to close the code inside), plus Back. The print dialog then opens already set to that card's orientation, on whatever paper is chosen there, with only that card on the page.

## v2.15.0 — 2026-10-10

**The SeedQR can be downloaded or printed as a backup card.**

- The Seed QR window for the main phrase has Download PNG and Print card, for both the Standard and the Compact SeedQR. The PNG is black on white with a wide quiet zone. Print card follows the orientation chosen in the print dialog, on any paper: portrait (the default) gives a flat backup card with the code large, and landscape gives a fold-over card with the code in the top-left quarter and fold lines through the middle, so folding the page in half and in half again closes the code inside. Each card shows the format, the word count, the date and the fingerprint of the words alone; it never mentions a passphrase, since the code does not hold one. The card exists only while printing and is removed when the print dialog closes. The PNG holds the whole phrase unencrypted, so printing is the safer choice.
- The QR window is simpler: the format choice, one row of equal buttons (Reveal / Hide, Download PNG, Print card) and a full-width Close. Each kind of QR shows only the buttons it uses; public keys and files show just Close.
- The white tile behind each QR in the window fits the code instead of spanning the window, with a thinner white border, so the code has room around it.
- In dark mode the QR window is solid over a deeper, blurred backdrop. Before, the page's buttons showed through it.

## v2.14.0 — 2026-09-29

**Restoring a multisig wallet works like building one: a card for every seed.**

- The Restore side's seeds box was a single field that blurred as soon as a seed was typed, with no way to reveal it. Restore now has the same layout as Build: Add a seed, Clear, and a Reveal seeds / Hide seeds button, with one card per seed. Each card has a box for the seed's words, its own reveal button, a SeedQR, copy, an optional passphrase, and Remove. Cards start hidden, and their words stay typeable while hidden. A card's fingerprint line follows what it holds and says "with passphrase" when one is set. Hiding everything, from the menu or after five idle minutes, covers these cards too.
- A seed made with a passphrase can now be restored directly: enter the passphrase on its card. Restoring the three public demo seeds this way gives exactly the same descriptor as the Build side's demo wallet.
- Several seeds pasted at once, one per line, split into separate cards. A single seed pasted one word per line stays one seed, and typing is never rearranged.
- The Clear button beside Generate now reads "Clear all", because it empties the whole page, not just the recovery phrase.

## v2.13.1 — 2026-09-29

- A phrase typed by hand is hidden from its first letter. Before, it stayed readable until the last word made it valid, and a pasted phrase showed for a fifth of a second. The first character typed or pasted into an empty phrase box now hides all private information at once; the box stays typeable, with a red ring marking it. Pressing Reveal to check the spelling holds while typing continues, and the phrase hides again once it is complete and valid. The demo phrase stays visible.
- The status line under the phrase no longer spells out the word being typed. Its list of unrecognised words, which always held the half-typed word, now blurs with the card; the count of unrecognised words and the checksum result stay readable.

## v2.13.0 — 2026-09-20

**A passphrase for any seed created in the multisig card.**

- Each seed created by "Create the seeds here" has an optional passphrase box. Typing one re-derives that seed's fingerprint and BIP48 xpub, swaps its line in the xpubs box and rebuilds the wallet; the card shows the new fingerprint marked "with passphrase", and clearing the box puts the original key back. The passphrase hides and reveals with its seed and stays typeable while hidden. The seed's copy and SeedQR carry the words only, and the QR says so when a passphrase is in use. The key matches what the Recovery phrase card's passphrase box and the BIP48 tab produce for the same seed.
- The Restore side's seeds hint says where a seed that uses a passphrase goes: into the Recovery phrase card with its passphrase, after which the BIP48 tab's button adds its xpub.
- The paragraph under each card title is gone: the card's "?" already said the same thing. The one fact each paragraph held that its tooltip lacked now lives in the tooltip (the checksum in the last word, SLIP-39 and Trezor, the phrase alone restoring everything, the tabs being the standard routes, click to copy). The multisig Build paragraph keeps only its instruction.

## v2.12.2 — 2026-09-18

- Shamir shares hide one by one, like the multisig seeds. Each created share carries its own reveal button and blurs only its word list, and a Hide shares / Reveal shares button beside Create shares sets them all. Shares of a real phrase start covered the moment they are created (before, they could appear in the open); demo shares stay visible. Hiding the Shamir card or any hide-all still covers every share, and revealing stays deliberate, per share or all at once.

## v2.12.1 — 2026-09-18

- The new qr buttons on the key and file boxes were transparent and sat where long values wrap, so the text ran straight through them. Every QR trigger is now the same small icon button with a solid background, and the boxes leave room for it, so the text wraps before the buttons. The seed cards in the multisig card use the same icon.

## v2.12.0 — 2026-09-18

**QR codes for the public values, and each multisig seed as a SeedQR.**

- The account public key, the BIP48 key with origin, the multisig xpubs, the descriptor and the setup file each have a qr button beside copy. These codes open in the clear: they are public information that can watch but never spend. The account key's code encodes exactly what is displayed, so the xpub ↔ zpub and key-origin choices carry through.
- Every seed created in the multisig card has its own SeedQR, with the Standard / Compact toggle and the seed's fingerprint, covered until deliberately revealed.
- The seeds created in the multisig card blur one level deep instead of two, and each seed carries its own reveal button beside copy and qr. The card header's eye is gone; the Hide seeds / Reveal seeds button above the seeds sets them all, every hide-all path (menu, a new phrase, a Shamir recovery, five idle minutes) still covers them, and revealing stays deliberate and per seed.
- Hiding is instant. The blur used to fade in, leaving a freshly generated phrase readable for a split second; revealing still fades.
- The derivation path pill copies on click, like the two master-fingerprint values.
- The wallet name field sits above the setup file it names, updates the file as it is typed, and caps at the 20 characters the file format keeps. The two account-key checkboxes are centred, and the BIP48 tab wears a MULTISIG badge like BIP86's TAPROOT.
- Far less text on the page. The wallet definition, multisig card, Multisig lab, derivation card, Shamir card and seed card keep one sentence per thing, with the teaching behind the "?" tips; the master fingerprint's paragraph moved into its tip.

## v2.11.3 — 2026-09-17

- A new checkbox under the account keys, "Show [fingerprint/path] in front", turns the account keys into descriptor-style keys with the key origin attached, like [73c5da0a/84h/0h/0h]xpub…, and back. It combines with the xpub ↔ zpub switch, works on the multisig tab too, and its "?" explains what the bracket means. Wallets such as Sparrow and multisig coordinators read this prefix to learn which seed a key came from.
- The Account level introduction now says what the key is for: paste the account extended public key into Sparrow or another wallet to create a watch-only wallet, which sees addresses and balance but can never spend. The output descriptors remain the equivalent route for Bitcoin Core and other descriptor wallets.
- The two account-key checkboxes sit in a properly spaced row instead of running together.

## v2.11.2 — 2026-09-17

- Dark is now the page's built-in default, set in the markup before any script runs. Viewers that do not run JavaScript at all, such as the macOS Quick Look preview, now show the file dark instead of light. The script then switches to light only where that is right: a saved light choice, or the hosted page on a computer set to light. A saved choice still wins everywhere; if a downloaded copy keeps opening light, pick "System theme" from the menu once to clear an old saved choice.

## v2.11.1 — 2026-09-17

- The entropy details panel no longer exposes the secret while the card is hidden. Filtered entropy, raw binary, the binary checksum and the word indexes — each of which is the phrase in another form — now blur with the card. The harmless statistics (time to crack, event count, entropy type, bits per event, word and bit counts) stay readable.
- A downloaded copy of the file now opens in dark mode by default. Before, browsers that block storage for downloaded pages (Safari does) silently broke the theme detection and the file always opened light. The hosted page still follows the computer's theme, a choice made from the menu still wins everywhere, and the download stays byte-identical to the hosted file, so the hash check is unchanged.
- The SLIP-132 checkbox in the Derivation path card is now labelled "xpub ↔ zpub" (or ypub, matching the address type), with the explanation kept behind its "?".

## v2.11.0 — 2026-09-17

**Each card hides on its own, and Shamir recovery hides the page.**

- Recovering a phrase from Shamir shares now hides all private information the moment the recovery succeeds, the same as generating or pasting a phrase does. Before, the recovered entropy and phrase appeared in the open. Recovering the demo phrase leaves the page open, and editing the shares after a deliberate reveal does not re-hide it.
- Every card that can show a secret — Recovery phrase, Shamir backup, Seed & master key, Derivation path, Derived addresses and Multisig wallet — has an eye button in its top-right corner reading Hide or Reveal. It blurs or reveals just that card, so one section can be checked while the rest stay hidden. The menu's "Hide private info" still sets every card at once, and the automatic hiding (a new phrase, a recovery, five idle minutes) covers every card too.
- In dark mode the open eye wears the same amber → orange → red gradient as the brand mark; the crossed eye stays red while a card is hidden. Copy buttons keep working through the blur, and empty boxes stay readable.

## v2.10.3 — 2026-09-16

- The theme now follows your computer by default, and keeps following it while the page is open. The menu choice cycles from the system theme to dark, to light, and back to the system theme; picking the system theme forgets the stored choice. Before, the computer's preference was only read on the first visit, and one click pinned a theme for good.

## v2.10.2 — 2026-09-16

- The faintest grey in dark mode is a shade lighter, #78787f instead of #6e6e77. On black it measured 4.16:1, under the 4.5:1 minimum for body text, and now measures 4.79:1. It sets placeholder text, field hints, disabled labels and the footer line, so the change is small but it is the text that was hardest to read.
- The lockfile is back in step with package.json. It still recorded version 2.8.8 and the qrcode-generator dependency that v2.9.0 removed.

## v2.10.1 — 2026-09-16

- The browser tab icon is now the brand mark: the amber → orange → red gradient tile with the key glyph, replacing the old flat orange icon with the branching-path design. It matches the logo above the title and stays readable at tab size.

## v2.10.0 — 2026-09-16

**A new dark theme in the style of IttyBitz.**

- Dark mode is redesigned around a true black page with glass cards: a faint white tint, soft white borders and 20-pixel corners. The accent is amber, and primary buttons, the selected side of each switch and the step badges wear an amber → orange → red gradient. Text on those gradient surfaces is bolder so it stays readable.
- A gradient key brand mark now sits above the title in dark mode. The word "Key" carries the same gradient as the mark, in the header and in the footer, while "Path" is silver. Each word clips its own gradient, so the tail of the y no longer picks up a stray sliver of the other word's colour.
- Lab scenario pills and address-column chips highlight orange on hover and stay highlighted while selected, and the Multisig lab gains a Clear pill.
- Typography stays IBM Plex in both themes.

## v2.9.1 — 2026-09-16

- The number in each card header is now a small round badge instead of a bold numeral beside the title, so "1 Recovery phrase" no longer reads as "one recovery phrase".
- Dark mode is now pure black with neutral greys instead of the brown wash: black page and terminal boxes, near-black cards, grey lines, off-white text. The orange accent and the red and green states are unchanged.

## v2.9.0 — 2026-09-14

**QR codes now come from paulmillr/qr.**

- The QR library is now [qr](https://github.com/paulmillr/qr) by Paul Miller, the author of the noble and scure cryptography libraries KeyPath already relies on: zero dependencies, a few hundred lines, and it ships a decoder. qrcode-generator is gone. The test suite now encodes the Standard and Compact SeedQR of the test phrase and an entropy string, then reads each code back with the library's decoder and checks the payload and the symbol size (25×25 and 21×21).
- The entropy box has the same two buttons as the phrase box: copy the entropy (clipboard cleared after 60 seconds) and show it as a plain-text QR code for moving it to another device. The QR modal says which kind of code it is showing.

## v2.8.8 — 2026-09-14

- The passphrase box no longer discourages use. Its placeholder reads: "Optional. Adds a second secret to your wallet: write it down and store it apart from the seed phrase."

## v2.8.7 — 2026-09-14

- Typed entropy (dice, coins, cards, hex) stays readable while it is being entered. The moment it is enough for a phrase of the chosen length, all private information hides. If the phrase disappears again, for example after choosing more words so the entropy no longer suffices, the page opens back up until the threshold is reached again. Clear and Reveal work as before.
- With a fixed word count, no phrase is shown until the entropy really has enough bits for it (for dice, 50 rolls for 12 words, 100 for 24); the status line counts how many more are needed. Before, a phrase appeared from the first roll with a warning that it was weaker than it looked.

## v2.8.6 — 2026-09-14

- Empty secret boxes (the phrase, passphrase, entropy, Shamir shares, multisig seeds) are no longer blurred while private info is hidden; the blur applies once they hold something.
- The network notice at the top says "seed phrase" instead of "phrase".
- The Shamir backup card opens in plain words: split the seed phrase into backup pieces called shares, choose how many are needed to get it back, with a 2-of-3 example.
- Plain-English introductions for Seed & master key, Derivation path, Derived addresses and the Multisig wallet card, including its Build and Restore explanations and the Restore field hints.
- The address table shows 10 rows by default instead of 20.
- Multisig card: the Build a wallet / Restore a wallet switch is the first thing in the card, followed by one paragraph for the chosen side; the shared introduction that said KeyPath never needs the seeds is gone. Clear sits beside "Create the seeds here" in Build and beside Account in Restore, instead of in the card header.
- The Split / Recover switch in the Shamir card is centred, like the Build / Restore switch in the multisig card.
- The definitions section is now titled "KeyPath glossary" (and the nav pill says Glossary). The KeyPath name in the footer is styled like the logo at the top, orange "Key" and dark "Path", and is larger.
- The small right-hand labels in card headers (SLIP-39, the address type, "2-of-3 · demo seeds") are gone; card headers are now just a number and a name.
- The "First address shown by your wallet" box is gone from Restore a wallet: the address table right below already shows the first address to compare, and the Multisig lab teaches what a backup needs.

## v2.8.5 — 2026-09-14

- The entropy panel is much shorter: the heading, the explanatory paragraph and the "Advanced feature" box are gone, replaced by one hint on the Entropy field. The details about how dice are hashed moved into the Entropy definition behind the "?".

## v2.8.4 — 2026-09-14

- Clear in the Recovery phrase card also turns the blur off, since nothing private is left on the page.

## v2.8.3 — 2026-09-14

- Copying works while private info is hidden. The phrase's copy button, the copy buttons on secret boxes, the Shamir share copies and the multisig seed cards all copy through the blur, so a secret can be moved somewhere private without ever being shown on screen. The clipboard is still cleared after 60 seconds.

## v2.8.2 — 2026-09-14

- Two small buttons sit in the top-right corner of the Recovery phrase box: copy the phrase (the clipboard is cleared after 60 seconds; refused while private info is hidden) and show the Seed QR. The Seed QR button in the card header moved there.

## v2.8.1 — 2026-09-14

- Typing or pasting a phrase into the Recovery phrase field now hides all private information the moment the phrase becomes valid, the same as Generate does. The demo phrase stays visible.

## v2.8.0 — 2026-09-14

**Build a wallet / Restore a wallet.**

- The multisig card has two centred tabs. **Build a wallet**: choose the policy, then paste the xpub from each device or press "Create the seeds here" (with the demo wallet beside it). **Restore a wallet**: enter what you have of an existing wallet in any mix, its seeds, its xpubs or its setup file, and get its addresses and definition back, with the optional first-address check.
- **Seeds can be entered directly.** The Restore tab has a Seeds box (blurred with Hide private info): one recovery phrase per line in any language, no passphrase. Each seed's xpub is derived at m/48'/coin'/account'/script', shown next to a new Account field, so nobody has to run each seed through the top of the page and copy its xpub by hand. A seed and its own xpub entered together count once, and the status line says what the wallet was rebuilt from, for example "2 seeds and 1 xpub".

## v2.7.5 — 2026-09-13

- The Multisig lab starts with nothing checked.

## v2.7.4 — 2026-09-13

- The "Signatures needed" column in the multisig card is wide enough for its label and "?" on one line.

## v2.7.3 — 2026-09-13

- BlueWallet is listed among the wallets that import the descriptor and the setup file (verified in its source: it reads `sortedmulti` descriptors and the Policy / Format / Derivation setup-file lines for P2WSH and P2SH-P2WSH). The Taproot note says BlueWallet cannot import Taproot multisig.

## v2.7.2 — 2026-09-13

- Multisig lab: the status under each seed is now just "xpub known" or "xpub missing", so the table no longer shifts when a box is checked. Where each xpub comes from is still stated in the Xpubs known box.

## v2.7.1 — 2026-09-13

- Multisig lab wording: it now asks "What do you need to recover a multisig wallet?", says "Check the boxes for what you still have", and states the one-way rule as "An xpub can always be produced from its seed, but a seed can never be produced from its xpub." The lab definition, the lesson line, the demo note, the SLIP-132 definition and the Recover definition use the same words.

## v2.7.0 — 2026-09-13

**One type scale.** Every card now uses three text styles in one size: prose (regular, soft ink) for introductions, help lines, hints and notes; labels (semibold, dark ink); and section headings (bold, dark ink, no more small capitals). Emphasis comes from weight and colour only. Data keeps the mono font. Table headers, panel buttons and bar buttons are one size too. The narrow input columns are a little wider so labels such as "Signatures needed" stay on one line.

## v2.6.5 — 2026-09-13

- Every line in the multisig card and the lab is now a full sentence. The output heading is "Your wallet definition", introduced by "This is your wallet's definition: its policy, its script type and the xpub of every seed. It is public information; it cannot spend and it contains no seed." The descriptor and setup-file notes, the field hints, the wallet-name hint, the lab's definition checkbox and the lab's verdict lines were rewritten the same way.

## v2.6.4 — 2026-09-13

- Build a wallet from xpubs, in plain words: "Paste the xpub from each device, or an existing wallet's xpubs or setup file, and choose how many signatures are needed." The field is now just "Xpubs", with the hint "paste each device's xpub on its own line, or paste a setup file. Never paste seeds or private keys here."

## v2.6.3 — 2026-09-13

- The two multisig panels now answer "Pick what you are doing": **Build a wallet from xpubs** and **Generate multisig seeds**.

## v2.6.2 — 2026-09-13

- Multisig lab: visual cues. "Find the coins" and "Spend" carry a green check or a red cross with a matching tinted box, and each seed row shows a green "xpub known" line (with where it comes from) or a red "xpub missing" line.

## v2.6.1 — 2026-09-13

- Multisig lab: ticking a seed now ticks and greys out its xpub box, since a seed always gives its xpub. A line under the table says so. The only independent choices left are which seeds you hold, which extra xpubs you kept, and whether you kept the definition.

## v2.6.0 — 2026-09-13

**Multisig lab, and two panels instead of three.**

- **Card 7, Multisig lab**: a sandbox for one question, what must you keep to get a multisig wallet back? Its wallet is a 2-of-3 built from the three public test seeds (abandon × 11 then about, actual, age), so nothing in it is secret. Tick which seeds, which xpubs and whether the wallet definition you still have, or press a scenario button (all 3 seeds; 2 seeds + definition; 2 seeds + the 3rd xpub; 2 seeds only; 1 seed + definition; 3 xpubs, no seed). The lab answers in plain boxes: how many xpubs are known and where each comes from, whether the coins can be found (every xpub known, first address shown), whether they can be spent (enough seeds to sign), what is still needed, and the lesson: keep the definition with every seed backup. When xpubs are missing it also shows the address a wallet built from only the xpubs you have would get, a different wallet with no coins.
- The multisig card's Build from xpubs and Check or restore a wallet panels were the same computation, so they are now one panel, **From xpubs**, for new and existing wallets alike; a setup file can be pasted there and the optional "first address shown by your wallet" check sits at its bottom. The demo note points to the lab.

## v2.5.4 — 2026-09-13

- Switching between Build from xpubs, Generate the seeds here and Check or restore a wallet now clears the whole card: xpubs, seeds, the address check, the wallet name and the policy go back to their defaults, so each panel starts from a fresh slate.

## v2.5.3 — 2026-09-13

- In **Generate the seeds here**, the xpubs box is a result, not an input: it is read-only and appears only after the seeds are created. Pasting xpubs now happens only in Build from xpubs and Check or restore a wallet, so each panel does one thing.
- Far fewer words. The introduction, the three panel descriptions, the wallet-definition text and the hints are each cut to one or two sentences; "usually by its own person" and "when one person will hold every seed" are gone.

## v2.5.2 — 2026-09-13

- The multisig card now uses one plain vocabulary. A **seed** is one recovery phrase on its own device, usually held by its own person; the word "cosigner" is gone from the page except as the jargon name inside the Seeds definition, and "phrase" no longer appears in the card. "You" no longer stands for an unnamed person: the text says "whoever sets up the wallet" and "each device". The introduction is three plain sentences: what a multisig wallet is, what a seed is, and that KeyPath combines xpubs and never needs the seeds. Panels and labels follow: "Build from xpubs", Seeds, Words per seed, "Xpubs, one per seed", "Create the seeds and build the wallet", Seed 1 of 3, Reveal / Hide seeds. The BIP48 tab calls its output "Your multisig xpub". The definitions for multisig, seeds, threshold, BIP48, script type, key origin, sortedmulti, setup file and addresses say the same, and so do the warnings under the xpubs box.

## v2.5.1 — 2026-09-13

- The two output sections are now one, **The wallet definition**: one public thing in two formats, the descriptor for software wallets and the setup file for hardware wallets. The text says plainly that it cannot spend and carries no seed: each cosigner's device already holds its own phrase, and the definition tells software and devices which wallet those keys belong to. The Setup file definition and the how-to's Combine step say the same.
- The status line now says what happened in the current panel ("2 of 3 · P2WSH · mainnet", "Wallet built from the 3 pasted xpubs" / "rebuilt from the 3 pasted keys" / "built from the 3 generated seeds") instead of a generic instruction.
- The addresses section is labelled as verification.

## v2.5.0 — 2026-09-13

**Multisig card split into three panels, one job each.**

- **Build from cosigner xpubs** (default): signatures needed, script type, the pasted xpub lines. Nothing else.
- **Generate the seeds here**: signatures needed of how many seeds, words, script type, one Generate button with Reveal / Hide phrases and Try the demo wallet, the phrase cards, and the xpubs derived from them.
- **Check or restore a wallet**: signatures needed, script type, the wallet's xpubs or setup file, and the optional "First address shown by your wallet" check, which now lives only here.
- One Clear button in the card header. The wallet name moved into the Setup file section next to Download, since that is the only place it is used. The separate key-source toggle, the second Clear button and the duplicate help paragraphs are gone; each panel opens with one short paragraph saying what it is for.

## v2.4.0 — 2026-09-13

- **First address shown by your wallet**: an optional box under the cosigner xpubs. Paste the first receive address a wallet or device shows and KeyPath says whether these keys, threshold and script type rebuild the wallet that owns it (the first 50 receive and change addresses are searched). Match or No match, with the reason a match can fail: a missing or wrong xpub, or a different threshold or script type.
- **Prove why the descriptor must be backed up**: Try the demo wallet pre-fills that box with the demo wallet's own first address and invites you to delete one xpub line. The address changes and the check says No match, because two phrases alone cannot rebuild a 2-of-3 wallet; every cosigner's xpub is needed, which is what the descriptor or setup file holds. The how-to's Back up step and the Multisig wallet definition say the same.

## v2.3.5 — 2026-09-13

- Try the demo wallet now sits inside the Generate box, at the right end of the Generate / Clear row.

## v2.3.4 — 2026-09-13

- Try the demo wallet moved to the right end of the "Where do the cosigner keys come from?" line, above the Generate strip.

## v2.3.3 — 2026-09-13

- Try the demo wallet now also lifts the page-wide Hide private info, so the demo seeds are readable even when an earlier Generate had hidden the page.

## v2.3.2 — 2026-09-13

- A "Try the demo wallet" button on the Cosigner xpubs field builds a multisig wallet from the well-known test phrases (abandon × 11 then about, actual, age…; with 24 words, abandon × 23 then art, diesel, false…), one per cosigner with the count, words, signatures and script type chosen above. The phrases are shown unblurred, the name says demo, and the status line says never to fund it.

## v2.3.1 — 2026-09-13

- Generated multisig phrases have their own cover, independent of the page-wide Hide private info. Revealing the page (for example with the demo phrase) no longer exposes them; a Reveal phrases / Hide phrases button beside Generate controls them, and copy is refused while they are covered.
- Clear moved next to Generate; in the paste and check modes a small Clear sits on the Cosigner xpubs field instead.

## v2.3.0 — 2026-09-12

**Multisig card reorganised around what you are doing.**

- A switch at the top: **Create a new wallet** or **Check or restore an existing wallet**. Create shows the policy row (signatures needed of how many seeds, script type) and asks where the cosigner keys come from: **paste the xpubs from each cosigner's device** (the default and safest way) or **generate the phrases here**. Check shows only signatures needed and script type, and asks for the existing wallet's xpubs or setup file.
- The introduction and the output headings now say what each result is for: the descriptor goes into your software wallet, which becomes a watch-only wallet that also prepares spends for the cosigners to sign; the setup file goes onto every cosigner's hardware wallet so the device can verify addresses and sign. The Setup file definition says the same.
- The empty-state line under the xpubs box changes with the mode, Clear sits beside the wallet name, and the "Why paste xpubs here?" tip is gone because the switch answers it. "Use this key in the multisig wallet below" in the BIP48 tab lands in Create / Paste.

## v2.2.1 — 2026-09-12

- Multisig card reordered the way people think about a multisig wallet: "Signatures needed of Cosigners / seeds", then Words and Script type, then the Generate and Clear buttons, then the wallet name and the cosigner xpubs. Generate now uses the threshold you chose (clamped to the number of seeds) instead of picking one; lowering the seed count pulls the threshold down; pasting keys sets the seed count to match them.
- The card's introduction now describes both ways to create a wallet: generate a complete one here, or paste each cosigner's exported xpubs.
- The KeyPath definitions section moved to the end of the page, below Take it offline, and lost its intro paragraph; it is the same collapsed list.

## v2.2.0 — 2026-09-12

**Taproot multisig.**

- **P2TR (Taproot multisig)** is a third script type in the BIP48 tab and in the Multisig wallet card. The cosigner key lives at m/48'/coin'/account'/3' (the path Sparrow uses) and is a plain xpub; there is no SLIP-132 prefix for it.
- The descriptor is `tr(NUMS, sortedmulti_a(k, …))` with the BIP341 unspendable internal key, combined and as separate receive/change lines, each with its checksum. Addresses start with bc1p (tb1p on testnet): one `multi_a` leaf with the keys sorted as x-only keys, the way `sortedmulti_a` does it.
- The setup file says `Format: P2TR`, the line hardware wallets use for Taproot multisig, and a pasted file with that line selects the type.
- A short note explains that Taproot multisig is newer, with cheaper and more private spends, supported by Sparrow, Bitcoin Core 24 and later and recent hardware wallets, and that older wallets cannot import it. Definitions for BIP48, script type and sortedmulti mention it.
- Tests: Taproot addresses are cross-checked against @scure/btc-signer (a test-only dependency, not bundled), including a 5-of-9 wallet and testnet, plus the BIP341 single-leaf wallet vectors for the leaf hash and tweak; key order, descriptor checksums and the setup-file round trip are checked too. The suite now has 146 checks.

## v2.1.4 — 2026-09-12

- BIP85 is now simply "derive a new phrase from this master key": language, word count and index. The WIF, xprv and raw-hex applications are gone from the page (they were for developers; the derivation code and its test vectors remain).

## v2.1.3 — 2026-09-12

- Multisig card: the empty state and a new "?" explain why you would paste xpubs: to build a new wallet from each cosigner's exported key, or to check or recover an existing wallet by rebuilding its addresses and descriptor.

## v2.1.2 — 2026-09-12

- Multisig card: "Signatures needed" and "Cosigner xpubs" labels; the xpubs field says plainly that phrases and private keys do not belong there, and a pasted phrase gets a specific message.

## v2.1.1 — 2026-09-12

- Multisig card: a Clear button beside Generate wipes the generated phrases and cosigner keys; the count is labelled "Cosigners / seeds" and the definition explains that a cosigner is one person or device with its own seed.

## v2.1.0 — 2026-09-12

- **Generate a complete multisig wallet**: choose how many cosigners and 12 or 24 words, and KeyPath creates a fresh phrase for each, shows them as numbered cards (blurred, with fingerprints), fills in the cosigner keys and builds the wallet. The page notes that making every phrase on one computer is weaker than one device per cosigner.
- Download moved from the top navigation into the menu; the word "file" in the subtitle links to the download section.
- Wording no longer names a hardware wallet brand outside the setup-file section.

## v2.0.0 — 2026-09-12

**Multisig.**

- **BIP48 tab** in the Derivation card: your multisig cosigner key at m/48'/coin'/account'/script', with the P2WSH (2') or P2SH-P2WSH (1') choice, SLIP-132 Zpub/Ypub prefixes, and the one-line key-with-origin (`[fingerprint/path]xpub`) that Sparrow, Bitcoin Core and Coldcard accept. One click adds it to the multisig builder.
- **Multisig wallet card**: paste any number of cosigner keys (origin lines, bare xpubs, or a whole Coldcard setup file), choose the threshold and script type, and get the `sortedmulti` descriptor with checksum (combined and separate receive/change), a downloadable setup file for Coldcard, Passport, Keystone and Sparrow, and the wallet's first receive and change addresses so every cosigner can verify their device shows the same one. Keys are sorted per BIP67, so listing order does not matter.
- **Checks**: mixed networks, duplicate keys, missing key origin, unusual key depth, 1-of-N and N-of-N are flagged in plain language.
- **Guidance**: a five-step walkthrough of setting up a multisig wallet, and definitions for multisig, cosigner, threshold, BIP48, script type, key origin, sortedmulti and the setup file.
- Signing is deliberately not included; that belongs on each cosigner's device. Taproot multisig will follow.
- Tests: multisig addresses were cross-checked against an independent Python implementation; the suite now has 120 checks.


## v1.3.5 — 2026-09-12

- Numbered word lists (the phrase and each Shamir share) now read down each column and then across, the way words are written on a backup card.

## v1.3.4 — 2026-09-12

- The subtitle and page title now mention Shamir backup.

## v1.3.3 — 2026-09-12

- A "Try the demo phrase" button beside the mnemonic field fills in the well-known BIP39 test phrase (abandon × 11, about) so the whole page can be explored without creating a real seed. The status line marks it as the demo phrase and warns never to fund it.

## v1.3.2 — 2026-09-11

- The warning at the top is now one line with a "Read more" link that expands the rest.

## v1.3.1 — 2026-09-11

- Blurred fields can be clicked into and typed in while they stay blurred, so a passphrase, phrase, entropy or share can be entered without ever appearing on screen. The focused field shows a red ring so you know where you are typing. Copying from blurred values remains blocked.
- The Seed QR modal has a Hide QR button to blur the code again after revealing it.

## v1.3.0 — 2026-09-11

- The floating buttons are replaced by a single menu button in the top-right corner. It opens a small panel with Hide / Reveal private info, Tooltips on / off, Dark / Light mode and Back to top, so private values can be hidden from anywhere on the page without anything covering the content. Larger tap targets on touch screens.

## v1.2.4 — 2026-09-11

- The floating buttons (hide/reveal, tooltips, theme) now sit in the bottom-right corner.

## v1.2.3 — 2026-09-11

- A floating Hide / Reveal private info button appears whenever the one in the phrase card's header is scrolled out of view, so private values can be hidden from anywhere on the page. The floating buttons are stacked vertically, and on wide screens they sit in the margin beside the content so they cover nothing.

## v1.2.2 — 2026-09-11

- The master fingerprint is shown directly under the phrase once it is valid, and inside the Seed QR modal, so it can be compared with a wallet without scrolling. The duplicate copies in the Seed & master key card header and its detail rows are gone; the highlighted fingerprint box remains.

## v1.2.1 — 2026-09-11

- Private values are visible when the page opens. They are blurred automatically the moment a phrase is generated (Generate button, dice or other entropy, or a Shamir recovery loaded into the page), and after five minutes idle. Reveal and Hide work as before.

## v1.2.0 — 2026-09-11

**Dice are hashed the hardware-wallet way by default.**

- When dice rolls are detected, the Mnemonic length menu now follows the Words selector automatically (12 to 24 words) instead of defaulting to raw mode, so a dice roller gets a wallet-compatible phrase without touching a menu. Other input types still default to raw. Once you change the menu yourself, KeyPath stops choosing for you until you press Clear.
- Raw mode is still available and unchanged; selecting it with dice shows a note that no hardware wallet reproduces it.
- Text, tooltips and the README describe KeyPath's behavior on its own terms. KeyPath does not aim to reproduce results from other tools; the legacy 6-as-0 instructions are gone.


## v1.1.0 — 2026-09-11

**Dice rolls with a word count now match hardware wallets.**

When dice are entered and a word count (12 to 24 words) is chosen, the rolls are now SHA-256 hashed exactly as typed (digits 1 to 6). This is the convention of hardware wallets that accept dice, confirmed on a Krux device and against myseedphrase.app. Before this release, KeyPath hashed the rolls with every 6 rewritten as 0, a behavior inherited from Ian Coleman's BIP39 tool, so any roll string containing a 6 produced a phrase no wallet would reproduce.

Example, 76 rolls `5455166441346642362333165523212234151363253263223232553225134324163321663414`, 12 words:

- now: `youth spot place private target office ice spike brave ginger improve shy` (same as a hardware wallet)
- before: `rent chase subway they force exact hungry seed powder rice quiz spend`

A phrase written down from an earlier version still works; only re-deriving it from the same rolls gives different words now.

Not changed:

- Raw entropy mode (the default) is exactly as before: Coleman's unbiased base-6 conversion with no hash.
- Binary, base 6, base 10, hex and card inputs are unchanged.

Also in this release:

- A note appears when dice are entered in raw mode, pointing dice rollers who want a wallet-compatible phrase to choose a word count.
- The "Filtered entropy" row shows the rolls as typed when a word count is chosen (what is hashed), and the 6-as-0 form in raw mode (what is converted).
- The tooltip and the About entropy notes explain the convention and the one deliberate difference from Coleman's tool.
- Entropy handling moved to `src/entropy.js`, and `npm test` now runs 104 vectors: dice (before and after), Coleman encodings, BIP32/44/49/84/86, and all official SLIP-39 vectors.

## v1.0.1 — 2026-09-11

- About entropy and Security sections are collapsible.
- Donate link in the footer.

## v1.0.0 — 2026-09-11

First release.
