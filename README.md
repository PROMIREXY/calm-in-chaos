# Calm in chaos 🧘‍♂️ · Crypto safety toolkit

A free, tiny website with simple crypto safety checks, built by [@Promirexy](https://x.com/Promirexy).

* **Address poisoning checker.** Paste the address you meant and the one you are about to send to. It flags lookalikes (same start and end, different middle) and highlights the characters that differ. Supports EVM, Bitcoin, Solana and Tron.
* **Scam DM checker.** Paste a message and get a Low, Medium or High risk result with each red flag explained.
* **Approval explainer.** Paste transaction data or a signing request and get a plain words explanation of common actions (approve, including unlimited, setApprovalForAll, permit and Permit2). If the data is not one of those, the tool says it does not know. It never says a request is safe.
* **Paste checks.** Five checks in one tab for anything you are about to paste, open or sign, built after the December 2026 Primal Web worm:
  * **Hidden code checker** works on any pasted text, note, post, message, HTML or link. It flags javascript: and vbscript: links (also when hidden with entities or invisible characters), scriptable data: links, script tags, onerror style handlers, SVG with script, raw HTML, invisible and text-direction characters, lookalike letters, and known payload hashes from a December 2026 worm, per the developer's published issue (10 payload hashes, 2 attacker pubkeys and 1 beacon host, from Primal GitHub issue #253).
  * **Private key leak warner** finds secret keys starting with nsec1 or ncryptsec1, raw 64-character hex keys and Ethereum-style 0x + 64-hex keys, including JSON-escaped ones. It never shows the key, only its type and position, masked like `nsec1…•••`.
  * **Wallet connection link explainer** reads a wallet connection link (a link ending in `+walletconnect://`): wallet service pubkey, relays, lightning address and extra settings. The secret is detected and hidden.
  * **Signing request explainer** explains signing requests for social events (an event or a remote signer request in JSON): the kind (0, 3, 5 and 10002 are marked high impact), tags, content and red flags.
  * **Remote signer link explainer** reads remote signer links (`bunker://`) and app login links (links ending in `connect://`): pubkey, relays, permissions and app name. Secrets are hidden, and broad permissions (sign_event with no kind, decrypt) are flagged.
  * Links: `#paste-checks`, `#hidden-code`, `#key-leak`, `#wallet-link`, `#signing-request`, `#signer-link`.
* **Seed phrase and signing red flags.** A short plain words checklist, including a note on fake collab or sponsor offers.
* **Trusted free tools.** Links to Revoke.cash, Etherscan's approval checker, Rabby, Honeypot.is, Token Sniffer, Tok{In} by Dedaub, Chainabuse and the Famous Foxes revoker.

## The rules this project follows

* Plain HTML, CSS and JavaScript. No frameworks, no build step, no `npm install` needed.
* **Everything runs in the browser.** Nothing pasted is sent anywhere. There is no backend, no analytics, no cookies and no external scripts or fonts.
* **No wallet connection.** The site never asks for a wallet, seed phrase or private key.
* `index.html` also carries a Content Security Policy that tells the browser to block all network requests (`connect-src 'none'`). That makes the "nothing leaves the page" promise something the browser enforces, not just something we say.

## Try it on your computer

You do not need to install anything.

1. Open `index.html` by double clicking it, **or**
2. Run a tiny local server from this folder and open the address it prints:

   ```
   python3 -m http.server 8000
   ```

   then visit `http://localhost:8000`.

## Run the tests

You only need Node.js (any recent version).

```
node tests/run.js
```

You should see a list of `PASS` lines and `0 failed` at the end. The tests cover: a lookalike pair, an exact match, invalid addresses, valid samples for every chain, scam messages (High), a normal message (Low), and the approval decoder (unlimited approve, limited approve, setApprovalForAll, a permit JSON request, and an unknown function code that must not be guessed).

## What is in each file

```
calm-in-chaos-toolkit/
├── index.html        The page: all the text, buttons and sections
├── css/
│   ├── style.css     The dark calm look. Colours are at the top of the file
│   └── report.css    Extra styles for the report pages
├── js/
│   ├── app.js        Glue code: reads the boxes, calls the checkers, draws results, handles tabs
│   ├── address.js    Address logic: detect the chain, validate, compare, find lookalikes
│   ├── scamdm.js     Scam message rules and the risk score
│   ├── approval.js   Approval explainer: decode common calldata and permit JSON
│   ├── paste-checks.js  Paste checks logic, including a small bech32 decoder for npub and nsec
│   ├── keccak.js     Keccak 256 hash (needed for the Ethereum EIP 55 checksum)
│   └── sha256.js     SHA 256 hash (needed for Bitcoin and Tron checksums)
├── tests/
│   └── run.js        Tests, run with: node tests/run.js
├── LICENSE           MIT licence
└── README.md         This file
```

**The big idea:** the "thinking" lives in `address.js`, `scamdm.js` and `approval.js`. They contain no page code (no `document`, no buttons), so they run in the browser and in Node, which is how the tests can check them. `app.js` is the only file that touches the page.

### Good first changes to practise JavaScript

* In `scamdm.js`, add a new scam phrase to one of the rule lists, then add a test for it in `tests/run.js`.
* In `scamdm.js`, change the points in `levelFromScore` to make the checker stricter or calmer.
* In `address.js`, change `LOOKALIKE_MIN_EDGE` (how many matching characters at each end count as a lookalike).
* In `style.css`, change the colours in the `:root` block.
* Add another tool card to the "Trusted free tools" list in `index.html`.
* In `approval.js`, you can add another known function to the `CALLS` list, then add a test for it. If you do not recognise something, leave it as `unknown`.

### How the checks work, in short

* **EVM:** `0x` plus 40 hex characters. If the letters are mixed case, the capitals must match the EIP 55 checksum, which uses Keccak 256.
* **Bitcoin:** `1...` and `3...` use base58check (a SHA 256 checksum). `bc1...` uses bech32 or bech32m with its own checksum.
* **Tron:** `T...`, 34 characters, base58check.
* **Solana:** base58 that decodes to exactly 32 bytes. Solana addresses have no checksum, so we can only check the format.
* **Lookalike:** two different valid addresses on the same chain that share at least 3 characters at the start and 3 at the end (not counting the fixed `0x` or `bc1` start).
* **Scam DM score:** each matching rule adds points. 5 or more is High, 3 or 4 is Medium, below that is Low. Low never means safe.
* **Approvals:** the first 8 hex characters after `0x` are the function code (the first 4 bytes of keccak256 of the Solidity signature). Known codes are explained in plain words. Anything else comes back as `unknown`. Signing requests in JSON are read by their `primaryType` (Permit, Permit2, and a few marketplace orders). The tool never says a request is safe.

## Put it online for free

The site is just static files, so any static host works. There is nothing to build.

### Option 1: GitHub Pages

1. Create a new repository on GitHub and push this folder to it.
2. In the repository open **Settings**, then **Pages**.
3. Under **Build and deployment**, set **Source** to **Deploy from a branch**, choose the `main` branch and the `/ (root)` folder, then save.
4. After a minute your site is live at `https://YOUR_USERNAME.github.io/REPOSITORY_NAME/`.

### Option 2: Vercel

1. Push the folder to GitHub.
2. On vercel.com choose **Add New**, then **Project**, and import the repository.
3. Leave **Framework Preset** as **Other**. Leave the build command and output directory empty.
4. Click **Deploy**. You get a free `*.vercel.app` address.

Both options also let you connect your own domain later.

## Install and use offline

After opening the homepage once while online, the browser saves all pages, tools, styles, scripts and images for offline use. Only these static site files are saved; nothing you type or paste is stored. External trusted-tool links still need internet.

* On Android or a computer, use the browser's **Install app** or **Add to Home screen** option.
* On an iPhone or iPad, open the site in Safari and choose **Share**, then **Add to Home Screen**.

The homepage starts the offline saving through `js/offline.js`. The report pages and the 404 page remain free of running scripts, and they are also saved for offline use.

After changing, adding or removing any page or asset, run this before committing:

```
node tests/update-offline-cache.js
```

This updates the saved file list and the cache version in `sw.js`, so returning visitors get the new files and old saved copies are removed. The tests fail if this step is forgotten. Publishing still needs no build step.

Offline support works on the published site and on a local server when the folder is served under `/calm-in-chaos/`. Opening `index.html` directly or serving the folder at the root of a local server still works for the normal website.

## Honest limits

These tools are aids, not guarantees. They check formats, checksums and common scam patterns, and they explain a short list of well known contract calls. They cannot prove an address, message, link, approval or contract is safe, and they will miss new tricks. A clean result never means safe.

## Licence

MIT, see `LICENSE`. The Keccak and SHA 256 code in `js/` was written for this project and is covered by the same licence.
