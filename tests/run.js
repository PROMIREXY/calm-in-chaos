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

test('report page loads no scripts and has no forms or input fields', () => {
  const html = readRoot(REPORT);
  assert.doesNotMatch(html, /<script\b/i);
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
    assert.ok(fs.existsSync(path.join(root, 'nostr-report', ref)), 'missing file: ' + ref);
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

console.log('\n' + passed + ' passed, ' + failed + ' failed\n');
process.exit(failed === 0 ? 0 : 1);
