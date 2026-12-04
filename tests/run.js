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
console.log('\n' + passed + ' passed, ' + failed + ' failed\n');
process.exit(failed === 0 ? 0 : 1);
