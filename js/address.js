/*
 * address.js
 * ----------
 * The brain of the Address poisoning checker.
 * No page code in here (no document, no buttons), only plain functions, so
 * the same file runs in the browser AND in Node for tests.
 *
 * Two main functions:
 *   detectAddress(text)            -> what chain is this, and is it valid?
 *   compareAddresses(meant, target) -> are they the same, lookalikes, or different?
 *
 * Supported formats:
 *   EVM (Ethereum, Base, Arbitrum, BNB Chain, ...)  0x + 40 hex characters
 *   Bitcoin  legacy (1...), script (3...), bech32 (bc1q...), taproot (bc1p...)
 *   Solana   base58, decodes to exactly 32 bytes
 *   Tron     T..., base58check, 34 characters
 */
(function () {
  'use strict';

  // In Node we load the helpers with require. In the browser they are already
  // on the window object because index.html loads those scripts first.
  var Keccak = typeof require === 'function' ? require('./keccak.js') : window.CalmKeccak;
  var Sha256 = typeof require === 'function' ? require('./sha256.js') : window.CalmSha256;

  // ---------------------------------------------------------------------------
  // Base58 (used by Bitcoin legacy, Solana and Tron)
  // ---------------------------------------------------------------------------
  // Base58 skips the characters 0, O, I and l because they look alike.
  var BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

  // Turn a base58 string into an array of bytes. Returns null if a character is not allowed.
  function base58Decode(text) {
    var bytes = []; // a big number stored as bytes, least significant byte first
    for (var i = 0; i < text.length; i++) {
      var value = BASE58_ALPHABET.indexOf(text[i]);
      if (value === -1) return null;
      var carry = value;
      for (var j = 0; j < bytes.length; j++) {
        carry += bytes[j] * 58;
        bytes[j] = carry & 0xff;
        carry >>= 8;
      }
      while (carry > 0) {
        bytes.push(carry & 0xff);
        carry >>= 8;
      }
    }
    // Each leading "1" in the text stands for one leading zero byte.
    for (var k = 0; k < text.length && text[k] === '1'; k++) bytes.push(0);
    return Uint8Array.from(bytes.reverse());
  }

  // Base58Check: the last 4 bytes must equal the first 4 bytes of sha256(sha256(rest)).
  // Returns the payload (without the checksum) or null if the checksum is wrong.
  function checkBase58Checksum(bytes) {
    if (bytes.length < 5) return null;
    var payload = bytes.slice(0, bytes.length - 4);
    var checksum = bytes.slice(bytes.length - 4);
    var hash = Sha256.sha256(Sha256.sha256(payload));
    for (var i = 0; i < 4; i++) {
      if (hash[i] !== checksum[i]) return null;
    }
    return payload;
  }

  // ---------------------------------------------------------------------------
  // Bech32 / Bech32m (Bitcoin addresses that start with bc1)
  // ---------------------------------------------------------------------------
  var BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  var BECH32_CONST = 1;            // checksum constant for version 0 (bc1q...)
  var BECH32M_CONST = 0x2bc830a3;  // checksum constant for version 1 and up (bc1p...)

  function bech32Polymod(values) {
    var generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    var check = 1;
    for (var i = 0; i < values.length; i++) {
      var top = check >>> 25;
      check = ((check & 0x1ffffff) << 5) ^ values[i];
      for (var j = 0; j < 5; j++) {
        if ((top >>> j) & 1) check ^= generators[j];
      }
    }
    return check >>> 0;
  }

  // Regroup 5 bit values into 8 bit bytes. Returns null if the padding is wrong.
  function fiveBitToBytes(values) {
    var acc = 0, bits = 0, out = [];
    for (var i = 0; i < values.length; i++) {
      acc = (acc << 5) | values[i];
      bits += 5;
      while (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 0xff);
      }
      acc &= (1 << bits) - 1;
    }
    if (bits >= 5 || acc !== 0) return null; // leftover bits must be zero padding
    return out;
  }

  // Returns { ok: true, version, program } or { ok: false, reason }.
  function decodeBech32(text) {
    if (text !== text.toLowerCase() && text !== text.toUpperCase()) {
      return { ok: false, reason: 'It mixes upper and lower case, which a bech32 address never does.' };
    }
    var lower = text.toLowerCase();
    if (lower.length < 14 || lower.length > 74) {
      return { ok: false, reason: 'The length is wrong for a Bitcoin bc1 address.' };
    }
    var data = [];
    for (var i = 3; i < lower.length; i++) { // skip the "bc1" part
      var index = BECH32_CHARSET.indexOf(lower[i]);
      if (index === -1) {
        return { ok: false, reason: 'It contains the character "' + lower[i] + '", which is not allowed in a bc1 address.' };
      }
      data.push(index);
    }
    var hrpExpanded = [3, 3, 0, 2, 3]; // "bc" expanded for the checksum
    var polymod = bech32Polymod(hrpExpanded.concat(data));
    var version = data[0];
    var expected = version === 0 ? BECH32_CONST : BECH32M_CONST;
    if (polymod !== expected) {
      return { ok: false, reason: 'The checksum does not match, so there is probably a typo.' };
    }
    var program = fiveBitToBytes(data.slice(1, data.length - 6));
    if (program === null) return { ok: false, reason: 'The address data is not formed correctly.' };
    if (version === 0 && program.length !== 20 && program.length !== 32) {
      return { ok: false, reason: 'A bc1q address must carry 20 or 32 bytes of data.' };
    }
    if (version > 16 || program.length < 2 || program.length > 40) {
      return { ok: false, reason: 'The address data length is not valid.' };
    }
    return { ok: true, version: version, program: program };
  }

  // ---------------------------------------------------------------------------
  // EVM (Ethereum style) addresses and the EIP-55 checksum
  // ---------------------------------------------------------------------------
  // EIP-55: hash the lowercase hex, then capitalise each letter whose matching
  // hash digit is 8 or higher. Wallets show this mixed case form.
  function toChecksumAddress(address) {
    var lower = address.toLowerCase().replace(/^0x/, '');
    var hash = Keccak.keccak256Hex(lower);
    var result = '0x';
    for (var i = 0; i < lower.length; i++) {
      result += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
    }
    return result;
  }

  // ---------------------------------------------------------------------------
  // detectAddress: the main "what is this?" function
  // ---------------------------------------------------------------------------
  // Always returns an object like:
  //   { valid: true,  chain: 'evm', chainName: 'EVM (Ethereum and similar)', kind: '...', notes: [...] }
  //   { valid: false, chain: null,  reason: 'Why it failed.' }
  function invalid(reason, chain, chainName) {
    return { valid: false, chain: chain || null, chainName: chainName || null, reason: reason, notes: [] };
  }

  function detectAddress(input) {
    var text = String(input === undefined || input === null ? '' : input).trim();

    if (text === '') return invalid('Nothing was entered.');
    if (/\s/.test(text)) return invalid('It contains spaces or line breaks in the middle. Paste one address only.');
    // Real addresses are plain ASCII. Hidden or lookalike unicode characters are a trick worth catching.
    if (/[^\x21-\x7e]/.test(text)) {
      return invalid('It contains unusual hidden or non standard characters. Do not use it. Retype the address from a trusted source.');
    }

    // --- EVM -----------------------------------------------------------------
    if (/^0x/.test(text) || /^0X/.test(text)) {
      if (text.slice(0, 2) !== '0x') return invalid('EVM addresses start with a lowercase 0x.', 'evm', 'EVM');
      var hex = text.slice(2);
      if (!/^[0-9a-fA-F]*$/.test(hex)) {
        return invalid('After 0x it should only use the characters 0 to 9 and a to f.', 'evm', 'EVM');
      }
      if (hex.length !== 40) {
        return invalid('An EVM address has 40 characters after 0x. This one has ' + hex.length + '.', 'evm', 'EVM');
      }
      var notes = [];
      var hasLower = /[a-f]/.test(hex);
      var hasUpper = /[A-F]/.test(hex);
      if (hasLower && hasUpper) {
        // Mixed case means the sender claims a checksum, so we can verify it.
        if (toChecksumAddress(text) !== text) {
          return invalid('The capital letters do not match the EIP 55 checksum. That usually means a typo or an edited address.', 'evm', 'EVM');
        }
        notes.push('The mixed case checksum (EIP 55) is correct.');
      } else {
        notes.push('This address is all one case, so it carries no checksum protection. A typo would not be caught.');
      }
      return { valid: true, chain: 'evm', chainName: 'EVM (Ethereum and similar)', kind: 'Account or contract address', notes: notes };
    }

    // --- Bitcoin bech32 (bc1...) ---------------------------------------------
    if (/^bc1/i.test(text)) {
      var decoded = decodeBech32(text);
      if (!decoded.ok) return invalid(decoded.reason, 'bitcoin', 'Bitcoin');
      var kind = decoded.version === 0
        ? (decoded.program.length === 20 ? 'Native SegWit (bc1q)' : 'Native SegWit script (bc1q)')
        : (decoded.version === 1 ? 'Taproot (bc1p)' : 'SegWit version ' + decoded.version);
      return { valid: true, chain: 'bitcoin', chainName: 'Bitcoin', kind: kind, notes: ['The bech32 checksum is correct.'] };
    }

    // --- Base58 family: Bitcoin legacy, Tron, Solana -------------------------
    var bytes = base58Decode(text);
    if (bytes === null) {
      var bad = text.split('').filter(function (c) { return BASE58_ALPHABET.indexOf(c) === -1; })[0];
      return invalid('It does not match any supported format. The character "' + bad + '" is not used in base58 addresses.');
    }

    // Solana: any base58 text of 32 to 44 characters that decodes to exactly 32 bytes.
    if (bytes.length === 32 && text.length >= 32 && text.length <= 44) {
      return {
        valid: true, chain: 'solana', chainName: 'Solana', kind: 'Account or token address',
        notes: ['The format is valid. Solana addresses have no checksum, so a typo can still be a valid looking address.']
      };
    }

    // 25 bytes = 1 version byte + 20 byte hash + 4 byte checksum (Bitcoin legacy and Tron).
    if (bytes.length === 25) {
      var first = text[0];
      var guess = first === 'T' ? { chain: 'tron', name: 'Tron' } : { chain: 'bitcoin', name: 'Bitcoin' };
      var payload = checkBase58Checksum(bytes);
      if (payload === null) {
        return invalid('The checksum does not match, so there is probably a typo.', guess.chain, guess.name);
      }
      if (payload[0] === 0x41 && text.length === 34 && first === 'T') {
        return { valid: true, chain: 'tron', chainName: 'Tron', kind: 'Account or contract address', notes: ['The base58 checksum is correct.'] };
      }
      if (payload[0] === 0x00) {
        return { valid: true, chain: 'bitcoin', chainName: 'Bitcoin', kind: 'Legacy (starts with 1)', notes: ['The base58 checksum is correct.'] };
      }
      if (payload[0] === 0x05) {
        return { valid: true, chain: 'bitcoin', chainName: 'Bitcoin', kind: 'Script address (starts with 3)', notes: ['The base58 checksum is correct.'] };
      }
      return invalid('The checksum is fine but the address type is not one this tool supports.');
    }

    return invalid('It does not match the EVM, Bitcoin, Solana or Tron formats this tool supports. Check for missing or extra characters.');
  }

  // ---------------------------------------------------------------------------
  // compareAddresses: the poisoning check
  // ---------------------------------------------------------------------------
  // How many characters at the start (and end) are the same in both strings?
  function commonPrefixLength(a, b) {
    var n = 0;
    while (n < a.length && n < b.length && a[n] === b[n]) n++;
    return n;
  }
  function commonSuffixLength(a, b, maxLength) {
    var n = 0;
    while (n < maxLength && a[a.length - 1 - n] === b[b.length - 1 - n]) n++;
    return n;
  }

  // The fixed beginning of each format (0x, bc1, ...) is the same on every address,
  // so we skip it when counting how much of the "visible" part matches.
  function fixedPrefixLength(chain, text) {
    if (chain === 'evm') return 2;                         // 0x
    if (chain === 'bitcoin' && /^bc1/i.test(text)) return 3; // bc1
    if (chain === 'bitcoin' || chain === 'tron') return 1;  // 1, 3 or T
    return 0;                                              // solana
  }

  // Make two addresses comparable: EVM and bech32 ignore letter case.
  function normalizeForCompare(chain, text) {
    if (chain === 'evm') return text.toLowerCase();
    if (chain === 'bitcoin' && /^bc1/i.test(text)) return text.toLowerCase();
    return text;
  }

  // Build a per character list so the page can highlight what differs.
  // Each item is { ch: 'a', same: true|false }.
  function buildDiff(a, b) {
    var normA = a.norm, normB = b.norm;
    var diffA = [], diffB = [], i;
    if (normA.length === normB.length) {
      // Same length: compare position by position.
      for (i = 0; i < a.text.length; i++) {
        var same = normA[i] === normB[i];
        diffA.push({ ch: a.text[i], same: same });
        diffB.push({ ch: b.text[i], same: same });
      }
    } else {
      // Different length: match the shared start and end, mark the rest as different.
      var prefix = commonPrefixLength(normA, normB);
      var suffix = commonSuffixLength(normA, normB, Math.min(normA.length, normB.length) - prefix);
      for (i = 0; i < a.text.length; i++) diffA.push({ ch: a.text[i], same: i < prefix || i >= a.text.length - suffix });
      for (i = 0; i < b.text.length; i++) diffB.push({ ch: b.text[i], same: i < prefix || i >= b.text.length - suffix });
    }
    return { meant: diffA, target: diffB };
  }

  // The smallest overlap we call a "lookalike": at least this many matching
  // characters at the start AND at the end (not counting 0x, bc1, ...).
  // Wallets usually show about 4 at each end, and attackers match those on purpose.
  var LOOKALIKE_MIN_EDGE = 3;

  // status values:
  //   'empty'     one or both boxes are empty
  //   'invalid'   one or both are not valid addresses
  //   'mismatch'  valid, but on different chains (for example Solana vs EVM)
  //   'exact'     the same address
  //   'lookalike' different address, same start and end  -> likely poisoning
  //   'different' different address, no suspicious similarity
  function compareAddresses(meantInput, targetInput) {
    var meantText = String(meantInput || '').trim();
    var targetText = String(targetInput || '').trim();

    var result = {
      status: 'empty',
      meant: null,    // detectAddress result for the first box
      target: null,   // detectAddress result for the second box
      prefixMatch: 0, // matching characters at the start (after 0x, bc1 ...)
      suffixMatch: 0, // matching characters at the end
      middleDiffers: 0,
      diff: null,
      headline: '',
      detail: ''
    };

    if (meantText === '' || targetText === '') {
      result.headline = 'Paste both addresses to compare them.';
      return result;
    }

    result.meant = detectAddress(meantText);
    result.target = detectAddress(targetText);

    if (!result.meant.valid || !result.target.valid) {
      result.status = 'invalid';
      result.headline = 'One of the addresses is not valid.';
      result.detail = 'Fix or retype the address that is marked invalid, then check again. Do not send to an address that fails these checks.';
      return result;
    }

    if (result.meant.chain !== result.target.chain) {
      result.status = 'mismatch';
      result.headline = 'These are on different networks.';
      result.detail = 'The first looks like ' + result.meant.chainName + ' and the second looks like ' + result.target.chainName +
        '. They cannot be the same wallet. Stop and find out why they differ before sending anything.';
      return result;
    }

    var chain = result.meant.chain;
    var a = { text: meantText, norm: normalizeForCompare(chain, meantText) };
    var b = { text: targetText, norm: normalizeForCompare(chain, targetText) };

    if (a.norm === b.norm) {
      result.status = 'exact';
      result.diff = buildDiff(a, b);
      result.headline = 'Exact match.';
      result.detail = 'Every character is the same. This is the address you meant. Still send a small test amount first if the value is large.';
      return result;
    }

    // Count matching edges, ignoring the fixed beginning like 0x.
    var skip = fixedPrefixLength(chain, meantText);
    var rawPrefix = commonPrefixLength(a.norm, b.norm);
    var prefix = Math.max(0, rawPrefix - skip);
    var shortest = Math.min(a.norm.length, b.norm.length);
    var suffix = commonSuffixLength(a.norm, b.norm, shortest - rawPrefix);

    result.prefixMatch = prefix;
    result.suffixMatch = suffix;
    result.diff = buildDiff(a, b);
    result.middleDiffers = result.diff.target.filter(function (c) { return !c.same; }).length;

    if (prefix >= LOOKALIKE_MIN_EDGE && suffix >= LOOKALIKE_MIN_EDGE) {
      result.status = 'lookalike';
      result.headline = 'Warning: likely address poisoning.';
      result.detail = 'These are two different addresses, but the first ' + prefix + ' and last ' + suffix +
        ' characters match. That is the part most wallets show you. Scammers create lookalikes like this on purpose and send you a tiny transaction so their address lands in your history. Do not send to the second address.';
    } else {
      result.status = 'different';
      result.headline = 'These are different addresses.';
      result.detail = 'They do not look like a poisoning lookalike, but they are not the same wallet. If you expected them to be the same, do not send. Go back to your saved contact and copy the address again.';
    }
    return result;
  }

  var api = {
    detectAddress: detectAddress,
    compareAddresses: compareAddresses,
    toChecksumAddress: toChecksumAddress,
    base58Decode: base58Decode,
    LOOKALIKE_MIN_EDGE: LOOKALIKE_MIN_EDGE
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmAddress = api;
})();
