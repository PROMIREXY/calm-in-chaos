/*
 * paste-checks.js
 * --------
 * The brain of the five paste checks (hidden code, key leaks, wallet and signer links):
 *
 *   inspectNote(text)          -> Hidden code checker (hidden code, hidden characters, worm indicators)
 *   findKeys(text)             -> Private key leak warner (never returns the key itself)
 *   explainNwc(text)           -> Wallet connection explainer (wallet connection links)
 *   explainSigningRequest(text)-> Signing request explainer (a social event or a remote signer request)
 *   explainSignerLink(text)    -> Remote signer link explainer (remote signer and app login links)
 *
 * Every function returns the same shape, so the page can draw any of them:
 *   { empty, level, title, lines: [], rows: [{label, value}], flags: [{title, why, evidence: [], strong}], notes: [] }
 *
 * Three promises:
 *   1. Private keys and secrets are NEVER copied into a result. We only say
 *      what kind of secret it is and where it sits, masked like "nsec1…•••".
 *   2. We never say something is safe. A clean result only means these rules
 *      found nothing.
 *   3. No page code and no network in here, so it runs in the browser and in
 *      Node for tests.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // bech32 (BIP 173), used for npub, nsec, note and ncryptsec strings.
  // These strings can be longer than 90 characters, so we do not enforce that limit.
  // ---------------------------------------------------------------------------
  var CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  var GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

  function polymod(values) {
    var chk = 1;
    for (var i = 0; i < values.length; i++) {
      var top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ values[i];
      for (var j = 0; j < 5; j++) if ((top >>> j) & 1) chk ^= GEN[j];
    }
    return chk >>> 0;
  }

  function hrpExpand(hrp) {
    var out = [];
    var i;
    for (i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
    out.push(0);
    for (i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
    return out;
  }

  // Regroup bits, e.g. 8 bit bytes into 5 bit words and back.
  function convertBits(data, from, to, pad) {
    var acc = 0;
    var bits = 0;
    var out = [];
    var maxv = (1 << to) - 1;
    for (var i = 0; i < data.length; i++) {
      var value = data[i];
      if (value < 0 || value >> from) return null;
      acc = (acc << from) | value;
      bits += from;
      while (bits >= to) {
        bits -= to;
        out.push((acc >> bits) & maxv);
      }
      acc &= (1 << bits) - 1;
    }
    if (pad) {
      if (bits > 0) out.push((acc << (to - bits)) & maxv);
    } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
      return null;
    }
    return out;
  }

  // Returns { ok: true, hrp, bytes, variant } or { ok: false, reason }.
  function bech32Decode(str) {
    if (typeof str !== 'string' || str.length < 8) return { ok: false, reason: 'Too short.' };
    if (str !== str.toLowerCase() && str !== str.toUpperCase()) return { ok: false, reason: 'Mixed upper and lower case.' };
    var s = str.toLowerCase();
    var pos = s.lastIndexOf('1');
    if (pos < 1 || pos + 7 > s.length) return { ok: false, reason: 'No separator or checksum.' };
    var hrp = s.slice(0, pos);
    var words = [];
    for (var i = pos + 1; i < s.length; i++) {
      var v = CHARSET.indexOf(s.charAt(i));
      if (v === -1) return { ok: false, reason: 'Contains a character bech32 does not use.' };
      words.push(v);
    }
    var check = polymod(hrpExpand(hrp).concat(words));
    var variant = check === 1 ? 'bech32' : (check === 0x2bc830a3 ? 'bech32m' : null);
    if (!variant) return { ok: false, hrp: hrp, reason: 'The checksum does not match (a typo, or the text was cut off).' };
    var bytes = convertBits(words.slice(0, -6), 5, 8, false);
    if (!bytes) return { ok: false, hrp: hrp, reason: 'The data is not whole bytes.' };
    return { ok: true, hrp: hrp, bytes: bytes, variant: variant };
  }

  function bech32Encode(hrp, bytes) {
    var words = convertBits(bytes, 8, 5, true);
    var mod = polymod(hrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0])) ^ 1;
    var out = hrp + '1';
    var i;
    for (i = 0; i < words.length; i++) out += CHARSET.charAt(words[i]);
    for (i = 0; i < 6; i++) out += CHARSET.charAt((mod >>> (5 * (5 - i))) & 31);
    return out;
  }

  function hexToBytes(hex) {
    var out = [];
    for (var i = 0; i < hex.length; i += 2) out.push(parseInt(hex.substr(i, 2), 16));
    return out;
  }
  function bytesToHex(bytes) {
    return bytes.map(function (b) { return (b < 16 ? '0' : '') + b.toString(16); }).join('');
  }
  function isHex64(value) { return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value); }

  // A public key in hex becomes an npub (the form most apps show).
  function npubFromHex(hex) {
    return isHex64(hex) ? bech32Encode('npub', hexToBytes(hex.toLowerCase())) : null;
  }

  // ---------------------------------------------------------------------------
  // Small text helpers
  // ---------------------------------------------------------------------------
  var MASK = {
    nsec: 'nsec1…•••',
    ncryptsec: 'ncryptsec1…•••',
    hex: '•••• (64 hex characters, hidden)',
    hex0x: '0x•••• (64 hex characters, hidden)'
  };

  // Characters people cannot see. ZWJ (U+200D) is also used inside emoji such
  // as 🧘‍♂️, so we skip it when it sits between emoji parts.
  var INVISIBLE = {
    0x00AD: 'SOFT HYPHEN', 0x034F: 'COMBINING GRAPHEME JOINER', 0x061C: 'ARABIC LETTER MARK',
    0x115F: 'HANGUL CHOSEONG FILLER', 0x1160: 'HANGUL JUNGSEONG FILLER', 0x180E: 'MONGOLIAN VOWEL SEPARATOR',
    0x200B: 'ZERO WIDTH SPACE', 0x200C: 'ZERO WIDTH NON-JOINER', 0x200D: 'ZERO WIDTH JOINER',
    0x200E: 'LEFT-TO-RIGHT MARK', 0x200F: 'RIGHT-TO-LEFT MARK',
    0x202A: 'LEFT-TO-RIGHT EMBEDDING', 0x202B: 'RIGHT-TO-LEFT EMBEDDING', 0x202C: 'POP DIRECTIONAL FORMATTING',
    0x202D: 'LEFT-TO-RIGHT OVERRIDE', 0x202E: 'RIGHT-TO-LEFT OVERRIDE',
    0x2060: 'WORD JOINER', 0x2061: 'FUNCTION APPLICATION', 0x2062: 'INVISIBLE TIMES', 0x2063: 'INVISIBLE SEPARATOR', 0x2064: 'INVISIBLE PLUS',
    0x2066: 'LEFT-TO-RIGHT ISOLATE', 0x2067: 'RIGHT-TO-LEFT ISOLATE', 0x2068: 'FIRST STRONG ISOLATE', 0x2069: 'POP DIRECTIONAL ISOLATE',
    0x3164: 'HANGUL FILLER', 0xFEFF: 'ZERO WIDTH NO-BREAK SPACE', 0xFFA0: 'HALFWIDTH HANGUL FILLER'
  };
  var BIDI = [0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069];

  function codeName(cp) {
    if (cp >= 0xE0000 && cp <= 0xE007F) return 'TAG CHARACTER';
    return INVISIBLE[cp] || null;
  }
  function uPlus(cp) {
    var h = cp.toString(16).toUpperCase();
    while (h.length < 4) h = '0' + h;
    return 'U+' + h;
  }

  // Show hidden characters as [U+200B] so they can be seen in a result.
  function visible(text) {
    var out = '';
    for (var i = 0; i < text.length; i++) {
      var cp = text.codePointAt(i);
      if (cp > 0xffff) i++;
      var emojiJoiner = cp === 0x200D && (isEmojiPart(prevCodePoint(text, i)) || isEmojiPart(text.codePointAt(i + 1) || 0));
      if (!emojiJoiner && (codeName(cp) || (cp < 32 && cp !== 10 && cp !== 9) || cp === 0x7f)) out += '[' + uPlus(cp) + ']';
      else out += String.fromCodePoint(cp);
    }
    return out;
  }

  // Replace anything that looks like a private key or secret with a mask.
  // Used on every snippet before it goes into a result.
  function maskSecrets(text) {
    return text
      .replace(/ncryptsec1[0-9a-z]{6,}/gi, MASK.ncryptsec)
      .replace(/nsec1[0-9a-z]{6,}/gi, MASK.nsec)
      .replace(/(secret\s*[=:]\s*["']?)[^&\s"',}]+/gi, '$1•••');
  }

  function snippet(text, max) {
    var clean = maskSecrets(text.replace(/\s+/g, ' ').trim());
    var limit = max || 80;
    if (clean.length > limit) clean = clean.slice(0, limit - 1) + '…';
    return visible(clean);
  }

  function lineCol(text, index) {
    var before = text.slice(0, index);
    var line = before.split('\n').length;
    var col = index - before.lastIndexOf('\n');
    return { line: line, column: col };
  }

  function emptyResult() {
    return { empty: true, level: 'info', title: '', lines: [], rows: [], flags: [], notes: [] };
  }

  function newResult() {
    return { empty: false, level: 'info', title: '', lines: [], rows: [], flags: [], notes: [] };
  }

  function addFlag(result, strong, title, why, evidence) {
    result.flags.push({ strong: !!strong, title: title, why: why, evidence: (evidence || []).slice(0, 6) });
  }

  function levelFromFlags(flags) {
    if (flags.some(function (f) { return f.strong; })) return 'high';
    if (flags.length) return 'caution';
    return 'info';
  }

  function unique(list) {
    return list.filter(function (item, index) { return list.indexOf(item) === index; });
  }

  // ---------------------------------------------------------------------------
  // Known indicators from the December 2026 Primal Web worm.
  // Source: the "Indicators of compromise" list in GitHub issue #253 on
  // PrimalHQ/primal-web-app. Nothing here is guessed.
  // ---------------------------------------------------------------------------
  var WORM_PAYLOAD_HASHES = [
    '23a796785faf0d069a0003a8fbc66fefad453ff0375d96719c7c122750cf143f',
    '6eae344c365cf16df34245fe0f0931b5d0288ff4284f3249cc7609d0ed06c20b',
    'b1aaf731902e59b6e10cd5175bdc3c180c05f3ea06b0b0863bf983285939f55d',
    '934e8de9893acecb1509ed9f00d2b8c9e45ba044346288d09001ba6116f783ed',
    '7239fddc74cb599e9eee2db1c0e157c9d7d768f0c669fdf31b933a1442478217',
    '327518803b03d3778fd49901ee9eb30be00ba30281165ae87bf5718cdd3ee158',
    '36e6addd022753a98294360e02ef23d29806c99670789b4da2381d890bd7351f',
    'f90d4789d74c9f9e477e6dbf7cf99bc175c0d2f6ca79e2889cdef55e694c3ab1',
    '4dd623c0a23a78be00acbf9e599bafd418c9d2a61e3b84d0d98de32f72efd375',
    '1f4f3b603b7184eedf8e96870e748123554f2e825887840000cc2b57a40f30f4'
  ];
  var WORM_PUBKEYS = [
    '10dcdb64cc63f6efef7a5b8f9c02b3844ec0b83502a0787e61c1c73b16e98322',
    '86284058d5ea09888e0388fe66fed0f6cebd32ea38812c189a8824bd65f5a2d7'
  ];
  var WORM_HOSTS = ['a3.justodo.shop', 'justodo.shop'];

  function shortHash(hex) { return hex.slice(0, 8) + '…' + hex.slice(-4); }

  function findWormIndicators(text) {
    var lower = text.toLowerCase();
    var hits = [];
    WORM_PAYLOAD_HASHES.forEach(function (h) {
      if (lower.indexOf(h) !== -1) hits.push('payload hash ' + shortHash(h));
    });
    WORM_PUBKEYS.forEach(function (h) {
      var npub = npubFromHex(h);
      if (lower.indexOf(h) !== -1 || lower.indexOf(npub) !== -1) hits.push('attacker pubkey ' + shortHash(h));
    });
    if (lower.indexOf('justodo.shop') !== -1) hits.push('beacon host justodo.shop');
    return hits;
  }

  // ---------------------------------------------------------------------------
  // Private key finder
  // ---------------------------------------------------------------------------

  // Undo JSON and URL escaping, while remembering where each character came
  // from, so a key written as \u006esec1... is still found and placed.
  function unescapeWithMap(text) {
    var out = '';
    var map = [];
    var simple = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', "'": "'", '\\': '\\', '/': '/' };
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      var m;
      if (ch === '\\') {
        var rest = text.slice(i + 1, i + 6);
        if ((m = /^u([0-9a-fA-F]{4})/.exec(rest))) { out += String.fromCharCode(parseInt(m[1], 16)); map.push(i); i += 5; continue; }
        if ((m = /^x([0-9a-fA-F]{2})/.exec(rest))) { out += String.fromCharCode(parseInt(m[1], 16)); map.push(i); i += 3; continue; }
        if (simple[text.charAt(i + 1)] !== undefined) { out += simple[text.charAt(i + 1)]; map.push(i); i += 1; continue; }
      }
      if (ch === '%' && (m = /^%([0-9a-fA-F]{2})/.exec(text.slice(i, i + 3)))) {
        out += String.fromCharCode(parseInt(m[1], 16)); map.push(i); i += 2; continue;
      }
      out += ch;
      map.push(i);
    }
    return { text: out, map: map };
  }

  function isWordChar(ch) { return /[0-9a-zA-Z]/.test(ch || ''); }

  // Decide what a 64 character hex string probably is, from the words just before it.
  function classifyHex(text, index) {
    var before = text.slice(Math.max(0, index - 40), index).toLowerCase();
    if (/(secret\w*|priv\w*(\s+key)?|seckey|sec_key|nsec\w*|signing.?key|\bsk|\bpk)\W{0,8}$/.test(before)) return 'secret';
    if (/("id"|"pubkey"|"sig"|pubkey|npub|event.?id|note.?id|hash|sha.?256|walletconnect:\/\/|bunker:\/\/|[a-z]*connect:\/\/|\[\s*"[a-z]{1,2}"\s*,)\W{0,6}$/.test(before)) return 'public';
    if (/\/$/.test(before)) return 'public'; // part of a link, like a file hash
    return 'possible';
  }

  function scanKeys(text, map, original, escaped, found, seen) {
    var re = /(ncryptsec1|nsec1)[0-9a-z]+|[0-9a-f]{64,}/gi;
    var m;
    while ((m = re.exec(text)) !== null) {
      var start = m.index;
      var value = m[0];
      // A 0x prefix (Ethereum style) is fine; anything else joined on the left is not.
      var zeroX = !/^n/i.test(value) && text.charAt(start - 1).toLowerCase() === 'x' && text.charAt(start - 2) === '0' && !isWordChar(text.charAt(start - 3));
      if (isWordChar(text.charAt(start - 1)) && !zeroX) continue;
      if (!/^n/i.test(value) && isWordChar(text.charAt(start + value.length))) continue;
      var origIndex = map ? map[start] : start;
      if (zeroX && map) origIndex = map[start - 2];
      else if (zeroX) origIndex = start - 2;
      if (seen[origIndex]) continue;
      var item = null;
      var lower = value.toLowerCase();
      if (lower.indexOf('ncryptsec1') === 0) {
        var dec = bech32Decode(lower);
        item = { type: 'ncryptsec', label: 'Password-locked private key (starts with ncryptsec1)', masked: MASK.ncryptsec, valid: dec.ok && dec.hrp === 'ncryptsec', strength: 'caution' };
      } else if (lower.indexOf('nsec1') === 0) {
        var d = bech32Decode(lower);
        var valid = d.ok && d.hrp === 'nsec' && d.bytes.length === 32;
        item = { type: 'nsec', label: valid ? 'Private key starting with nsec1' : 'Something that looks like a private key starting with nsec1, but its checksum does not match', masked: MASK.nsec, valid: valid, strength: 'strong' };
      } else if (value.length === 64) {
        var kind = classifyHex(text, zeroX ? start - 2 : start);
        if (WORM_PAYLOAD_HASHES.indexOf(lower) !== -1 || WORM_PUBKEYS.indexOf(lower) !== -1) kind = 'public';
        if (kind === 'public') continue;
        if (zeroX) {
          // 0x + 64 hex is how Ethereum wallets show a private key. A transaction hash looks the same.
          item = kind === 'secret'
            ? { type: 'hex0x', label: 'Ethereum-style private key (0x and 64 hex characters, labelled as a secret)', masked: MASK.hex0x, valid: true, strength: 'strong' }
            : { type: 'hex0x', label: 'Ethereum-style 0x value with 64 hex characters. It could be a private key, or a harmless transaction hash', masked: MASK.hex0x, valid: true, strength: 'caution' };
        } else {
          item = kind === 'secret'
            ? { type: 'hex', label: 'Private key or secret in hex (64 characters, labelled as a secret)', masked: MASK.hex, valid: true, strength: 'strong' }
            : { type: 'hex', label: '64 character hex value. It could be a private key, or a harmless public key or event ID', masked: MASK.hex, valid: true, strength: 'caution' };
        }
      } else {
        continue;
      }
      seen[origIndex] = true;
      var pos = lineCol(original, origIndex);
      item.index = origIndex;
      item.line = pos.line;
      item.column = pos.column;
      item.escaped = escaped;
      found.push(item);
    }
  }

  function locateKeys(text) {
    var found = [];
    var seen = {};
    scanKeys(text, null, text, false, found, seen);
    var un = unescapeWithMap(text);
    if (un.text !== text) scanKeys(un.text, un.map, text, true, found, seen);
    found.sort(function (a, b) { return a.index - b.index; });
    return found;
  }

  function findKeys(input) {
    var text = String(input || '');
    if (text.trim() === '') return emptyResult();
    var result = newResult();
    var found = locateKeys(text);
    result.found = found.map(function (f) {
      return { type: f.type, label: f.label, masked: f.masked, line: f.line, column: f.column, escaped: f.escaped, strength: f.strength, valid: f.valid };
    });

    found.forEach(function (f) {
      result.rows.push({
        label: f.label,
        value: f.masked + '  ·  line ' + f.line + ', column ' + f.column + (f.escaped ? ' (written in escaped form, e.g. \\u0073)' : '')
      });
    });

    var strong = found.filter(function (f) { return f.strength === 'strong'; });
    var locked = found.filter(function (f) { return f.type === 'ncryptsec'; });
    var maybe = found.filter(function (f) { return f.strength === 'caution' && (f.type === 'hex' || f.type === 'hex0x'); });

    if (strong.length) {
      result.level = 'high';
      result.title = strong.length === 1 ? 'A private key was found in this text' : strong.length + ' private keys were found in this text';
      result.lines.push('We hid the key on purpose. Below you only see what kind it is and where it sits.');
      result.lines.push('Do not post, send or save this text anywhere until the key is removed.');
      result.lines.push('If this key was ever pasted into a website, a web app login, a DM, a form or a cloud note, treat it as exposed.');
      result.lines.push('This kind of key cannot be changed. Moving to safety means making a new key (a new account or wallet), telling people who know the old one, and moving your funds, tips and wallet connections over.');
    } else if (locked.length) {
      result.level = 'caution';
      result.title = 'A password-locked private key (ncryptsec) was found';
      result.lines.push('This is your private key locked with a password. It is better than a bare nsec, but anyone who gets it can try to guess the password offline.');
      result.lines.push('Keep it private, and only use it with a long, unique password.');
    } else if (maybe.length) {
      result.level = 'caution';
      result.title = 'Possible private key found (64 character hex)';
      result.lines.push('Public keys, event IDs and transaction hashes also look like this, so it may be harmless.');
      result.lines.push('If you are not sure what it is, do not share it. A private key in hex gives full control of the account or wallet.');
    } else {
      result.title = 'No private keys found';
      result.lines.push('We found no nsec, ncryptsec or private key in hex. That does not prove the text is clean, so still read it before you share it.');
    }
    result.notes.push('This check runs in your browser. The text is not sent or saved. Clear the box when you are done.');
    result.notes.push('Never paste your own private key into a website on purpose, including this one. Use this to check text you are about to share, such as a settings export or a message.');
    return result;
  }

  // ---------------------------------------------------------------------------
  // Hidden code checker
  // ---------------------------------------------------------------------------
  function decodeEntities(text) {
    var named = { colon: ':', tab: '\t', newline: '\n', lpar: '(', rpar: ')', sol: '/', lt: '<', gt: '>', quot: '"', apos: "'", amp: '&', period: '.', equals: '=' };
    return text
      .replace(/&#x0*([0-9a-f]{1,6});?/gi, function (m, h) { return safeChar(parseInt(h, 16)); })
      .replace(/&#0*([0-9]{1,7});?/g, function (m, d) { return safeChar(parseInt(d, 10)); })
      .replace(/&([a-z]+);/gi, function (m, name) { var v = named[name.toLowerCase()]; return v === undefined ? m : v; });
  }
  function safeChar(cp) {
    if (!(cp >= 0 && cp <= 0x10ffff)) return '';
    try { return String.fromCodePoint(cp); } catch (e) { return ''; }
  }
  function percentDecode(text) {
    return text.replace(/%([0-9a-f]{2})/gi, function (m, h) { return String.fromCharCode(parseInt(h, 16)); });
  }
  // Remove spaces, control and invisible characters that can split a word like java\tscript.
  function squeeze(text) {
    return text.replace(/[\s\u0000-\u001f\u007f\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '');
  }

  var SCRIPT_PRIMITIVES = ['eval(', 'function(', 'fetch(', 'import(', 'document.', 'window.', 'localstorage', 'atob(', 'settimeout(', 'xmlhttprequest', 'websocket', 'location.', 'cookie'];

  var HOMOGLYPHS = {
    '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04cf': 'l', '\u04bb': 'h', '\u051b': 'q', '\u051d': 'w',
    '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
    '\u03bf': 'o', '\u03b1': 'a', '\u03bd': 'v', '\u03c1': 'p', '\u03b9': 'i', '\u03ba': 'k', '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H', '\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X'
  };

  // Pull the text to scan out of a pasted event, or use the paste as it is.
  function noteTextFrom(input) {
    var trimmed = input.trim();
    if (trimmed.charAt(0) === '{') {
      try {
        var obj = JSON.parse(trimmed);
        if (obj && typeof obj === 'object' && typeof obj.content === 'string') {
          var parts = [obj.content];
          if (Array.isArray(obj.tags)) {
            obj.tags.forEach(function (tag) {
              if (Array.isArray(tag)) tag.forEach(function (v) { if (typeof v === 'string') parts.push(v); });
            });
          }
          return { text: parts.join('\n'), isEvent: true, kind: obj.kind };
        }
      } catch (e) { /* not JSON, scan as text */ }
    }
    return { text: input, isEvent: false };
  }

  function inspectNote(input) {
    var raw = String(input || '');
    if (raw.trim() === '') return emptyResult();
    var result = newResult();
    var source = noteTextFrom(raw);
    var text = source.text;
    var decoded = decodeEntities(text);
    var deep = percentDecode(decoded);
    var squeezed = squeeze(deep).toLowerCase();
    var lowerDecoded = deep.toLowerCase();

    if (source.isEvent) result.lines.push('Read as a social event in JSON' + (typeof source.kind === 'number' ? ' (kind ' + source.kind + ')' : '') + '. We checked the content and every tag value.');

    // 1. javascript: and vbscript: links, including hidden or split ones
    var schemeHits = [];
    var re = /(?:java|vb|live)\s*script\s*:/gi;
    var m;
    while ((m = re.exec(deep)) !== null) schemeHits.push({ index: m.index, text: deep.slice(m.index, m.index + 60) });
    var squeezedHit = /(javascript|vbscript|livescript):/.test(squeezed);
    if (schemeHits.length || squeezedHit) {
      var rawPlain = /(?:java|vb|live)script:/i.test(text);
      var obfuscated = !rawPlain;
      var proseOnly = schemeHits.length > 0 && schemeHits.every(function (h) { return /script\s*:\s/.test(h.text) && !/script\s*:\s*\S*\(/.test(h.text); }) && !obfuscated;
      var ev = schemeHits.map(function (h) { return snippet(h.text, 60); });
      var used = SCRIPT_PRIMITIVES.filter(function (p) { return lowerDecoded.indexOf(p) !== -1; });
      if (used.length) ev.push('Script commands seen: ' + used.join(', '));
      if (/player\.twitch\.tv/.test(lowerDecoded)) ev.push('Dressed up as a Twitch player link, the same trick the Primal Web worm used');
      if (obfuscated) ev.push('Hidden with HTML entities, percent codes or invisible characters');
      if (proseOnly && !used.length) {
        addFlag(result, false, 'Mentions a javascript: link',
          'The text names the javascript: scheme. If someone is only writing about JavaScript, this is harmless. A real javascript: link runs code when an app opens it.', ev);
      } else {
        addFlag(result, true, 'javascript: or vbscript: link (runs code)',
          'A link that starts with javascript: or vbscript: is code, not a web address. If an app turns it into a link or embed, the code runs inside that app with your login. This is how the Primal Web worm ran.', ev);
      }
    }

    // 2. data: links that can carry a page or a script
    var dataRe = /data:\s*(text\/html|image\/svg\+xml|application\/(?:x-)?javascript|text\/javascript|application\/ecmascript|text\/ecmascript|application\/xhtml\+xml|text\/xml|application\/xml)/gi;
    var dataHits = [];
    while ((m = dataRe.exec(deep)) !== null) dataHits.push(snippet(deep.slice(m.index, m.index + 50), 50));
    if (!dataHits.length && /data:(text\/html|image\/svg\+xml|application\/(x-)?javascript|text\/javascript)/.test(squeezed)) dataHits.push('Hidden data: link (split up or encoded)');
    if (dataHits.length) {
      addFlag(result, true, 'data: link that can hold a page or script',
        'A data: link with text/html, SVG or JavaScript inside can carry a whole page or script. Normal notes do not need one.', unique(dataHits));
    }

    // 3. <script> tags
    var scriptHits = [];
    var scRe = /<\s*\/?\s*script\b[^>]{0,40}/gi;
    while ((m = scRe.exec(deep)) !== null) scriptHits.push(snippet(m[0], 50));
    if (scriptHits.length) {
      addFlag(result, true, 'Script tag',
        'A <script> tag is code. An app that shows note text as HTML instead of plain text would run it.', unique(scriptHits));
    }

    // 4. Event handlers such as onerror= and onload=
    var handlerHits = [];
    var hRe = /<[a-z][^>]*?[\s"'\/]on([a-z]{3,})\s*=/gi;
    while ((m = hRe.exec(deep)) !== null) handlerHits.push('on' + m[1].toLowerCase() + '=');
    var h2 = /\bon(error|load|click|mouseover|mouseenter|focus|blur|toggle|begin|end|animationstart|animationend|transitionend|pointerover|pointerenter|input|change|submit|wheel|scroll)\s*=/gi;
    while ((m = h2.exec(deep)) !== null) handlerHits.push('on' + m[1].toLowerCase() + '=');
    if (handlerHits.length) {
      addFlag(result, true, 'HTML event handler (onerror, onload and similar)',
        'Attributes like onerror= run code when something happens, for example when an image fails to load. They are a common way to sneak script into text.', unique(handlerHits));
    }

    // 5. SVG, and SVG with script inside
    var svgRe = /<\s*svg\b[\s\S]{0,2000}/gi;
    var svgHits = [];
    var svgScript = false;
    while ((m = svgRe.exec(deep)) !== null) {
      svgHits.push(snippet(m[0], 50));
      if (/<\s*script|\son[a-z]{3,}\s*=|javascript:|<\s*foreignobject|<\s*animate[^>]+href|<\s*set\b/i.test(m[0])) svgScript = true;
    }
    if (svgHits.length) {
      if (svgScript) {
        addFlag(result, true, 'SVG image with script inside',
          'SVG images can contain code. This one has a script, an event handler or a javascript: link inside it.', unique(svgHits));
      } else {
        addFlag(result, false, 'Raw SVG markup',
          'SVG images can carry code. We found no script in this one, but notes rarely need raw SVG.', unique(svgHits));
      }
    }

    // 6. Other raw HTML that can load or frame content
    var tagRe = /<\s*(iframe|frame|frameset|object|embed|base|meta|form|link|style|img|video|audio|a|math|details|template|portal|input|button|textarea)\b/gi;
    var tags = [];
    while ((m = tagRe.exec(deep)) !== null) tags.push('<' + m[1].toLowerCase() + '>');
    tags = unique(tags);
    if (tags.length) {
      var risky = tags.some(function (t) { return /iframe|frame|object|embed|base|meta|form|portal/.test(t); });
      addFlag(result, risky, 'Raw HTML tags',
        'Notes and posts are usually plain text. Raw HTML only matters if an app shows it as HTML, but tags like <iframe>, <object>, <meta> and <base> can load or redirect content when that happens.', tags);
    }

    // 7. Hidden characters
    var hidden = {};
    var order = [];
    for (var i = 0; i < raw.length; i++) {
      var cp = raw.codePointAt(i);
      var wide = cp > 0xffff;
      var name = codeName(cp);
      if (name && cp === 0x200D) {
        var prev = prevCodePoint(raw, i);
        var next = raw.codePointAt(i + 1) || 0;
        if (isEmojiPart(prev) || isEmojiPart(next)) name = null;
      }
      if (name) {
        var key = uPlus(cp);
        if (!hidden[key]) { hidden[key] = { name: name, count: 0, first: lineCol(raw, i), cp: cp }; order.push(key); }
        hidden[key].count++;
      }
      if (wide) i++;
    }
    if (order.length) {
      var hasOverride = order.some(function (k) { return hidden[k].cp === 0x202E || hidden[k].cp === 0x202D; });
      var hasBidi = order.some(function (k) { return BIDI.indexOf(hidden[k].cp) !== -1; });
      var ev2 = order.map(function (k) {
        var h = hidden[k];
        return k + ' ' + h.name + ' ×' + h.count + ' (first at line ' + h.first.line + ', column ' + h.first.column + ')';
      });
      addFlag(result, hasOverride, hasBidi ? 'Hidden or text-direction characters' : 'Hidden (invisible) characters',
        hasBidi
          ? 'Some characters change the direction text is shown in, so what you read can differ from what is really there. Others are invisible and can hide a word from filters.'
          : 'Invisible characters can split a word so filters miss it, or make two links look the same.', ev2);
    }

    // 8. Lookalike letters mixed into Latin words
    var lookalikes = [];
    var wordRe = /[\p{L}\p{M}]+/gu;
    while ((m = wordRe.exec(raw)) !== null) {
      var word = m[0];
      var latin = /\p{Script=Latin}/u.test(word);
      var other = /[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\uff21-\uff3a\uff41-\uff5a]/u.test(word);
      if (latin && other) {
        var notes = [];
        Array.from(word).forEach(function (c) {
          if (/[\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\uff21-\uff3a\uff41-\uff5a]/u.test(c)) {
            var look = HOMOGLYPHS[c];
            notes.push(uPlus(c.codePointAt(0)) + (look ? ' looks like "' + look + '"' : ''));
          }
        });
        lookalikes.push(visible(word.length > 40 ? word.slice(0, 39) + '…' : word) + ' (' + unique(notes).slice(0, 3).join(', ') + ')');
      }
    }
    // Links with non-English letters or punycode in the address
    var hostRe = /https?:\/\/([^\/\s"'<>?#]+)/gi;
    while ((m = hostRe.exec(raw)) !== null) {
      if (/[^\x00-\x7f]/.test(m[1]) || /(^|\.)xn--/i.test(m[1])) lookalikes.push('Link address ' + visible(m[1]) + ' uses non-English letters');
    }
    if (lookalikes.length) {
      addFlag(result, false, 'Lookalike letters',
        'Some words mix normal letters with letters from other alphabets that look the same, like a Cyrillic "а" in place of "a". Scammers use this to fake names and links.', unique(lookalikes));
    }

    // 9. Known worm indicators
    var worm = findWormIndicators(raw + '\n' + deep);
    if (worm.length) {
      addFlag(result, true, 'Matches a known Primal worm indicator',
        'This contains a payload hash, attacker key or host published in the indicators of compromise for the December 2026 Primal Web worm (GitHub issue #253).', unique(worm));
    }

    // 10. Private keys inside the note
    var keys = locateKeys(raw).filter(function (k) { return k.strength === 'strong'; });
    if (keys.length) {
      addFlag(result, true, 'Contains a private key',
        'This text has what looks like a private key in it. Posting it would hand over the account.', keys.map(function (k) { return k.masked + ' at line ' + k.line + ', column ' + k.column; }));
    }

    result.level = levelFromFlags(result.flags);
    if (result.level === 'high') result.title = 'Hidden code or a known attack pattern found';
    else if (result.level === 'caution') result.title = 'Some things to check';
    else result.title = 'No hidden code patterns found';
    if (result.level === 'info') result.lines.push('None of our rules matched. That is not proof the note is harmless. New tricks appear all the time.');
    result.notes.push('Opening a note should never run code. If a note looks odd, do not open it in a web app you are logged in to until you know the app has fixed this kind of bug.');
    result.notes.push('This is a set of pattern rules, so it can miss new tricks. Nothing you paste leaves this page.');
    return result;
  }

  // The code point just before position i (handles emoji made of two UTF-16 units).
  function prevCodePoint(text, i) {
    if (i <= 0) return 0;
    var prev = text.codePointAt(i - 1);
    if (prev >= 0xDC00 && prev <= 0xDFFF && i > 1) prev = text.codePointAt(i - 2);
    return prev;
  }

  function isEmojiPart(cp) {
    return (cp >= 0x1F000 && cp <= 0x1FAFF) || (cp >= 0x2600 && cp <= 0x27BF) || cp === 0xFE0F || cp === 0x2640 || cp === 0x2642 || (cp >= 0x1F3FB && cp <= 0x1F3FF);
  }

  // ---------------------------------------------------------------------------
  // Shared link parsing for wallet connection links and remote signer or app login links
  // ---------------------------------------------------------------------------
  function safeDecode(value) {
    try { return decodeURIComponent(value.replace(/\+/g, ' ')); } catch (e) { return value; }
  }

  // Schemes are matched by their ending, so no scheme name needs to be spelled out:
  //   'wallet' -> any scheme ending in "walletconnect" (for example "<name>+walletconnect://")
  //   'signer' -> "bunker", or any scheme ending in "connect" that is not a wallet link
  function schemeMatches(scheme, kind) {
    scheme = scheme.toLowerCase();
    if (kind === 'wallet') return /walletconnect$/.test(scheme);
    return scheme === 'bunker' || (/connect$/.test(scheme) && !/walletconnect$/.test(scheme));
  }

  function parseLink(text, kind) {
    var re = /([a-z][a-z0-9+.-]*):(?:\/\/)?([^?#\s"'<>]*)(\?[^#\s"'<>]*)?/gi;
    var m;
    while ((m = re.exec(text)) !== null && !schemeMatches(m[1], kind)) { /* keep looking */ }
    if (!m || !schemeMatches(m[1], kind)) return null;
    var params = [];
    (m[3] || '').replace(/^\?/, '').split('&').forEach(function (pair) {
      if (!pair) return;
      var eq = pair.indexOf('=');
      var key = safeDecode(eq === -1 ? pair : pair.slice(0, eq)).toLowerCase();
      var value = eq === -1 ? '' : safeDecode(pair.slice(eq + 1));
      params.push({ key: key, value: value });
    });
    return {
      scheme: m[1].toLowerCase(),
      path: safeDecode(m[2] || ''),
      params: params,
      get: function (key) { var p = params.filter(function (x) { return x.key === key; }); return p.length ? p[0].value : null; },
      all: function (key) { return params.filter(function (x) { return x.key === key; }).map(function (x) { return x.value; }); }
    };
  }

  function pubkeyRows(result, label, hex) {
    if (isHex64(hex)) {
      result.rows.push({ label: label, value: hex.toLowerCase() });
      result.rows.push({ label: label + ' as npub', value: npubFromHex(hex) });
      return true;
    }
    var dec = bech32Decode(hex);
    if (dec.ok && dec.hrp === 'npub' && dec.bytes.length === 32) {
      result.rows.push({ label: label, value: bytesToHex(dec.bytes) + ' (given as npub)' });
      return true;
    }
    result.rows.push({ label: label, value: hex ? 'Not a valid public key: ' + snippet(hex, 40) : 'Missing' });
    return false;
  }

  function relayRows(result, relays, label) {
    if (!relays.length) {
      addFlag(result, false, 'No relay listed', 'The link names no relay, so the app would not know where to send messages. It may be cut off.', []);
      return;
    }
    relays.forEach(function (relay, i) {
      result.rows.push({ label: (label || 'Relay') + ' ' + (i + 1), value: snippet(relay, 90) });
    });
    var odd = relays.filter(function (r) { return !/^wss:\/\//i.test(r); });
    if (odd.length) {
      addFlag(result, false, 'Relay without wss://',
        'Relays normally start with wss:// (encrypted). ws:// is not encrypted and anything else is unusual.', odd.map(function (r) { return snippet(r, 60); }));
    }
  }

  // ---------------------------------------------------------------------------
  // Wallet connection link explainer (NIP-47)
  // ---------------------------------------------------------------------------
  var NWC_EXTRA = {
    budget: 'Budget', max_amount: 'Maximum amount', budget_renewal: 'Budget renewal', request_methods: 'Requested methods',
    methods: 'Methods', notifications: 'Notifications', expires_at: 'Expires at', name: 'Name', isolated: 'Isolated', return_to: 'Return to'
  };

  function explainNwc(input) {
    var text = String(input || '');
    if (text.trim() === '') return emptyResult();
    var link = parseLink(text, 'wallet');
    var result = newResult();
    if (!link) {
      result.level = 'error';
      result.title = 'No wallet connection string found';
      result.lines.push('A wallet connection link starts with its walletconnect scheme, followed by a long hex key.');
      result.notes.push('Nothing you paste leaves this page.');
      return result;
    }

    var secrets = link.all('secret');
    var secret = secrets[0];
    result.level = secret ? 'high' : 'caution';
    result.title = secret ? 'This string can spend from your wallet' : 'Wallet connection string without a secret';
    result.lines.push('This is a wallet connect link (NWC). An app uses it to ask your wallet to pay invoices or show your balance.');
    if (secret) {
      result.lines.push('The secret inside works like a card number and PIN in one. Anyone who has this full string can ask your wallet to pay, up to whatever limit the wallet set for this connection.');
      result.lines.push('The limits (budget, which actions are allowed) are set inside your wallet, not in this string. Check them there.');
      result.lines.push('In the Primal Web worm, stolen strings like this kept working after the tab was closed, until the owner revoked them in the wallet.');
    } else {
      result.lines.push('Without a secret the app cannot use it. The string may have been cut off, or the secret was removed.');
    }

    pubkeyRows(result, 'Wallet service pubkey', link.path);
    relayRows(result, link.all('relay'));
    var lud16 = link.get('lud16');
    if (lud16) {
      result.rows.push({ label: 'Lightning address (lud16)', value: snippet(lud16, 80) });
      result.lines.push('The Lightning address is a suggestion an app can add to your profile. Payments to you would go there, so check it is yours.');
    }
    if (secret) {
      var shape = isHex64(secret) ? '64 hex characters, as the standard expects' : secret.length + ' characters, which is not the usual 64 hex characters';
      result.rows.push({ label: 'Secret', value: 'Present: ' + shape + '. Hidden on purpose.' });
      if (secrets.length > 1) addFlag(result, false, 'More than one secret', 'The string has ' + secrets.length + ' secret values. That is unusual. All are hidden.', []);
    } else {
      result.rows.push({ label: 'Secret', value: 'Missing' });
    }

    var extras = link.params.filter(function (p) { return ['relay', 'secret', 'lud16'].indexOf(p.key) === -1; });
    extras.forEach(function (p) {
      var label = NWC_EXTRA[p.key] || ('Extra setting "' + snippet(p.key, 30) + '"');
      result.rows.push({ label: label, value: maskValue(p.value) });
    });
    if (extras.some(function (p) { return /budget|amount|method|renewal/.test(p.key); })) {
      result.notes.push('Budget or permission values in the string are only what the app asked for. Your wallet decides the real limits, so check the connection in your wallet.');
    }

    var worm = findWormIndicators(text);
    if (worm.length) addFlag(result, true, 'Matches a known Primal worm indicator', 'Part of this string matches the published indicators for the Primal Web worm.', worm);

    result.notes.push('Never paste this string into a website, a DM or a screenshot. If you think it leaked, revoke this connection inside your wallet. Removing it in the app does not cancel a copied string.');
    result.notes.push('Give each app its own connection with a small budget. This tool does not connect to anything, and nothing you paste leaves this page.');
    return result;
  }

  // Hide anything secret-looking inside an extra value.
  function maskValue(value) {
    var v = String(value);
    if (isHex64(v)) return MASK.hex;
    v = maskSecrets(v).replace(/[0-9a-f]{64}/gi, MASK.hex);
    return snippet(v, 80);
  }

  // ---------------------------------------------------------------------------
  // Event kinds, in plain words. impact: high, caution or info.
  // ---------------------------------------------------------------------------
  var KINDS = {
    0: { name: 'Profile (metadata)', does: 'replaces your whole profile: name, picture, bio, NIP-05 and Lightning address', impact: 'high' },
    1: { name: 'Short text note', does: 'publishes a post from your account', impact: 'info' },
    3: { name: 'Follow list', does: 'replaces your whole follow list with exactly the accounts in this event', impact: 'high' },
    4: { name: 'Encrypted direct message (old NIP-04)', does: 'sends a private message as you', impact: 'caution' },
    5: { name: 'Deletion request', does: 'asks relays to delete the listed events of yours', impact: 'high' },
    6: { name: 'Repost', does: 'reposts a note to your followers', impact: 'info' },
    7: { name: 'Reaction', does: 'reacts to a note (a like or an emoji)', impact: 'info' },
    8: { name: 'Badge award', does: 'awards a badge to someone', impact: 'info' },
    9: { name: 'Chat message', does: 'sends a chat message as you', impact: 'info' },
    13: { name: 'Seal (inside a private message)', does: 'seals a private message so only the receiver can read it', impact: 'caution' },
    14: { name: 'Private direct message', does: 'sends a private message as you', impact: 'caution' },
    16: { name: 'Generic repost', does: 'reposts an event to your followers', impact: 'info' },
    40: { name: 'Channel creation', does: 'creates a public chat channel', impact: 'info' },
    41: { name: 'Channel metadata', does: 'changes a chat channel\u2019s details', impact: 'info' },
    42: { name: 'Channel message', does: 'posts in a public chat channel', impact: 'info' },
    1059: { name: 'Gift wrap', does: 'wraps a private message for delivery', impact: 'caution' },
    1063: { name: 'File metadata', does: 'publishes details about a file', impact: 'info' },
    1111: { name: 'Comment', does: 'posts a comment as you', impact: 'info' },
    1311: { name: 'Live chat message', does: 'posts in a live stream chat', impact: 'info' },
    1337: { name: 'Code snippet', does: 'publishes a code snippet', impact: 'info' },
    1984: { name: 'Report', does: 'reports a user or a post', impact: 'caution' },
    1985: { name: 'Label', does: 'adds a label to something', impact: 'info' },
    9041: { name: 'Zap goal', does: 'publishes a fundraising goal', impact: 'info' },
    9734: { name: 'Zap request', does: 'asks to send a zap (a Lightning tip)', impact: 'caution' },
    9735: { name: 'Zap receipt', does: 'records that a zap was paid', impact: 'info' },
    10000: { name: 'Mute list', does: 'replaces your whole mute list', impact: 'caution' },
    10001: { name: 'Pinned notes', does: 'replaces your pinned notes', impact: 'info' },
    10002: { name: 'Relay list', does: 'replaces the list of relays apps use to find your posts and reach you', impact: 'high' },
    10003: { name: 'Bookmarks', does: 'replaces your bookmarks', impact: 'info' },
    10050: { name: 'Direct message relay list', does: 'replaces where your private messages are delivered', impact: 'high' },
    10063: { name: 'Media server list', does: 'replaces the servers your uploads go to', impact: 'caution' },
    13194: { name: 'Wallet service info', does: 'announces what a wallet service supports', impact: 'info' },
    22242: { name: 'Relay login (AUTH)', does: 'logs in to a relay as you', impact: 'caution' },
    23194: { name: 'Wallet request (NWC)', does: 'sends a command to a connected wallet, such as a payment', impact: 'caution' },
    23195: { name: 'Wallet response (NWC)', does: 'answers a wallet command', impact: 'info' },
    24133: { name: 'Remote signer message (NIP-46)', does: 'carries an encrypted request to or from a remote signer', impact: 'caution' },
    27235: { name: 'Website login (HTTP auth)', does: 'logs you in to a web address as you', impact: 'caution' },
    30000: { name: 'Follow set', does: 'replaces a named list of people', impact: 'info' },
    30008: { name: 'Profile badges', does: 'replaces the badges shown on your profile', impact: 'info' },
    30009: { name: 'Badge definition', does: 'creates or changes a badge', impact: 'info' },
    30023: { name: 'Long-form article', does: 'publishes or replaces an article', impact: 'info' },
    30024: { name: 'Draft article', does: 'saves or replaces an article draft', impact: 'info' },
    30078: { name: 'App data', does: 'saves app-specific data, such as settings, under your key', impact: 'caution' },
    30311: { name: 'Live event', does: 'publishes or replaces a live stream event', impact: 'info' },
    31922: { name: 'Calendar event (date)', does: 'publishes a calendar event', impact: 'info' },
    31923: { name: 'Calendar event (time)', does: 'publishes a calendar event', impact: 'info' },
    31989: { name: 'App recommendation', does: 'recommends an app', impact: 'info' },
    31990: { name: 'App handler', does: 'announces an app that handles certain kinds', impact: 'info' }
  };

  function kindInfo(kind) {
    if (KINDS[kind]) return KINDS[kind];
    var range = '';
    if (kind >= 10000 && kind < 20000) range = 'a replaceable kind, so it would replace your previous event of this kind';
    else if (kind >= 20000 && kind < 30000) range = 'an ephemeral kind, which relays normally do not store';
    else if (kind >= 30000 && kind < 40000) range = 'an addressable kind, so it would replace your previous event with the same "d" tag';
    return { name: 'Unknown kind', does: range ? 'is ' + range : 'is not in our list, so we will not guess what it does', impact: 'caution', unknown: true };
  }

  var TAG_WORDS = {
    p: 'Person (mentions or notifies this account)', e: 'Event it refers to', a: 'Addressable event it refers to', t: 'Hashtag', r: 'Link or relay',
    d: 'Identifier', q: 'Quoted event', k: 'Kind it refers to', u: 'Web address', method: 'HTTP method', relay: 'Relay', relays: 'Relays',
    amount: 'Amount (millisats)', bolt11: 'Lightning invoice', preimage: 'Payment proof', description: 'Description', imeta: 'Media details',
    client: 'App that made it', alt: 'Short description', subject: 'Subject', expiration: 'Expires at', emoji: 'Custom emoji', title: 'Title',
    image: 'Image', summary: 'Summary', published_at: 'Published at', delegation: 'Delegation (another key acting for you)', proxy: 'Copied from another network',
    '-': 'Only the author may publish this', l: 'Label', L: 'Label namespace', h: 'Group'
  };

  // ---------------------------------------------------------------------------
  // Permissions (NIP-46 perms, also used by the signing request explainer)
  // ---------------------------------------------------------------------------
  function explainPerm(perm, result) {
    var parts = perm.split(':');
    var method = parts[0].trim().toLowerCase();
    var param = parts.slice(1).join(':').trim();
    if (method === 'sign_event') {
      if (param === '') {
        addFlag(result, true, 'Can sign any kind of event as you',
          'sign_event with no kind number lets the app sign anything: posts, your profile, your follow list, deletions and logins.', ['sign_event']);
        return 'sign_event: sign ANY kind of event as you';
      }
      var k = parseInt(param, 10);
      var info = kindInfo(k);
      if (info.impact === 'high') {
        addFlag(result, true, 'Can sign a high-impact kind (' + k + ', ' + info.name + ')', 'Signing kind ' + k + ' ' + info.does + '.', ['sign_event:' + k]);
      }
      return 'sign_event:' + snippet(param, 12) + ': sign ' + info.name.toLowerCase() + ' events (kind ' + snippet(param, 12) + ')';
    }
    if (method === 'nip04_decrypt' || method === 'nip44_decrypt') {
      addFlag(result, true, 'Can read your private messages (' + method + ')',
        'Decrypt permission lets the app read messages that were encrypted to you, including any secrets people sent you.', [method]);
      return method + ': read (decrypt) your private messages';
    }
    if (method === 'nip04_encrypt' || method === 'nip44_encrypt') return method + ': write encrypted messages as you';
    var simple = {
      connect: 'connect: start the connection', ping: 'ping: check the signer is online', get_public_key: 'get_public_key: learn your public key (npub)',
      switch_relays: 'switch_relays: move the connection to other relays', logout: 'logout: end the connection'
    };
    if (simple[method]) return simple[method];
    addFlag(result, false, 'Unknown permission', 'Your signer may ignore permissions it does not know. We will not guess what this one does.', [snippet(perm, 40)]);
    return snippet(perm, 40) + ': unknown permission';
  }

  // ---------------------------------------------------------------------------
  // Signing request explainer
  // ---------------------------------------------------------------------------
  function explainSigningRequest(input) {
    var text = String(input || '');
    if (text.trim() === '') return emptyResult();
    var result = newResult();
    var obj;
    try {
      obj = JSON.parse(text.trim());
    } catch (e) {
      result.level = 'error';
      result.title = 'This is not valid JSON';
      result.lines.push('Paste the event or request as JSON, starting with { and ending with }.');
      result.notes.push('Nothing you paste leaves this page.');
      return result;
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      result.level = 'error';
      result.title = 'Not recognised';
      result.lines.push('Paste a signing request for a social event: an event (it has a "kind") or a remote signer request (it has a "method"). We will not guess.');
      return result;
    }

    if (typeof obj.method === 'string') {
      var method = obj.method.toLowerCase();
      var params = Array.isArray(obj.params) ? obj.params : [];
      result.lines.push('This is a remote signer request (NIP-46). An app is asking your signer to do "' + snippet(method, 30) + '".');
      if (method === 'sign_event') {
        var ev = params[0];
        if (typeof ev === 'string') { try { ev = JSON.parse(ev); } catch (e2) { ev = null; } }
        if (!ev || typeof ev !== 'object' || typeof ev.kind !== 'number') {
          result.level = 'error';
          result.title = 'sign_event request without a readable event';
          result.lines.push('The first parameter should be the event to sign. We could not read it.');
          return result;
        }
        explainEvent(ev, result, text);
        return result;
      }
      if (method === 'connect') {
        pubkeyRows(result, 'Remote signer pubkey', typeof params[0] === 'string' ? params[0] : '');
        if (params[1]) result.rows.push({ label: 'Secret', value: 'Present (' + String(params[1]).length + ' characters). Hidden on purpose.' });
        if (typeof params[2] === 'string' && params[2]) {
          params[2].split(',').filter(Boolean).forEach(function (p, i) { result.rows.push({ label: 'Permission ' + (i + 1), value: explainPerm(p, result) }); });
        }
      } else if (/^nip(04|44)_(encrypt|decrypt)$/.test(method)) {
        explainPerm(method, result);
        pubkeyRows(result, 'Other person\u2019s pubkey', typeof params[0] === 'string' ? params[0] : '');
        result.lines.push(/decrypt/.test(method) ? 'Approving lets the app read one encrypted message. If you did not just open a private message in this app, say no.' : 'Approving writes one encrypted message as you.');
      } else {
        result.rows.push({ label: 'Request', value: explainPerm(method, result) });
      }
      var keysInReq = locateKeys(text).filter(function (k) { return k.strength === 'strong'; });
      if (keysInReq.length) addFlag(result, true, 'Contains a private key', 'This request has what looks like a private key in it.', keysInReq.map(function (k) { return k.masked; }));
      result.level = levelFromFlags(result.flags) === 'info' ? 'caution' : levelFromFlags(result.flags);
      result.title = 'Remote signer request: ' + snippet(method, 30);
      result.notes.push('Approve only what you just asked the app to do. This tool never says a request is fine to approve; it explains it.');
      return result;
    }

    if (typeof obj.kind === 'number') {
      explainEvent(obj, result, text);
      return result;
    }

    result.level = 'error';
    result.title = 'Not recognised';
    result.lines.push('Paste a signing request for a social event: an event (it has a "kind") or a remote signer request (it has a "method"). We will not guess.');
    result.notes.push('Nothing you paste leaves this page.');
    return result;
  }

  function tagValue(tags, name) {
    var t = tags.filter(function (x) { return Array.isArray(x) && x[0] === name; });
    return t.length ? t[0] : null;
  }

  function explainEvent(ev, result, rawText) {
    var kind = ev.kind;
    var info = kindInfo(kind);
    var tags = Array.isArray(ev.tags) ? ev.tags.filter(Array.isArray) : [];
    var content = typeof ev.content === 'string' ? ev.content : '';

    result.title = 'Kind ' + kind + ': ' + info.name;
    result.lines.push('Signing this ' + info.does + '.');
    if (info.impact === 'high') {
      addFlag(result, true, 'High-impact kind',
        'Kind ' + kind + ' ' + info.does + '. A bad version of it can wipe or take over part of your account, and many apps apply it straight away.', ['kind ' + kind]);
    }
    if (info.unknown) {
      addFlag(result, false, 'Unknown kind', 'We do not know kind ' + kind + '. Your signer should show what it is; if it cannot, think twice.', ['kind ' + kind]);
    }

    if (typeof ev.pubkey === 'string' && ev.pubkey) {
      pubkeyRows(result, 'Signing as', ev.pubkey);
      result.notes.push('Make sure the "Signing as" key is the account you expect.');
    }
    if (typeof ev.sig === 'string' && ev.sig) result.lines.push('This event already has a signature, so it has been signed before. An app that asks you to sign it again is unusual.');

    // Kind-specific detail
    if (kind === 0) {
      var meta = null;
      try { meta = JSON.parse(content); } catch (e) { meta = null; }
      if (!meta || typeof meta !== 'object') {
        addFlag(result, true, 'Profile content is empty or unreadable', 'Signing this could wipe your profile.', []);
      } else {
        ['name', 'display_name', 'about', 'picture', 'banner', 'website', 'nip05', 'lud16', 'lud06'].forEach(function (field) {
          if (typeof meta[field] === 'string') result.rows.push({ label: 'Profile ' + field, value: snippet(meta[field], 80) });
        });
        if (meta.lud16 || meta.lud06) {
          addFlag(result, false, 'Sets where your zaps go',
            'Zaps sent to you would go to this Lightning address. Check it is yours. Changing it is an easy way to quietly redirect tips.', [snippet(String(meta.lud16 || meta.lud06), 60)]);
        }
        if (!Object.keys(meta).length) addFlag(result, true, 'Empty profile', 'Signing this would wipe your profile.', []);
      }
    }
    if (kind === 3) {
      var follows = tags.filter(function (t) { return t[0] === 'p'; }).length;
      result.rows.push({ label: 'Accounts in the new follow list', value: String(follows) });
      result.lines.push('After signing, you would follow exactly ' + (follows === 1 ? 'this 1 account' : 'these ' + follows + ' accounts') + '. Anyone you follow now who is not in this list would be unfollowed.');
      if (follows < 5) {
        addFlag(result, true, 'Could wipe your follow list', 'This list has only ' + follows + ' account' + (follows === 1 ? '' : 's') + '. If you follow more people now, signing it would remove them.', [follows + ' follows']);
      }
    }
    if (kind === 5) {
      var targets = tags.filter(function (t) { return t[0] === 'e' || t[0] === 'a'; });
      result.rows.push({ label: 'Events it asks to delete', value: String(targets.length) });
      if (content) result.rows.push({ label: 'Reason given', value: snippet(content, 80) });
    }
    if (kind === 10002 || kind === 10050) {
      tags.filter(function (t) { return t[0] === 'r' || t[0] === 'relay'; }).forEach(function (t, i) {
        result.rows.push({ label: 'Relay ' + (i + 1), value: snippet(String(t[1] || ''), 80) + (t[2] ? ' (' + snippet(String(t[2]), 10) + ' only)' : '') });
      });
      result.lines.push('A wrong relay list can hide your posts, or send them and your messages to relays chosen by someone else.');
    }
    if (kind === 22242) {
      var relay = tagValue(tags, 'relay');
      if (relay) result.rows.push({ label: 'Relay you would log in to', value: snippet(String(relay[1] || ''), 80) });
    }
    if (kind === 27235) {
      var u = tagValue(tags, 'u');
      var meth = tagValue(tags, 'method');
      if (u) result.rows.push({ label: 'Web address you would log in to', value: snippet(String(u[1] || ''), 90) });
      if (meth) result.rows.push({ label: 'HTTP method', value: snippet(String(meth[1] || ''), 10) });
      result.lines.push('Only sign this for a site you are using right now. Check the web address carefully.');
    }
    if (kind === 9734) {
      var amount = tagValue(tags, 'amount');
      if (amount) result.rows.push({ label: 'Zap amount', value: snippet(String(amount[1] || ''), 20) + ' millisats' });
    }

    // Tag summary
    if (tags.length) {
      var counts = {};
      var order = [];
      tags.forEach(function (t) {
        var name = String(t[0]);
        if (!counts[name]) { counts[name] = 0; order.push(name); }
        counts[name]++;
      });
      order.slice(0, 12).forEach(function (name) {
        result.rows.push({ label: 'Tag "' + snippet(name, 20) + '"', value: (TAG_WORDS[name] || 'Not a tag we explain') + ' ×' + counts[name] });
      });
      if (counts.delegation) addFlag(result, false, 'Delegation tag', 'A delegation tag says another key may act for you (NIP-26). Make sure you set that up yourself.', ['delegation']);
    } else {
      result.rows.push({ label: 'Tags', value: 'None' });
    }

    if (content && kind !== 0) result.rows.push({ label: 'Content', value: snippet(content, 160) });

    // Red flags in the content
    if (content) {
      var inspected = inspectNote(content);
      inspected.flags.forEach(function (f) {
        if (f.title === 'Contains a private key') return;
        addFlag(result, f.strong, 'In the content: ' + f.title, f.why, f.evidence);
      });
    }
    var keys = locateKeys(rawText).filter(function (k) { return k.strength === 'strong'; });
    if (keys.length) {
      addFlag(result, true, 'Would publish a private key',
        'This event has what looks like a private key inside it. Signing and publishing it would give the key to everyone.', keys.map(function (k) { return k.masked + ' at line ' + k.line + ', column ' + k.column; }));
    }
    if (/[a-z+]*walletconnect:/i.test(rawText)) {
      addFlag(result, true, 'Contains a wallet connection string', 'Publishing a wallet connection string lets anyone spend from that wallet connection.', ['a walletconnect link']);
    }

    if (typeof ev.created_at === 'number') {
      var now = Date.now() / 1000;
      if (ev.created_at > now + 86400) addFlag(result, false, 'Dated in the future', 'The date is more than a day ahead. Some apps use this to keep an event on top.', [new Date(ev.created_at * 1000).toISOString().slice(0, 10)]);
      if (ev.created_at < 1577836800) addFlag(result, false, 'Dated very early', 'The date is before 2020, older than most social apps of this kind. It may be meant to look old.', [new Date(ev.created_at * 1000).toISOString().slice(0, 10)]);
    }

    result.level = levelFromFlags(result.flags);
    if (result.level === 'info' && info.impact === 'caution') result.level = 'caution';
    result.notes.push('Approve only what you just asked the app to do. Use a signer that asks every time, rather than "always allow". This tool explains; it never says a request is fine to approve.');
    result.notes.push('Nothing you paste leaves this page.');
  }

  // ---------------------------------------------------------------------------
  // Remote signer link explainer (NIP-46)
  // ---------------------------------------------------------------------------
  function explainSignerLink(input) {
    var text = String(input || '');
    if (text.trim() === '') return emptyResult();
    var link = parseLink(text, 'signer');
    var result = newResult();
    if (!link) {
      result.level = 'error';
      result.title = 'No remote signer or app login link found';
      result.lines.push('Paste a remote signer link from your signer, or an app login link made by an app.');
      result.notes.push('Nothing you paste leaves this page.');
      return result;
    }
    var isBunker = link.scheme === 'bunker';
    var secret = link.get('secret');

    if (isBunker) {
      result.title = 'bunker:// link from a remote signer';
      result.lines.push('Your signer made this link so an app can ask it for signatures. You paste it into the app you want to log in to.');
      result.lines.push('Your private key stays in the signer. The app can still ask the signer to sign things as you, so check what your signer allows.');
      pubkeyRows(result, 'Remote signer pubkey', link.path);
    } else {
      result.title = 'Remote signer link from an app';
      result.lines.push('An app made this link and wants your signer to connect to it. You paste or scan it in your signer.');
      result.lines.push('Below is what the app says about itself and what it asks to be allowed to do.');
      pubkeyRows(result, 'App (client) pubkey', link.path);
    }
    relayRows(result, link.all('relay'));

    if (secret) {
      result.rows.push({ label: 'Secret', value: 'Present (' + secret.length + ' characters). Hidden on purpose.' });
      if (isBunker) {
        addFlag(result, false, 'Contains a connection secret',
          'This secret works like a one-time password: whoever uses the link first can connect to your signer as an app. Paste it only into the one app you mean to log in to, and never post it.', ['secret: •••']);
      }
    } else if (!isBunker) {
      addFlag(result, false, 'No secret', 'A remote signer link made by an app should include a secret so the app can check the reply really came from your signer.', []);
    }

    var perms = link.all('perms').join(',').split(',').map(function (p) { return p.trim(); }).filter(Boolean);
    if (perms.length) {
      perms.forEach(function (p, i) { result.rows.push({ label: 'Permission ' + (i + 1), value: explainPerm(p, result) }); });
    } else if (!isBunker) {
      addFlag(result, false, 'No permissions listed',
        'The link does not say what the app wants to do. What it can do then depends on your signer\u2019s settings. Choose "ask every time" if you can.', []);
    }

    ['name', 'url', 'image'].forEach(function (field) {
      var v = link.get(field);
      if (v !== null) result.rows.push({ label: 'App ' + field + ' (self-described)', value: snippet(v, 80) });
    });
    var url = link.get('url');
    if (url && !/^https:\/\//i.test(url)) addFlag(result, false, 'App web address is not https', 'The app\u2019s web address does not start with https://. Anyone can type any name and address into a link like this.', [snippet(url, 60)]);
    if (link.get('name') || url) result.notes.push('The name, web address and image are typed in by whoever made the link. They prove nothing about who the app really is. We do not load the image.');

    var worm = findWormIndicators(text);
    if (worm.length) addFlag(result, true, 'Matches a known Primal worm indicator', 'Part of this link matches the published indicators for the Primal Web worm.', worm);

    result.level = levelFromFlags(result.flags);
    if (result.level === 'info') result.level = 'caution';
    result.notes.push('Approve each signing request yourself, and review which apps you already trusted in your signer.');
    result.notes.push('Nothing you paste leaves this page.');
    return result;
  }

  var api = {
    bech32Decode: bech32Decode,
    bech32Encode: bech32Encode,
    npubFromHex: npubFromHex,
    hexToBytes: hexToBytes,
    bytesToHex: bytesToHex,
    findKeys: findKeys,
    locateKeys: locateKeys,
    inspectNote: inspectNote,
    explainNwc: explainNwc,
    explainSigningRequest: explainSigningRequest,
    explainSignerLink: explainSignerLink,
    kindInfo: kindInfo,
    KINDS: KINDS,
    WORM_PAYLOAD_HASHES: WORM_PAYLOAD_HASHES,
    WORM_PUBKEYS: WORM_PUBKEYS,
    MASK: MASK
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmPasteChecks = api;
})();
