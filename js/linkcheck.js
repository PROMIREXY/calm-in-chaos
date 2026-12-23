/*
 * linkcheck.js
 * ------------
 * The brain of the Link checker.
 * You paste a link (from WhatsApp, SMS, email or anywhere else) and it looks at
 * the text of the link itself, WITHOUT opening it. It points out common tricks:
 * lookalike spellings, brand names on the wrong site, an "@" that hides the
 * real site, lookalike characters, shorteners, raw IP addresses and links that
 * try to run code.
 *
 *   checkLink(text) -> { level, host, flags: [...], parts: [...], advice, note }
 *
 * It never contacts the internet and never checks live lists of scam sites,
 * so a result with no flags does NOT prove a link is safe.
 *
 * No page code in here, so it runs in the browser and in Node for tests.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Lists
  // ---------------------------------------------------------------------------

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'rb.gy', 'is.gd', 'ow.ly', 'shorturl.at',
    't.ly', 'goo.gl', 'tiny.cc', 'rebrand.ly', 'buff.ly', 'lnkd.in', 's.id', 'v.gd', 'bit.do', 'short.io',
    'bl.ink', 'qr.ae', 'trib.al', 'soo.gd', 'clck.ru', 'shorte.st', 'adf.ly', 'wa.link'];

  // Cheap or throwaway endings that scam sites love. Not proof, just a nudge.
  var RISKY_TLDS = ['xyz', 'top', 'click', 'site', 'live', 'icu', 'tk', 'ml', 'ga', 'cf', 'gq', 'link',
    'support', 'claims', 'rest', 'cfd', 'sbs', 'buzz', 'work', 'monster', 'lol', 'cyou', 'quest', 'bond'];

  // Endings made of two parts, so "paypal.co.uk" is read as paypal + co.uk.
  var TWO_PART_SUFFIXES = ['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.ng', 'org.ng', 'gov.ng', 'edu.ng',
    'com.au', 'net.au', 'org.au', 'co.za', 'org.za', 'co.in', 'co.ke', 'com.gh', 'com.br', 'com.mx',
    'co.jp', 'com.tr', 'com.cn', 'com.sg', 'co.nz', 'com.pk', 'com.eg', 'co.il'];

  // Well known names scammers copy. "official" lists the real domains of each.
  var BRANDS = [
    { name: 'paypal', official: ['paypal.com', 'paypal.me'] },
    { name: 'amazon', official: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.ca', 'amazon.in', 'amazon.co.jp', 'amzn.to', 'amzn.com'] },
    { name: 'google', official: ['google.com', 'google.co.uk', 'google.com.ng', 'goo.gl', 'gmail.com', 'youtube.com', 'youtu.be'] },
    { name: 'gmail', official: ['gmail.com', 'google.com'] },
    { name: 'youtube', official: ['youtube.com', 'youtu.be', 'google.com'] },
    { name: 'microsoft', official: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'office365.com', 'sharepoint.com', 'onedrive.com', 'msn.com', 'azure.com', 'windows.com', 'skype.com', 'xbox.com'] },
    { name: 'outlook', official: ['outlook.com', 'live.com', 'microsoft.com', 'office.com', 'office365.com', 'microsoftonline.com'] },
    { name: 'office365', official: ['office.com', 'office365.com', 'microsoft.com', 'microsoftonline.com', 'sharepoint.com'] },
    { name: 'onedrive', official: ['onedrive.com', 'live.com', 'microsoft.com', '1drv.ms', 'sharepoint.com'] },
    { name: 'apple', official: ['apple.com', 'icloud.com', 'me.com', 'apple.co'] },
    { name: 'icloud', official: ['icloud.com', 'apple.com', 'me.com'] },
    { name: 'whatsapp', official: ['whatsapp.com', 'wa.me', 'whatsapp.net'] },
    { name: 'telegram', official: ['telegram.org', 't.me', 'telegram.me'] },
    { name: 'facebook', official: ['facebook.com', 'fb.com', 'fb.me', 'messenger.com'] },
    { name: 'instagram', official: ['instagram.com', 'instagr.am'] },
    { name: 'twitter', official: ['twitter.com', 'x.com', 't.co'] },
    { name: 'tiktok', official: ['tiktok.com'] },
    { name: 'linkedin', official: ['linkedin.com', 'lnkd.in'] },
    { name: 'netflix', official: ['netflix.com'] },
    { name: 'spotify', official: ['spotify.com'] },
    { name: 'dhl', official: ['dhl.com', 'dhl.de', 'dhl.co.uk'] },
    { name: 'fedex', official: ['fedex.com'] },
    { name: 'ups', official: ['ups.com'] },
    { name: 'usps', official: ['usps.com'] },
    { name: 'dhlexpress', official: ['dhl.com'] },
    { name: 'royalmail', official: ['royalmail.com'] },
    { name: 'dpd', official: ['dpd.com', 'dpd.co.uk', 'dpdgroup.com'] },
    { name: 'dhlparcel', official: ['dhl.com'] },
    { name: 'nipost', official: ['nipost.gov.ng'] },
    { name: 'chase', official: ['chase.com'] },
    { name: 'wellsfargo', official: ['wellsfargo.com'] },
    { name: 'bankofamerica', official: ['bankofamerica.com'] },
    { name: 'hsbc', official: ['hsbc.com', 'hsbc.co.uk'] },
    { name: 'barclays', official: ['barclays.co.uk', 'barclays.com'] },
    { name: 'citibank', official: ['citibank.com', 'citi.com'] },
    { name: 'revolut', official: ['revolut.com'] },
    { name: 'wise', official: ['wise.com'] },
    { name: 'gtbank', official: ['gtbank.com', 'gtcoplc.com', 'gtb.bank'] },
    { name: 'accessbank', official: ['accessbankplc.com'] },
    { name: 'zenithbank', official: ['zenithbank.com'] },
    { name: 'firstbank', official: ['firstbanknigeria.com'] },
    { name: 'opay', official: ['opayweb.com', 'opay.ng'] },
    { name: 'palmpay', official: ['palmpay.com'] },
    { name: 'kuda', official: ['kuda.com'] },
    { name: 'moniepoint', official: ['moniepoint.com'] },
    { name: 'binance', official: ['binance.com', 'binance.us'] },
    { name: 'coinbase', official: ['coinbase.com'] },
    { name: 'kraken', official: ['kraken.com'] },
    { name: 'bybit', official: ['bybit.com'] },
    { name: 'metamask', official: ['metamask.io'] },
    { name: 'uniswap', official: ['uniswap.org'] },
    { name: 'opensea', official: ['opensea.io'] },
    { name: 'ledger', official: ['ledger.com'] },
    { name: 'trezor', official: ['trezor.io'] },
    { name: 'phantom', official: ['phantom.app'] },
    { name: 'trustwallet', official: ['trustwallet.com'] },
    { name: 'etherscan', official: ['etherscan.io'] },
    { name: 'steam', official: ['steampowered.com', 'steamcommunity.com'] },
    { name: 'ebay', official: ['ebay.com', 'ebay.co.uk'] },
    { name: 'alibaba', official: ['alibaba.com'] },
    { name: 'aliexpress', official: ['aliexpress.com'] },
    { name: 'walmart', official: ['walmart.com'] },
    { name: 'dropbox', official: ['dropbox.com', 'dropboxusercontent.com'] },
    { name: 'docusign', official: ['docusign.com', 'docusign.net'] },
    { name: 'zoom', official: ['zoom.us', 'zoom.com'] },
    { name: 'roblox', official: ['roblox.com'] },
    { name: 'steamcommunity', official: ['steamcommunity.com', 'steampowered.com'] }
  ];

  // Login words that make an unencrypted (http) link more worrying.
  var LOGIN_WORDS = /\b(?:log[\s-]?in|sign[\s-]?in|signin|login|verify|verification|account|password|secure|auth|wallet|bank|confirm|update|recover|unlock)\b/i;

  // ---------------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------------
  function unique(list) {
    return list.filter(function (item, index) { return list.indexOf(item) === index; });
  }

  function isOfficial(host, officialDomain) {
    return host === officialDomain || host.slice(-(officialDomain.length + 1)) === '.' + officialDomain;
  }

  function isOfficialForAnyBrand(host) {
    return BRANDS.some(function (brand) {
      return brand.official.some(function (domain) { return isOfficial(host, domain); });
    });
  }

  // Levenshtein distance: how many single letter edits turn a into b.
  function editDistance(a, b) {
    var prev = [];
    var i, j;
    for (j = 0; j <= b.length; j++) prev[j] = j;
    for (i = 1; i <= a.length; i++) {
      var cur = [i];
      for (j = 1; j <= b.length; j++) {
        var cost = a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      }
      prev = cur;
    }
    return prev[b.length];
  }

  // Undo the common letter swaps scammers use: 0 for o, 1 for l or i, rn for m...
  function unswap(label) {
    return label
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w')
      .replace(/0/g, 'o')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/8/g, 'b')
      .replace(/1/g, 'l')
      .replace(/\$/g, 's')
      .replace(/@/g, 'a');
  }

  // ---------------------------------------------------------------------------
  // Lookalike characters (homoglyphs), punycode and invisible characters
  // ---------------------------------------------------------------------------

  // Characters that are not drawn at all, or only as a tiny mark.
  var INVISIBLE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g;

  // Letters from other alphabets (and a few symbols) that look like Latin letters.
  var HOMOGLYPHS = {
    // Cyrillic
    '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
    '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u04BB': 'h', '\u0501': 'd', '\u051B': 'q', '\u051D': 'w',
    '\u0432': 'b', '\u043D': 'h', '\u043C': 'm', '\u0442': 't', '\u043A': 'k', '\u0433': 'r', '\u0454': 'e',
    '\u0410': 'a', '\u0412': 'b', '\u0415': 'e', '\u041A': 'k', '\u041C': 'm', '\u041D': 'h', '\u041E': 'o',
    '\u0420': 'p', '\u0421': 'c', '\u0422': 't', '\u0425': 'x', '\u0406': 'i', '\u0408': 'j', '\u0405': 's',
    // Greek
    '\u03B1': 'a', '\u03BF': 'o', '\u03BD': 'v', '\u03C1': 'p', '\u03B9': 'i', '\u03BA': 'k', '\u03C4': 't',
    '\u03C5': 'u', '\u03C7': 'x', '\u03B3': 'y', '\u0391': 'a', '\u0392': 'b', '\u0395': 'e', '\u0396': 'z',
    '\u0397': 'h', '\u0399': 'i', '\u039A': 'k', '\u039C': 'm', '\u039D': 'n', '\u039F': 'o', '\u03A1': 'p',
    '\u03A4': 't', '\u03A5': 'y', '\u03A7': 'x',
    // Latin lookalikes and symbols
    '\u0131': 'i', '\u0142': 'l', '\u00F8': 'o', '\u0251': 'a', '\u0261': 'g', '\u1D00': 'a',
    '\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\uFF0D': '-', '\u2024': '.', '\uFF0E': '.', '\u3002': '.',
    '\uFF10': '0', '\uFF11': '1'
  };

  function codePointLabel(ch) {
    var cp = ch.codePointAt(0);
    var hex = cp.toString(16).toUpperCase();
    while (hex.length < 4) hex = '0' + hex;
    return 'U+' + hex;
  }

  // Turn a punycode label ("xn--pypal-4ve") back into text. Returns null if it is not valid.
  function punycodeDecode(input) {
    var base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128;
    var output = [];
    var inputLength = input.length;
    var n = initialN, i = 0, bias = initialBias;
    var basic = input.lastIndexOf('-');
    if (basic < 0) basic = 0;
    for (var j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 0x80) return null;
      output.push(input.charCodeAt(j));
    }
    var index = basic > 0 ? basic + 1 : 0;
    function adapt(delta, numPoints, firstTime) {
      delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      var k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
      return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
    }
    function digit(cp) {
      if (cp - 48 < 10) return cp - 22;
      if (cp - 65 < 26) return cp - 65;
      if (cp - 97 < 26) return cp - 97;
      return base;
    }
    while (index < inputLength) {
      var oldi = i;
      var w = 1;
      for (var k = base; ; k += base) {
        if (index >= inputLength) return null;
        var d = digit(input.charCodeAt(index++));
        if (d >= base) return null;
        i += d * w;
        var t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias);
        if (d < t) break;
        w *= base - t;
      }
      var out = output.length + 1;
      bias = adapt(i - oldi, out, oldi === 0);
      n += Math.floor(i / out);
      i %= out;
      output.splice(i++, 0, n);
    }
    try {
      return String.fromCodePoint.apply(String, output);
    } catch (e) {
      return null;
    }
  }

  // Decode every punycode label in a host, so "xn--..." can be inspected as letters.
  function decodeHostPunycode(host) {
    return host.split('.').map(function (label) {
      if (label.slice(0, 4) === 'xn--') {
        var decoded = punycodeDecode(label.slice(4));
        return decoded === null ? label : decoded;
      }
      return label;
    }).join('.');
  }

  // Replace lookalike characters with the Latin letters they imitate.
  function foldHomoglyphs(text) {
    var out = '';
    for (var ch of text) {
      out += Object.prototype.hasOwnProperty.call(HOMOGLYPHS, ch) ? HOMOGLYPHS[ch] : ch;
    }
    // Full-width Latin letters and digits (U+FF21..U+FF5A) map onto plain ASCII.
    out = out.replace(/[\uFF21-\uFF3A\uFF41-\uFF5A]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 0xFEE0); });
    return out;
  }

  // ---------------------------------------------------------------------------
  // Pulling the link out of whatever was pasted
  // ---------------------------------------------------------------------------

  // People often paste a whole message. Find the first thing that looks like a link.
  function pickLink(text) {
    var patterns = [
      /\b(?:javascript|vbscript|data|file|intent|blob)\s*:[^\s<>"']*/i,
      /\b[a-z][a-z0-9+.\-]*:\/\/[^\s<>"']+/i,
      /\bwww\.[^\s<>"']+/i,
      /\[[0-9a-f:.]+\](?::\d+)?(?:\/[^\s<>"']*)?/i,
      /(?:[^\s<>"'\/@]+@)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s<>"']*)?/,
      /(?:[^\s<>"'\/]+@)?[^\s<>"'\/@]+\.[^\s<>"'\/@]+(?:\/[^\s<>"']*)?/
    ];
    for (var p = 0; p < patterns.length; p++) {
      var m = patterns[p].exec(text);
      if (m) return m[0];
    }
    return text.trim();
  }

  function stripEdges(link) {
    var s = link.trim();
    // Drop wrapping brackets, quotes and angle brackets, and sentence punctuation at the end.
    s = s.replace(/^[<("'\[\u201C\u2018]+/, '');
    s = s.replace(/[>)"'\]\u201D\u2019.,;!?]+$/, function (tail, offset, str) {
      // Keep a closing "]" that belongs to an IPv6 address.
      if (str.charAt(0) === '[' && tail === ']') return tail;
      return '';
    });
    return s;
  }

  function isIPv4(host) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
    return host.split('.').every(function (part) { return Number(part) <= 255; });
  }

  // Numbers such as 0x7f000001 or 2130706433 are IP addresses written in disguise.
  function isDisguisedIPv4(host) {
    return /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host) || /^0\d+(\.0?\d+){1,3}$/.test(host);
  }

  // Split "example.co.uk" into { name: 'example', suffix: 'co.uk' }.
  function splitDomain(host) {
    var labels = host.split('.');
    var suffixLength = 1;
    if (labels.length >= 3 && TWO_PART_SUFFIXES.indexOf(labels.slice(-2).join('.')) !== -1) suffixLength = 2;
    if (labels.length <= suffixLength) return { name: labels[0] || '', suffix: labels.slice(1).join('.'), subdomains: [] };
    var nameIndex = labels.length - suffixLength - 1;
    return {
      name: labels[nameIndex],
      suffix: labels.slice(nameIndex + 1).join('.'),
      subdomains: labels.slice(0, nameIndex)
    };
  }

  // ---------------------------------------------------------------------------
  // Brand matching
  // ---------------------------------------------------------------------------

  // Does "piece" look like the brand name, either exactly after undoing letter
  // swaps, or with one or two small typos?
  function resemblesBrand(piece, brand) {
    if (!piece) return null;
    if (piece === brand) return 'same';
    var swapped = [unswap(piece), unswap(piece).replace(/l/g, 'i'), piece.replace(/1/g, 'i')];
    for (var s = 0; s < swapped.length; s++) {
      if (swapped[s] === brand && piece !== brand) return 'swap';
    }
    if (brand.length >= 5) {
      var limit = brand.length >= 8 ? 2 : 1;
      var candidates = unique([piece].concat(swapped));
      for (var c = 0; c < candidates.length; c++) {
        var cand = candidates[c];
        if (Math.abs(cand.length - brand.length) > limit) continue;
        var dist = editDistance(cand, brand);
        if (dist > 0 && dist <= limit) return 'typo';
        // Missing or extra letters that are swaps of the real letters, e.g. "paypai"
      }
    }
    return null;
  }

  // Look for a brand inside one label, such as "paypal-secure" or "securepaypal".
  function brandInsideLabel(label, brand) {
    var parts = label.split(/[-_]/).filter(Boolean);
    for (var i = 0; i < parts.length; i++) {
      var r = resemblesBrand(parts[i], brand);
      if (r) return r;
    }
    var folded = unswap(label.replace(/[-_]/g, ''));
    if (folded.indexOf(brand) !== -1) return folded === label.replace(/[-_]/g, '') ? 'same' : 'swap';
    if (brand.length >= 6 && label.replace(/[-_]/g, '').indexOf(brand) === -1) {
      // Sliding window: a typo of the brand hiding inside a longer word.
      var plain = label.replace(/[-_]/g, '');
      for (var len = brand.length - 1; len <= brand.length + 1; len++) {
        for (var start = 0; start + len <= plain.length; start++) {
          var window = plain.slice(start, start + len);
          if (resemblesBrand(window, brand) === 'typo' && editDistance(unswap(window), brand) <= 1) return 'typo';
        }
      }
    }
    return null;
  }

  // ---------------------------------------------------------------------------
  // Main check
  // ---------------------------------------------------------------------------

  var NOTE = 'A clean result does NOT prove a link is safe. This checker only reads the text of the link in your browser. It never opens the link and never checks live lists of known scam sites, so a brand new scam site can look clean here. When in doubt, do not tap it: open the official app or type the official address yourself.';

  var ADVICE = {
    High: 'Do not open this link. It shows signs scammers use to fake a real site. If you need that service, open its official app or type its address yourself.',
    Medium: 'Be careful with this link. Some things about it are unusual. Check where it really goes before you open it, and never enter a password, code or card details after following it.',
    Low: 'No warning signs were found in the text of this link, but that does not prove it is safe. Only open links you were expecting, from people or companies you can confirm.',
    invalid: 'This does not look like a web link. Paste the full link, for example https://example.com/page.'
  };

  function flag(id, title, why, weight, evidence) {
    return { id: id, title: title, why: why, weight: weight, evidence: unique(evidence || []) };
  }

  function levelFromScore(score) {
    if (score >= 5) return 'High';
    if (score >= 2) return 'Medium';
    return 'Low';
  }

  function checkLink(input) {
    var raw = String(input === undefined || input === null ? '' : input);
    if (raw.trim() === '') {
      return { empty: true, level: 'Low', score: 0, host: '', flags: [], parts: [], advice: '', note: NOTE, link: '' };
    }

    var flags = [];
    var score = 0;
    function add(f) { flags.push(f); score += f.weight; }

    // 1) Invisible characters, checked on the original text.
    var invisibleHits = raw.match(INVISIBLE) || [];

    // Remove invisible characters before reading the link, so they cannot hide its parts.
    var picked = stripEdges(pickLink(raw.replace(INVISIBLE, '')));
    var link = picked;

    // 2) Links that try to run code or load hidden content.
    var schemeMatch = /^([a-z][a-z0-9+.\-]*)\s*:/i.exec(link.replace(INVISIBLE, ''));
    var scheme = schemeMatch ? schemeMatch[1].toLowerCase().replace(/\s+/g, '') : '';
    if (scheme === 'javascript' || scheme === 'vbscript') {
      add(flag('code-link', 'This link tries to run code', 'A ' + scheme + ': link is not a web page. It runs code in the page you are on, which can steal what you type or change what you see. A normal link always starts with https://.', 8, [scheme + ':']));
      return finish();
    }
    if (scheme === 'data') {
      add(flag('code-link', 'This link carries a hidden page inside it', 'A data: link is not a website address. It holds a whole page inside the link itself, often a fake login form. Nothing tells you who made it.', 8, ['data:']));
      return finish();
    }
    if (scheme && ['http', 'https', 'ftp'].indexOf(scheme) === -1 && link.indexOf('://') !== -1) {
      add(flag('odd-scheme', 'This link uses an unusual type of address', 'It starts with "' + scheme + '://", not https://. Links that open apps in unusual ways can be used to trick you.', 3, [scheme + '://']));
    }

    // 3) Split the link into its parts.
    var rest = link.replace(INVISIBLE, '');
    if (/^[a-z][a-z0-9+.\-]*:\/\//i.test(rest)) rest = rest.replace(/^[a-z][a-z0-9+.\-]*:\/\//i, '');
    else if (/^\/\//.test(rest)) rest = rest.slice(2);

    var cut = rest.search(/[\/?#]/);
    var authority = cut === -1 ? rest : rest.slice(0, cut);
    var tail = cut === -1 ? '' : rest.slice(cut);

    var userinfo = '';
    var at = authority.lastIndexOf('@');
    if (at !== -1) {
      userinfo = authority.slice(0, at);
      authority = authority.slice(at + 1);
    }

    var host = authority;
    var port = '';
    if (host.charAt(0) === '[') {
      var close = host.indexOf(']');
      if (close !== -1) {
        var after = host.slice(close + 1);
        if (after.charAt(0) === ':') port = after.slice(1);
        host = host.slice(0, close + 1);
      }
    } else {
      var colon = host.lastIndexOf(':');
      if (colon !== -1) { port = host.slice(colon + 1); host = host.slice(0, colon); }
    }

    var hostLower = host.toLowerCase().replace(/\.$/, '');
    if (!hostLower) {
      if (invisibleHits.length) { hostLower = ''; add(flag('invisible', 'Hidden invisible characters', 'This link contains characters you cannot see. They can be used to disguise the real address or to sneak past filters.', 4, unique(invisibleHits.map(function (ch) { return 'invisible character ' + codePointLabel(ch); })))); return finish(); }
      return { empty: false, level: 'invalid', score: 0, host: '', flags: [], parts: [], advice: ADVICE.invalid, note: NOTE, link: link };
    }
    var looksLikeHost = hostLower.indexOf('.') !== -1 || hostLower.charAt(0) === '[' || hostLower === 'localhost';
    if (!looksLikeHost && !isDisguisedIPv4(hostLower)) {
      if (invisibleHits.length) { add(flag('invisible', 'Hidden invisible characters', 'This link contains characters you cannot see. They can be used to disguise the real address or to sneak past filters.', 4, unique(invisibleHits.map(function (ch) { return 'invisible character ' + codePointLabel(ch); })))); return finish(); }
      return { empty: false, level: 'invalid', score: 0, host: hostLower, flags: [], parts: [], advice: ADVICE.invalid, note: NOTE, link: link };
    }

    var decodedHost = decodeHostPunycode(hostLower);
    var foldedHost = foldHomoglyphs(decodedHost).toLowerCase();
    var isIp = isIPv4(hostLower) || (hostLower.charAt(0) === '[' && hostLower.indexOf(':') !== -1);

    // --- Invisible characters ------------------------------------------------
    if (invisibleHits.length) {
      add(flag('invisible', 'Hidden invisible characters', 'This link contains characters you cannot see. They can be used to disguise the real address or to sneak past filters.', 4,
        unique(invisibleHits.map(function (ch) { return 'invisible character ' + codePointLabel(ch); }))));
    }

    // --- Lookalike characters and punycode ------------------------------------
    // A site written fully in its own language (for example a Russian or German
    // name) is normal. It becomes a warning when Latin letters are mixed with
    // letters from another alphabet, when a Latin-looking letter comes from
    // another alphabet, or when the "latin" text it imitates is a known brand.
    var oddChars = [];
    for (var ch of decodedHost) {
      if (ch.charCodeAt(0) > 127) oddChars.push(ch);
    }
    var hasPunycode = /(^|\.)xn--/.test(hostLower);
    var foreignLetters = oddChars.filter(function (c) { return /\p{L}/u.test(c) && !/\p{Script=Latin}/u.test(c); });
    // Mixed means ONE part of the name uses both Latin and another alphabet.
    // (The ".com" ending is Latin on every site, so it does not count.)
    var mixedScript = decodedHost.split('.').some(function (label) {
      var chars = Array.from(label);
      var latin = chars.some(function (x) { return /\p{Script=Latin}/u.test(x); });
      var foreign = chars.some(function (x) { return /\p{L}/u.test(x) && !/\p{Script=Latin}/u.test(x); });
      return latin && foreign;
    });
    var imitatesBrand = false;
    if (oddChars.length) {
      var foldedDomain = splitDomain(foldedHost);
      imitatesBrand = BRANDS.some(function (brand) {
        return foldedDomain.name === brand.name || !!brandInsideLabel(foldedDomain.name, brand.name) ||
          foldedDomain.subdomains.some(function (label) { return !!brandInsideLabel(label, brand.name); });
      }) && foldedHost !== decodedHost;
    }
    var suspiciousChars = mixedScript || imitatesBrand || (foreignLetters.length === 0 && oddChars.some(function (c) { return !/\p{Script=Latin}/u.test(c); }));
    if ((oddChars.length || hasPunycode) && suspiciousChars) {
      var shown = decodedHost !== hostLower ? hostLower + ' (reads as ' + decodedHost + ')' : hostLower;
      var evidence = [shown].concat(unique(oddChars).slice(0, 6).map(function (c) {
        var latin = foldHomoglyphs(c);
        return latin !== c ? '"' + c + '" (' + codePointLabel(c) + ') looks like "' + latin + '"' : '"' + c + '" (' + codePointLabel(c) + ')';
      }));
      add(flag('lookalike-chars', 'Uses lookalike or foreign characters', 'Scammers swap letters for characters from other alphabets that look the same, such as a Cyrillic "a". Addresses with such letters are often stored as "xn--" (punycode). The site can look exactly like the real one.', 6, evidence));
    }

    if ((oddChars.length || hasPunycode) && !suspiciousChars) {
      add(flag('international', 'Written in another language or alphabet', 'This site name uses letters outside plain English. That is normal for sites in other languages, but look closely: letters from other alphabets can imitate English ones.', 1,
        [decodedHost !== hostLower ? hostLower + ' (reads as ' + decodedHost + ')' : hostLower]));
    }

    // --- "@" hiding the real site ---------------------------------------------
    if (at !== -1 && scheme !== 'mailto') {
      add(flag('at-sign', 'An "@" hides the real site', 'In a link, everything before the "@" is ignored as a login name. The real site is what comes AFTER the "@". Here the browser would go to ' + hostLower + ', not to what is written before the @.', 6,
        ['before @: ' + (userinfo || '(empty)'), 'real site: ' + hostLower]));
    }

    // --- Raw IP addresses -----------------------------------------------------
    if (isIp || isDisguisedIPv4(hostLower)) {
      add(flag('ip-address', 'Uses a raw IP address instead of a website name', 'Real companies use names like their-brand.com. A bare number address gives you no clue who runs the site, and it is common in phishing and malware links.', 5, [hostLower]));
    }

    // --- Shorteners -----------------------------------------------------------
    var plainHost = foldedHost.replace(/^www\./, '');
    var shortener = SHORTENERS.filter(function (s) { return plainHost === s || plainHost.slice(-(s.length + 1)) === '.' + s; })[0];
    if (shortener) {
      add(flag('shortener', 'Shortened link', 'A shortener hides the real address until you open it. Ask the sender where it goes, or use the official app or website instead.', 3, [shortener]));
    }

    // --- Brand tricks ---------------------------------------------------------
    if (!isIp && !shortener) {
      var domain = splitDomain(foldedHost);
      var registrable = domain.name + (domain.suffix ? '.' + domain.suffix : '');
      var officialAny = isOfficialForAnyBrand(foldedHost) || isOfficialForAnyBrand(hostLower);

      if (!officialAny) {
        var lookalikes = [];
        var misplaced = [];
        BRANDS.forEach(function (brand) {
          // The main name of the domain, e.g. "paypa1" in paypa1.com
          var main = resemblesBrand(domain.name, brand.name);
          if (!main && domain.name !== brand.name) {
            var inside = brandInsideLabel(domain.name, brand.name);
            if (inside) main = inside;
          }
          if (main && domain.name !== brand.name) {
            lookalikes.push(registrable + ' imitates ' + brand.name + ' (the real site is ' + brand.official[0] + ')');
            return;
          }
          // Brand name in a subdomain, or as the main name but with a different ending
          // while the path is not relevant: e.g. paypal.secure-login.xyz, paypal.com.evil.ru
          var found = null;
          domain.subdomains.forEach(function (label) {
            var r = brandInsideLabel(label, brand.name);
            if (r && !found) found = r;
          });
          if (!found && domain.name === brand.name && domain.subdomains.length) {
            // e.g. paypal.com.evil-site.ru: the brand's own name sits in front of another site.
            found = 'same';
          }
          if (found) {
            misplaced.push(foldedHost + ' uses the name ' + brand.name + ', but the site is really ' + registrable + ' (the real site is ' + brand.official[0] + ')');
          }
        });
        if (lookalikes.length) {
          add(flag('lookalike-domain', 'Misspelled or lookalike domain', 'The website name is a copy of a well known name with small changes, such as a 1 instead of an l or rn instead of m. It is made to look right at a glance.', 6, unique(lookalikes)));
        }
        if (misplaced.length) {
          add(flag('brand-wrong-domain', 'A real brand name on a different site', 'The real site is the part just before the ending, reading right to left. In "paypal.secure-login.xyz" the real site is secure-login.xyz, not PayPal. Scammers put a trusted name at the front to fool you.', 5, unique(misplaced)));
        }
      }

      // Brand name in the path, on an unrelated site: example.com/paypal/login
      if (!officialAny) {
        var pathBrands = [];
        BRANDS.forEach(function (brand) {
          if (brand.name.length >= 4 && new RegExp('(?:^|[\\/_.\\-=?&])' + brand.name + '(?:[\\/_.\\-?&#]|$)', 'i').test(tail)) {
            pathBrands.push(brand.name);
          }
        });
        if (pathBrands.length) {
          add(flag('brand-in-path', 'A brand name in the page address, on an unrelated site', 'The words after the first "/" are chosen by whoever owns the site. A brand name there does not make the site theirs.', 2, unique(pathBrands)));
        }
      }

      // --- Cheap endings ----------------------------------------------------
      var tld = foldedHost.split('.').pop();
      if (RISKY_TLDS.indexOf(tld) !== -1 && !officialAny) {
        add(flag('risky-ending', 'Cheap or throwaway ending', 'Endings like .' + tld + ' are very cheap, so scam sites often use them and throw them away. It is not proof on its own, but it adds to other warning signs.', 2, ['.' + tld]));
      }

      // --- Many subdomains --------------------------------------------------
      if (domain.subdomains.length >= 3) {
        add(flag('many-subdomains', 'Many parts before the real site name', 'A long chain of words before the real site name is a common way to make a link look official.', 2, [foldedHost]));
      }

      // --- Hyphens galore -----------------------------------------------------
      if ((domain.name.match(/-/g) || []).length >= 3) {
        add(flag('many-hyphens', 'Many hyphens in the site name', 'Names like "secure-login-verify-account" are often made up for phishing pages.', 2, [domain.name]));
      }
    }

    // --- Plain http and odd ports --------------------------------------------
    var loginText = (foldedHost + ' ' + tail).replace(/[\/_\-.?=&#]/g, ' ');
    if (scheme === 'http') {
      if (LOGIN_WORDS.test(loginText)) {
        add(flag('http-login', 'Unencrypted (http) link about logging in or an account', 'http pages are not encrypted. A real login page uses https and shows a lock. An http login page is a warning sign.', 3, ['http://']));
      } else {
        add(flag('http', 'Not encrypted (http instead of https)', 'http means the connection is not protected. It is weaker than https, though many normal sites still redirect.', 1, ['http://']));
      }
    }
    if (port && !/^\d+$/.test(port)) {
      add(flag('odd-port', 'Odd port number', 'The port after the site name is not a normal number.', 2, [port]));
    } else if (port && ['80', '443'].indexOf(port) === -1) {
      add(flag('odd-port', 'Unusual port number', 'Normal websites use the default ports. A link with a port like :' + port + ' often points to a private server, which is unusual for a company or a delivery service.', 3, [':' + port]));
    }

    // --- Encoded tricks -------------------------------------------------------
    if (/%[0-9a-f]{2}/i.test(authority + userinfo) || /%(?:25)?00/i.test(link)) {
      var enc = (authority + userinfo).match(/%[0-9a-f]{2}/i);
      add(flag('encoded', 'Encoded characters in the site part', 'Percent codes like %40 can hide an "@" or other characters, so the link you read is not the link you get.', 3, [enc ? enc[0] : '%']));
    }
    if (/https?(?::|%3a)(?:\/|%2f)/i.test(tail)) {
      add(flag('link-in-link', 'Another web address inside the link', 'Some links carry a second address after them, which can send you on to a different site than you expect.', 1, [tail.match(/https?(?::|%3a)(?:\/|%2f)[^\s]*/i) ? tail.match(/https?(?::|%3a)(?:\/|%2f)[^\s]*/i)[0].slice(0, 60) : '']));
    }

    return finish();

    function finish() {
      flags.sort(function (a, b) { return b.weight - a.weight; });
      var level = levelFromScore(score);
      var parts = [];
      if (typeof hostLower === 'string' && hostLower) {
        parts.push({ label: 'Site the browser would go to', value: decodedHost !== hostLower ? hostLower + '  (' + decodedHost + ')' : hostLower });
        if (scheme) parts.push({ label: 'Connection', value: scheme + (scheme === 'https' ? ' (encrypted)' : scheme === 'http' ? ' (not encrypted)' : '') });
        if (port) parts.push({ label: 'Port', value: port });
        if (tail) parts.push({ label: 'Rest of the link', value: tail.length > 200 ? tail.slice(0, 200) + '...' : tail });
      }
      return {
        empty: false,
        level: level,
        score: score,
        host: typeof hostLower === 'string' ? hostLower : '',
        flags: flags,
        parts: parts,
        advice: ADVICE[level],
        note: NOTE,
        link: link
      };
    }
  }

  var api = { checkLink: checkLink, levelFromScore: levelFromScore, NOTE: NOTE };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmLinkCheck = api;
})();
