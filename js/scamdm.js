/*
 * scamdm.js
 * ---------
 * The brain of the Scam DM checker.
 * It is "rule based": a list of rules, each with a name, a plain explanation
 * and a test. Every rule that matches adds some points. More points means a
 * higher risk level.
 *
 *   analyzeMessage(text) -> { level, score, flags: [...], advice, note }
 *
 * No page code in here, so it runs in the browser and in Node for tests.
 * To add a new rule, copy one of the entries in RULES and change it.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------------

  // Find every match of a regular expression and return the matched snippets.
  function findAll(text, regex) {
    var flags = regex.flags.indexOf('g') === -1 ? regex.flags + 'g' : regex.flags;
    var globalRegex = new RegExp(regex.source, flags);
    var results = [];
    var match;
    while ((match = globalRegex.exec(text)) !== null) {
      results.push({ text: match[0], index: match.index });
      if (match[0] === '') globalRegex.lastIndex++; // avoid an endless loop
    }
    return results;
  }

  // Shorten long snippets so the result stays tidy.
  function shorten(snippet) {
    var clean = snippet.replace(/\s+/g, ' ').trim();
    return clean.length > 70 ? clean.slice(0, 67) + '...' : clean;
  }

  // Make a rule that fires if any of the regular expressions match.
  // "weight" is how many points it adds.
  function keywordRule(id, title, weight, why, patterns) {
    return {
      id: id,
      title: title,
      why: why,
      test: function (text) {
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: weight, evidence: unique(evidence) } : null;
      }
    };
  }

  function unique(list) {
    return list.filter(function (item, index) { return list.indexOf(item) === index; });
  }

  // ---------------------------------------------------------------------------
  // Link checking
  // ---------------------------------------------------------------------------
  var URL_SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'rb.gy', 'is.gd', 'ow.ly', 't.ly', 'goo.gl', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'buff.ly', 'lnkd.in'];

  // Cheap or throwaway endings that scam sites love. Not proof, just a nudge.
  var RISKY_TLDS = ['xyz', 'top', 'click', 'site', 'live', 'icu', 'cc', 'tk', 'ml', 'ga', 'cf', 'gq', 'link', 'support', 'claims', 'rest', 'cfd', 'sbs', 'buzz', 'work', 'monster'];

  // Well known brands scammers copy. "official" lists the real domains.
  var BRANDS = [
    { name: 'metamask', official: ['metamask.io'] },
    { name: 'uniswap', official: ['uniswap.org'] },
    { name: 'binance', official: ['binance.com'] },
    { name: 'coinbase', official: ['coinbase.com'] },
    { name: 'opensea', official: ['opensea.io'] },
    { name: 'ledger', official: ['ledger.com'] },
    { name: 'trezor', official: ['trezor.io'] },
    { name: 'phantom', official: ['phantom.app'] },
    { name: 'rabby', official: ['rabby.io'] },
    { name: 'trustwallet', official: ['trustwallet.com'] },
    { name: 'walletconnect', official: ['walletconnect.com', 'walletconnect.org'] },
    { name: 'etherscan', official: ['etherscan.io'] },
    { name: 'pancakeswap', official: ['pancakeswap.finance'] },
    { name: 'kraken', official: ['kraken.com'] },
    { name: 'bybit', official: ['bybit.com'] },
    { name: 'okx', official: ['okx.com'] }
  ];

  // Domain endings we are willing to treat as a real domain when no http:// is written.
  var COMMON_TLDS = ['com', 'org', 'net', 'io', 'app', 'co', 'finance', 'xyz', 'top', 'click', 'site', 'live', 'icu', 'cc', 'tk', 'ml', 'ga', 'cf', 'gq', 'link', 'support', 'claims', 'me', 'ly', 'gl', 'at', 'is', 'to', 'gg', 'ai', 'dev', 'info', 'online', 'pro', 'rest', 'cfd', 'sbs', 'buzz', 'work', 'monster'];

  // Pull things that look like web addresses out of the message.
  // Returns a list of host names, for example "bit.ly" or "metamask-support.xyz".
  function extractHosts(text) {
    var hosts = [];
    // 1) Anything starting with http://, https:// or www.
    findAll(text, /\b(?:https?:\/\/|www\.)[^\s<>"'()]+/gi).forEach(function (hit) {
      var host = hit.text.replace(/^https?:\/\//i, '').split(/[\/?#]/)[0];
      host = host.replace(/^.*@/, '').replace(/:\d+$/, '').replace(/^www\./i, '').toLowerCase();
      if (host) hosts.push(host);
    });
    // 2) Bare domains like bit.ly/abc or claim-rewards.xyz
    findAll(text, /\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.[a-z]{2,}\b/gi).forEach(function (hit) {
      var host = hit.text.toLowerCase().replace(/^www\./, '');
      var tld = host.split('.').pop();
      if (COMMON_TLDS.indexOf(tld) !== -1) hosts.push(host);
    });
    return unique(hosts);
  }

  // Is "host" equal to, or a subdomain of, the official domain?
  function isOfficial(host, officialDomain) {
    return host === officialDomain || host.slice(-(officialDomain.length + 1)) === '.' + officialDomain;
  }

  // Try common letter swaps scammers use (0 for o, rn for m, ...).
  function lookalikeVariants(host) {
    var base = host.replace(/-/g, '');
    return unique([
      base,
      base.replace(/0/g, 'o').replace(/3/g, 'e').replace(/rn/g, 'm').replace(/vv/g, 'w'),
      base.replace(/1/g, 'l').replace(/0/g, 'o'),
      base.replace(/1/g, 'i').replace(/0/g, 'o')
    ]);
  }

  // Look at each host and return a list of problems like "shortened link".
  function inspectHost(host) {
    var problems = [];
    var points = 0;
    var tld = host.split('.').pop();

    if (URL_SHORTENERS.indexOf(host) !== -1) {
      problems.push(host + ' is a link shortener, so you cannot see where it really goes');
      points += 3;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      problems.push(host + ' is a raw IP address, not a normal website name');
      points += 3;
    }
    if (host.indexOf('xn--') !== -1) {
      problems.push(host + ' uses hidden lookalike characters (punycode)');
      points += 4;
    }
    // Brand copies: contains a brand name but is not that brand's real domain.
    BRANDS.forEach(function (brand) {
      var official = brand.official.some(function (domain) { return isOfficial(host, domain); });
      if (official) return;
      var looksLikeBrand = lookalikeVariants(host).some(function (variant) { return variant.indexOf(brand.name) !== -1; });
      if (looksLikeBrand) {
        problems.push(host + ' imitates ' + brand.name + ' (the real site is ' + brand.official[0] + ')');
        points += 4;
      }
    });
    if (RISKY_TLDS.indexOf(tld) !== -1 && URL_SHORTENERS.indexOf(host) === -1) {
      problems.push('.' + tld + ' endings are cheap and often used for throwaway scam sites');
      points += 2;
    }
    return { problems: problems, points: points };
  }

  // ---------------------------------------------------------------------------
  // The rules
  // ---------------------------------------------------------------------------
  // "weight" is how many points the rule adds when it matches.
  // 5 or more on its own is enough for a High result.
  var RULES = [

    // --- Seed phrase or private key ------------------------------------------
    {
      id: 'seed-phrase',
      title: 'Asks for your seed phrase or private key',
      why: 'Your seed phrase or private key IS your money. Nobody legitimate ever needs it: not support, not an exchange, not a project team. Anyone who asks for it is trying to empty your wallet.',
      test: function (text) {
        var patterns = [
          /\b(?:seed|recovery|secret|backup|mnemonic)\s*(?:phrase|words?|key)s?\b/gi,
          /\bprivate\s*keys?\b/gi,
          /\b(?:12|24|twelve|twenty four)[\s-]*(?:word|words)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) {
            // Skip friendly warnings like "never share your seed phrase".
            var before = text.slice(Math.max(0, hit.index - 45), hit.index).toLowerCase();
            var isWarning = /(never|don'?t|do not|not|nobody|no one|stop)\W+(?:\w+\W+){0,3}(?:share|give|send|enter|type|tell|post|reveal|ask|paste)/.test(before);
            if (!isWarning) evidence.push(shorten(hit.text));
          });
        });
        return evidence.length ? { weight: 6, evidence: unique(evidence) } : null;
      }
    },

    // --- Validate / sync / rectify wallet -------------------------------------
    keywordRule('validate-wallet', 'Tells you to validate, sync or fix your wallet', 5,
      'Wallets never need to be "validated", "synced" or "rectified" on a website. These words are the standard script of wallet drainer pages. They exist to get you to connect your wallet or type your phrase.',
      [
        /\b(?:validate|verify|sync|synchroni[sz]e|resync|rectify|restore|authenticate|activate|migrate|update|fix|unlock)\s+(?:your\s+|the\s+|ur\s+)?(?:\w+\s+)?wallet\b/gi,
        /\bwallet\s+(?:validation|verification|synchroni[sz]ation|sync|error|issue|problem|glitch|rectification|migration)\b/gi,
        /\b(?:validate|rectify|synchroni[sz]e)\b[^.\n]{0,25}\b(?:account|assets?|funds?)\b/gi
      ]),

    // --- Fake support or admin ------------------------------------------------
    keywordRule('fake-support', 'Claims to be support, an admin or an official team', 3,
      'Real support teams do not start private chats with you. Scammers pose as support, admins or moderators, often after you post a problem in public. Treat unsolicited "help" as a trap.',
      [
        /\b(?:customer|technical|wallet|official|live)\s+support\b/gi,
        /\bsupport\s+(?:team|agent|desk|staff|specialist)\b/gi,
        /\b(?:i\s*(?:am|'m)\s+(?:an?\s+)?|this\s+is\s+(?:an?\s+)?)(?:admin|administrator|moderator|mod|agent|representative|team\s+member)\b/gi,
        /\bhelp\s?desk\b/gi,
        /\b(?:open|create|submit)\s+(?:a\s+)?(?:support\s+)?ticket\b/gi,
        /\b(?:message|dm|contact|text)\s+(?:me|us)\s+(?:on|at|via)\s+(?:telegram|whatsapp|signal)\b/gi,
        /\b(?:move|continue|chat)\b[^.\n]{0,25}\b(?:telegram|whatsapp)\b/gi
      ]),

    // --- Urgent airdrop or claim ----------------------------------------------
    keywordRule('airdrop-claim', 'Pushes an airdrop, reward or claim', 3,
      'Surprise airdrops and "eligible to claim" messages are a top way to lure people to fake claim sites. Real airdrops are announced on the official website and account, not sent to strangers in DMs.',
      [
        /\bairdrops?\b/gi,
        /\b(?:claim|collect|redeem)\s+(?:your\s+)?(?:free\s+)?(?:reward|rewards|tokens?|airdrop|bonus|prize|allocation|nft)\b/gi,
        /\b(?:you\s+(?:are|'re|have\s+been)\s+)?(?:eligible|selected|whitelisted|chosen)\b[^.\n]{0,30}\b(?:claim|reward|airdrop|allocation|mint|whitelist)\b/gi,
        /\bwhitelist(?:ed)?\s+(?:spot|access|allocation)\b/gi,
        /\bfree\s+(?:mint|tokens?|nft|crypto)\b/gi
      ]),

    // --- Connect wallet to claim ----------------------------------------------
    keywordRule('connect-wallet', 'Asks you to connect your wallet to claim something', 4,
      'Connecting to an unknown site and then signing is how drainers get approval to move your tokens. If you cannot reach the site yourself from the official account, do not connect.',
      [
        /\bconnect\s+(?:your\s+|ur\s+)?(?:\w+\s+)?wallet\b/gi,
        /\bwallet\s*connect(?:ion)?\s+(?:to|and)\s+(?:claim|verify|receive|get)\b/gi,
        /\b(?:sign|approve)\s+(?:the|this|a)\s+(?:transaction|message|request|permission)\s+(?:to|and)\s+(?:claim|receive|verify)\b/gi
      ]),

    // --- Giveaways / doubling -------------------------------------------------
    keywordRule('giveaway-double', 'Promises giveaways or to double your crypto', 5,
      'Nobody gives away crypto or doubles it for you. "Send some, get more back" is the oldest scam in the space. The money you send is gone for good.',
      [
        /\b(?:double|triple|multiply|2x|3x|10x)\s+(?:your\s+)?(?:crypto|coins?|eth|btc|bitcoin|ethereum|sol|usdt|usdc|money|funds?|investment)\b/gi,
        /\b(?:send|deposit)\b[^.\n]{0,40}\b(?:get|receive|receive back|back)\b[^.\n]{0,20}\b(?:double|2x|twice|more)\b/gi,
        /\bguaranteed\s+(?:profit|profits|returns?|income|gains?)\b/gi,
        /\b(?:risk\s*free|no\s+risk)\b/gi,
        /\b(?:crypto\s+|eth\s+|btc\s+)?giveaway\b/gi
      ]),

    // --- Fund recovery scams --------------------------------------------------
    keywordRule('fund-recovery', 'Offers to recover lost or stolen funds', 4,
      'After a loss, scammers target victims with "recovery experts" and "ethical hackers". They ask for a fee, your keys or remote access, and you lose more. Genuine recovery of stolen crypto is rare and never sold by strangers in DMs.',
      [
        /\b(?:recover|recovery|retrieve|reclaim|trace|get\s+back)\b[^.\n]{0,40}\b(?:funds?|stolen|lost|crypto|bitcoin|coins?|assets?|wallet)\b/gi,
        /\b(?:ethical|certified|professional|licensed)\s+hacker\b/gi,
        /\b(?:blockchain|crypto)\s+(?:recovery|forensic)\s+(?:expert|specialist|service|team)s?\b/gi,
        /\bcrypto\s+recovery\b/gi
      ]),

    // --- Fees to unlock / remote access ---------------------------------------
    keywordRule('advance-fee', 'Asks for a fee, deposit or gas to unlock your money', 4,
      'A "small fee first" to release winnings, withdraw or recover funds is an advance fee scam. The fee never unlocks anything, and a bigger one usually follows.',
      [
        /\b(?:pay|send|deposit)\b[^.\n]{0,30}\b(?:fee|gas|tax|deposit)\b[^.\n]{0,40}\b(?:unlock|release|withdraw|receive|claim|activate|verify)\b/gi,
        /\b(?:unlock|release|withdraw)\b[^.\n]{0,40}\b(?:fee|tax|deposit)\b/gi,
        /\b(?:small|activation|processing|release|verification)\s+fee\b/gi
      ]),
    keywordRule('remote-access', 'Asks to control your computer or screen', 4,
      'Remote access tools let a scammer see your screen, wallet and passwords, or install malware. Support never needs this to help with a crypto problem.',
      [
        /\b(?:anydesk|teamviewer|ultraviewer|rustdesk|remote\s+(?:access|desktop|control)|screen\s*shar(?:e|ing))\b/gi
      ]),

    // --- Fake job interview / run a repo ---------------------------------------
    {
      id: 'fake-job',
      title: 'A job or interview that asks you to run code or open files',
      why: 'A very common attack on developers: a fake recruiter sends a "coding test" repo or file. Running it (npm install, git clone then run, or opening an exe or zip) installs malware that steals wallets and browser logins. Only run unknown code inside a throwaway virtual machine, never on your main computer.',
      test: function (text) {
        var jobWords = /\b(?:job|interview|recruiter|hiring|position|opportunity|vacancy|role|candidate|assessment|coding\s+(?:test|challenge|task)|take[\s-]?home|technical\s+(?:test|task|round)|freelance|contract\s+work|developer\s+needed|we\s+(?:are|'re)\s+(?:looking|hiring))\b/i;
        var runWords = [
          /\bgit\s+clone\b/gi,
          /\bnpm\s+(?:install|i|start|run)\b/gi,
          /\b(?:yarn|pnpm)\s+(?:install|start|dev)\b/gi,
          /\b(?:clone|download|run|install|execute|open|launch)\b[^.\n]{0,40}\b(?:repo|repository|project|zip|file|package|script|code|app|\.exe|\.dmg|\.msi)\b/gi,
          /\bgithub\.com\/[\w.\-]+\/[\w.\-]+/gi,
          /\b(?:bitbucket\.org|gitlab\.com)\/[\w.\-]+\/[\w.\-]+/gi,
          /\b[\w\-]+\.(?:exe|msi|dmg|zip|rar|scr|bat)\b/gi
        ];
        if (!jobWords.test(text)) return null;
        var evidence = [];
        runWords.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: 5, evidence: unique(evidence) } : null;
      }
    },

    // --- Odd, shortened or lookalike links --------------------------------------
    {
      id: 'odd-links',
      title: 'Contains a suspicious or lookalike link',
      why: 'Scam links hide behind shorteners, copy a real brand name and add extra words to it, or use cheap endings such as .xyz. Always type the official address yourself or use a bookmark.',
      test: function (text) {
        var evidence = [];
        var points = 0;
        extractHosts(text).forEach(function (host) {
          var inspected = inspectHost(host);
          if (inspected.problems.length) {
            points += inspected.points;
            evidence = evidence.concat(inspected.problems);
          }
        });
        if (points === 0) return null;
        return { weight: Math.min(points, 6), evidence: unique(evidence) };
      }
    },

    // --- Pressure and urgency ----------------------------------------------------
    {
      id: 'pressure',
      title: 'Uses pressure or urgency',
      why: 'Scammers rush you so you do not stop to think or ask someone. Real services do not threaten to close your account in hours. A pause is your best defence.',
      test: function (text) {
        var patterns = [
          /\b(?:urgent(?:ly)?|immediately|right\s+now|asap|act\s+now|last\s+chance|final\s+(?:warning|notice|reminder)|limited\s+time|time\s+is\s+running\s+out|hurry)\b/gi,
          /\bwithin\s+(?:the\s+next\s+)?\d+\s*(?:hours?|hrs?|minutes?|mins?|days?)\b/gi,
          /\b(?:expires?|expiring|expired)\b/gi,
          /\b(?:your\s+)?(?:account|wallet|funds?|assets?)\b[^.\n]{0,25}\b(?:will\s+be|has\s+been|is|are)\s+(?:suspended|locked|frozen|closed|banned|restricted|blocked|deleted|compromised|at\s+risk)\b/gi,
          /\b(?:do\s*n[o']?t|do\s+not)\s+(?:tell|share\s+this\s+with|mention)\b/gi,
          /\bkeep\s+(?:this\s+)?(?:a\s+)?(?:secret|confidential|private)\b/gi,
          /\bonly\s+\d+\s+(?:spots?|slots?|left|remaining)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        evidence = unique(evidence);
        if (!evidence.length) return null;
        // One pressure phrase is mild. Several together are a real pattern.
        return { weight: evidence.length >= 2 ? 3 : 1, evidence: evidence };
      }
    },

    // =========================================================================
    // Everyday scams: delivery texts, job offers, bank alerts, romance and
    // impersonation, and requests for codes, passwords or personal details.
    // These rules work the same way: if the words match, the rule adds points.
    // =========================================================================

    // --- Fake delivery texts ---------------------------------------------------
    {
      id: 'fake-delivery',
      title: 'Looks like a fake delivery or parcel text',
      why: 'Fake delivery texts pretend to be from a courier or the post office. They say a parcel is held, missed or waiting, often for a small "customs" or "redelivery" fee, and link to a page that steals your card details. Real couriers let you track a parcel in their own app or website. Do not use the link in the text.',
      test: function (text) {
        var delivery = /\b(?:parcel|package|packages|delivery|deliveries|courier|shipment|shipping|dhl|fedex|ups|usps|royal\s+mail|dpd|evri|nipost|post\s+office|dispatch(?:ed)?|customs)\b/i;
        if (!delivery.test(text)) return null;
        var patterns = [
          /\b(?:customs|redelivery|re-delivery|clearance|release|storage)\s+(?:fee|fees|charge|charges|cost|payment|duty|duties)\b|\b(?:pay|paying|settle)\b[^.\n]{0,20}\b(?:delivery|shipping|handling)\s+(?:fee|fees|charge|charges)\b|\b(?:delivery|shipping|handling)\s+(?:fee|fees|charge)\b[^.\n]{0,40}\b(?:to\s+(?:release|receive|redeliver)|link|click|https?:|www\.)/gi,
          /\b(?:unpaid|outstanding|pending|overdue|missing)\s+(?:customs\s+)?(?:fee|fees|duty|duties|postage|charges?|payment)\b/gi,
          /\b(?:parcel|package|shipment|delivery|item)\b[^.\n]{0,40}\b(?:on\s+hold|held|pending|returned|awaiting|waiting|stuck|suspended|failed|unsuccessful|could\s+not\s+be\s+delivered|cannot\s+be\s+delivered|unable\s+to\s+(?:be\s+)?deliver(?:ed)?|not\s+delivered)\b/gi,
          /\b(?:missed|failed|unsuccessful)\s+(?:delivery|attempt)\b/gi,
          /\b(?:attempted\s+to\s+deliver|we\s+missed\s+you)\b/gi,
          /\b(?:confirm|update|verify|correct|complete|provide)\b[^.\n]{0,20}\b(?:delivery\s+|shipping\s+|your\s+)?address\b/gi,
          /\b(?:incomplete|incorrect|invalid|wrong|insufficient)\s+(?:delivery\s+|shipping\s+)?address\b/gi,
          /\b(?:re-?schedule|schedule|arrange)\b[^.\n]{0,20}\b(?:delivery|redelivery|re-delivery)\b/gi,
          /\bpay\b[^.\n]{0,25}\b(?:to\s+)?(?:release|receive|unlock|redeliver)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: 4, evidence: unique(evidence) } : null;
      }
    },

    // --- Fake job offers -------------------------------------------------------
    {
      id: 'fake-job-offer',
      title: 'Looks like a fake job offer or task scam',
      why: 'Fake job offers promise easy money for simple online tasks, such as liking videos, rating products or "reviewing" apps. They often move you to WhatsApp or Telegram and then ask for a fee, deposit or "upgrade" before you can withdraw. A real employer pays you; it never asks you to pay to start work.',
      test: function (text) {
        var patterns = [
          /\b(?:registration|application|training|joining|onboarding|starter|processing|activation|membership|sign[\s-]?up)\s+fee\b/gi,
          /\b(?:pay|deposit|send)\b[^.\n]{0,30}\b(?:to\s+)?(?:start|begin|unlock|activate|join|withdraw|receive\s+(?:your\s+)?(?:salary|earnings|commission))\b/gi,
          /\bearn\b[^.\n]{0,25}\b(?:daily|per\s+day|a\s+day|every\s+day|weekly|per\s+week|hourly|per\s+hour)\b/gi,
          /\b(?:daily|weekly)\s+(?:pay|income|earnings?|salary|payment)\b/gi,
          /[$£€₦]\s?\d[\d,.]*\s*(?:-|to)\s*[$£€₦]?\s?\d[\d,.]*\s*(?:daily|per\s+day|a\s+day|weekly)/gi,
          /\b(?:like|liking|rating|rate|review|reviewing|subscribe|subscribing|watch|watching|follow|following)\b[^.\n]{0,30}\b(?:videos?|products?|apps?|movies?|hotels?|posts?|accounts?|songs?)\b[^.\n]{0,40}\b(?:earn|paid|pay|money|income|commission|salary|profit)\b/gi,
          /\b(?:earn|paid|pay|money|income|commission)\b[^.\n]{0,40}\b(?:lik(?:e|ing)|rating|review(?:ing)?|watching|subscrib(?:e|ing))\b[^.\n]{0,30}\b(?:videos?|products?|apps?|movies?|posts?)\b/gi,
          /\b(?:simple|easy|online|daily)\s+tasks?\b/gi,
          /\btask\s+(?:scam|job|commission|bonus)\b/gi,
          /\b(?:work|job|earn(?:ing)?)\s+from\s+home\b[^.\n]{0,60}\b(?:no\s+experience|easy|simple|daily|whatsapp|telegram|earn)\b/gi,
          /\b(?:part[\s-]?time|online|remote)\s+(?:job|jobs|work|position|vacancy)\b[^.\n]{0,80}\b(?:whatsapp|telegram)\b/gi,
          /\b(?:whatsapp|telegram)\b[^.\n]{0,80}\b(?:part[\s-]?time|online|remote)\s+(?:job|jobs|work|position|vacancy)\b/gi,
          /\b(?:job|jobs|work|position|vacancy|hiring|recruit\w*)\b[^.\n]{0,80}\b(?:contact|message|text|chat|dm|reach)\s+(?:us|me|hr)?\s*(?:on|via|through|at)?\s*(?:whatsapp|telegram)\b/gi,
          /\bno\s+experience\s+(?:needed|required|necessary)\b[^.\n]{0,60}\b(?:earn|income|daily|salary|paid|hiring|job)\b/gi,
          /\b(?:prepaid|optimize|optimise|complete)\b[^.\n]{0,30}\b(?:tasks?|orders?)\b[^.\n]{0,40}\b(?:commission|earn|profit|bonus)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: 5, evidence: unique(evidence) } : null;
      }
    },

    // --- Fake bank or account alerts ---------------------------------------------
    {
      id: 'fake-bank-alert',
      title: 'Looks like a fake bank or account alert',
      why: 'Fake bank and account alerts say your account, card or profile is suspended, frozen, locked or blocked, or that you must "verify" urgently. The link leads to a copy of the login page that steals your password, PIN or codes. Banks do not fix accounts through links in texts. Call the number on your card or in the official app.',
      test: function (text) {
        var patterns = [
          /\b(?:bank\s+)?(?:account|card|profile|online\s+banking|mobile\s+banking|banking\s+app)\b[^.\n]{0,30}\b(?:has\s+been|have\s+been|will\s+be|is|are|was|been)\s+(?:temporarily\s+)?(?:suspended|frozen|locked|blocked|restricted|disabled|limited|deactivated|compromised|on\s+hold)\b/gi,
          /\b(?:suspended|frozen|locked|blocked|restricted|disabled|deactivated)\b[^.\n]{0,15}\b(?:account|card|profile)\b/gi,
          /\b(?:unusual|suspicious|unauthori[sz]ed|irregular)\s+(?:activity|sign[\s-]?in|login|transaction|transactions|access)\b[^.\n]{0,60}\b(?:verify|confirm|secure|click|link|update|suspend\w*|lock\w*|block\w*)\b/gi,
          /\b(?:verify|confirm|update|validate|reactivate|restore|unlock|re-?activate)\s+(?:your\s+)?(?:bank\s+|online\s+banking\s+|mobile\s+banking\s+)?(?:account|identity|information|details|card|banking)\b/gi,
          /\b(?:kyc|bvn|nin)\s+(?:update|verification|re-?validation|validation|link\w*)\b/gi,
          /\b(?:account|card)\b[^.\n]{0,30}\b(?:will\s+be|shall\s+be)\s+(?:closed|deactivated|terminated|suspended|permanently\s+\w+)\b/gi,
          /\b(?:payment|billing|subscription)\s+(?:method\s+)?(?:failed|declined|problem|issue|expired)\b[^.\n]{0,60}\b(?:update|verify|confirm|click|link)\b/gi,
          /\b(?:avoid|prevent)\s+(?:account\s+)?(?:suspension|closure|deactivation|restriction|being\s+locked)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: 4, evidence: unique(evidence) } : null;
      }
    },

    // --- Romance and impersonation ------------------------------------------------
    {
      id: 'romance-impersonation',
      title: 'Looks like a romance scam or someone pretending to be family',
      why: 'Romance scammers build trust over weeks, often after meeting on a dating app or social media, then invent an emergency: stuck abroad, customs fees, a hospital bill, a frozen account. "Mum, this is my new number" messages pretend to be your child. They ask for money, transfers or gift cards. Never send money to someone you have not met, or to a "new number", without calling the person on the number you already know.',
      test: function (text) {
        var evidence = [];
        var affection = /\b(?:my\s+)?(?:dear(?:est)?|love|lover|darling|sweetheart|honey|babe|baby|my\s+queen|my\s+king|beloved)\b/i;
        var money = /\b(?:send|transfer|wire|lend|loan|pay|buy|purchase|help\s+me\s+with|need)\b[^.\n]{0,40}\b(?:money|funds?|cash|[$£€₦]\s?\d|\d+\s*(?:dollars|usd|euros|pounds|naira)|gift\s*cards?|bitcoin|btc|usdt|crypto|fee|payment)\b/i;
        var emergency = /\b(?:stuck|stranded|emergency|hospital|surgery|customs|detained|arrested|accident|medical\s+bills?|frozen\s+account|card\s+(?:was\s+|is\s+)?(?:blocked|declined)|lost\s+my\s+(?:wallet|passport)|flight\s+(?:ticket|home)|travel\s+(?:cost|expenses?)|inheritance|package\s+(?:held|stuck))\b/i;

        var gift = findAll(text, /\bgift\s*cards?\b|\b(?:google\s+play|itunes|apple|amazon|steam|ebay)\s+(?:gift\s+)?cards?\b|\bsteam\s+wallet\s+codes?\b/gi);
        gift.forEach(function (hit) { evidence.push(shorten(hit.text)); });

        var newNumber = findAll(text, /\b(?:hi|hello|hey)?\s*(?:mum|mom|mummy|mommy|dad|daddy|papa|mama)\b[^.\n]{0,40}\b(?:new\s+(?:number|phone)|lost\s+my\s+phone|broke\s+my\s+phone|this\s+is\s+my\s+new)\b/gi);
        newNumber.forEach(function (hit) { evidence.push(shorten(hit.text)); });
        var newNumber2 = findAll(text, /\bthis\s+is\s+my\s+new\s+(?:number|phone)\b/gi);
        newNumber2.forEach(function (hit) { evidence.push(shorten(hit.text)); });

        var relationship = affection.test(text) || /\b(?:love\s+you|in\s+love|relationship|soulmate|marry|future\s+(?:wife|husband))\b/i.test(text);
        if (relationship && money.test(text)) {
          evidence.push(shorten((text.match(money) || [''])[0]));
          if (emergency.test(text)) evidence.push(shorten((text.match(emergency) || [''])[0]));
        } else if (emergency.test(text) && money.test(text) && /\b(?:help\s+me|please\s+help|i\s+need\s+(?:you|your\s+help)|stranded|stuck)\b/i.test(text) && /\b(?:send|transfer|wire|lend)\b/i.test(text)) {
          evidence.push(shorten((text.match(emergency) || [''])[0]), shorten((text.match(money) || [''])[0]));
        }

        var moveChat = findAll(text, /\b(?:move|switch|continue|talk|chat|message)\b[^.\n]{0,25}\b(?:whatsapp|telegram|signal|hangouts|google\s+chat)\b[^.\n]{0,60}\b(?:private|invest\w*|profit|crypto|trading|platform|love|dear)\b/gi);
        moveChat.forEach(function (hit) { evidence.push(shorten(hit.text)); });

        evidence = unique(evidence.filter(Boolean));
        if (!evidence.length) return null;
        // Gift cards, a "new number" from family, or affection plus money are strong signs on their own.
        var strong = gift.length || newNumber.length || newNumber2.length || (relationship && money.test(text));
        return { weight: strong ? 5 : 3, evidence: evidence };
      }
    },

    // --- Requests for codes, PINs, passwords or personal details ---------------------
    {
      id: 'asks-for-codes',
      title: 'Asks for a verification code, OTP or PIN',
      why: 'A one time code (OTP), verification code or PIN lets someone get into your account or approve a payment. Your bank, a delivery company or support will never ask you to read it or send it to them. Anyone who asks is trying to take over your account.',
      test: function (text) {
        var patterns = [
          /\b(?:send|share|reply\s+with|forward|provide|tell|give|enter|confirm|type|read\s+out)\b[^.\n]{0,30}\b(?:otp|one[\s-]?time\s+(?:password|code|pin)|verification\s+code|security\s+code|confirmation\s+code|login\s+code|auth(?:entication)?\s+code|2fa\s+code|\d[\s-]?digit\s+code|code\s+(?:you\s+)?(?:just\s+)?received|sms\s+code|text\s+code)\b/gi,
          /\b(?:otp|one[\s-]?time\s+(?:password|code|pin)|verification\s+code|security\s+code)\b[^.\n]{0,30}\b(?:to\s+(?:me|us)|so\s+(?:i|we)\s+can|back\s+to\s+(?:me|us))\b/gi,
          /\b(?:send|share|reply\s+with|provide|tell|give|enter|confirm)\b[^.\n]{0,25}\b(?:your\s+)?(?:card\s+|atm\s+|transaction\s+|account\s+)?pin\b/gi,
          /\b(?:send|share|reply\s+with|provide|tell|give|confirm)\b[^.\n]{0,25}\b(?:your\s+)?password\b/gi,
          /\b(?:send|share|reply\s+with|forward|provide|tell|give)\b[^.\n]{0,20}\bthe\s+code\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) {
            // Skip safety advice such as "never share your OTP" or "do not share the code".
            var before = text.slice(Math.max(0, hit.index - 40), hit.index).toLowerCase();
            var isWarning = /(never|don'?t|do not|not|nobody|no one|won'?t|will not)\W+(?:\w+\W+){0,3}$/.test(before) && /^(?:never|don'?t|do not)\b/i.test(hit.text) === false;
            if (!isWarning) evidence.push(shorten(hit.text));
          });
        });
        return evidence.length ? { weight: 5, evidence: unique(evidence) } : null;
      }
    },
    {
      id: 'asks-for-personal-details',
      title: 'Asks for personal, bank or card details',
      why: 'Details like your BVN, NIN, SSN, ID number, full card number, CVV or bank login can be used to steal your identity or money. A message that asks you to send them, especially with a link, is a warning sign. Use the official app or website instead.',
      test: function (text) {
        var patterns = [
          /\b(?:send|share|reply\s+with|provide|confirm|verify|update|submit|enter|give|tell)\b[^.\n]{0,30}\b(?:bvn|nin|ssn|social\s+security(?:\s+number)?|national\s+(?:id|identification)(?:\s+number)?|id\s+(?:number|card)|passport\s+(?:number|details)|date\s+of\s+birth|mother'?s\s+maiden\s+name)\b/gi,
          /\b(?:send|share|reply\s+with|provide|confirm|verify|update|submit|enter|give)\b[^.\n]{0,30}\b(?:card\s+(?:details|number|information)|credit\s+card|debit\s+card|cvv|cvc|expiry\s+date|account\s+(?:details|number)|bank\s+(?:details|login)|login\s+(?:details|credentials)|online\s+banking\s+(?:details|login))\b/gi,
          /\b(?:bvn|nin|kyc)\b[^.\n]{0,30}\b(?:update|verif\w+|link\w*|validat\w+)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) {
            var before = text.slice(Math.max(0, hit.index - 40), hit.index).toLowerCase();
            var isWarning = /(never|don'?t|do not|not|nobody|no one|won'?t|will not)\W+(?:\w+\W+){0,3}$/.test(before);
            if (!isWarning) evidence.push(shorten(hit.text));
          });
        });
        return evidence.length ? { weight: 5, evidence: unique(evidence) } : null;
      }
    },

    // --- Requests for money, gift cards or transfers -----------------------------------
    {
      id: 'asks-for-money',
      title: 'Asks you to send money, a transfer or gift cards',
      why: 'Unexpected requests to send money, make a transfer, pay a fee or buy gift cards are the goal of most scams. Once sent, the money is very hard to get back. Stop and check with the person through a channel you already trust.',
      test: function (text) {
        var patterns = [
          /\b(?:send|transfer|wire)\s+(?:me\s+|us\s+)?(?:the\s+|some\s+)?(?:money|funds|cash)\b/gi,
          /\b(?:send|transfer|wire)\s+(?:me\s+|us\s+)?[$£€₦]\s?\d[\d,.]*/gi,
          /\b(?:send|transfer|wire)\s+(?:me\s+|us\s+)?\d[\d,.]*\s*(?:dollars|usd|euros|pounds|naira|gbp|eur)\b/gi,
          /\b(?:western\s+union|moneygram|wire\s+transfer|money\s+transfer)\b/gi,
          /\b(?:buy|purchase|get)\b[^.\n]{0,20}\bgift\s*cards?\b/gi,
          /\b(?:pay|send)\b[^.\n]{0,20}\b(?:customs|clearance|redelivery|processing|release)\s+(?:fee|fees|charge|duty)\b/gi
        ];
        var evidence = [];
        patterns.forEach(function (pattern) {
          findAll(text, pattern).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        });
        return evidence.length ? { weight: 2, evidence: unique(evidence) } : null;
      }
    },

    // --- Odd links that try to run code, or hide the real site behind "@" ---------------
    {
      id: 'code-or-hidden-links',
      title: 'Contains a link that runs code or hides where it goes',
      why: 'A link starting with javascript: or data: is not a normal web page. It can run code or open a fake page hidden inside the link. An "@" in a link makes the browser ignore what comes before it, so "paypal.com@evil.site" really opens evil.site.',
      test: function (text) {
        var evidence = [];
        findAll(text, /\b(?:javascript|vbscript)\s*:[^\s]*/gi).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        findAll(text, /\bdata\s*:\s*(?:text\/html|application)[^\s]*/gi).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        findAll(text, /\bhttps?:\/\/[^\s\/@]+@(?![\s])[^\s\/]+/gi).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        findAll(text, /\bhttps?:\/\/(?:\d{1,3}\.){3}\d{1,3}\b/gi).forEach(function (hit) { evidence.push(shorten(hit.text)); });
        return evidence.length ? { weight: 5, evidence: unique(evidence) } : null;
      }
    }
  ];

  // ---------------------------------------------------------------------------
  // Scoring
  // ---------------------------------------------------------------------------
  // Points to risk level:
  //   5 or more  -> High
  //   3 or 4     -> Medium
  //   0 to 2     -> Low (which is NOT the same as safe)
  function levelFromScore(score) {
    if (score >= 5) return 'High';
    if (score >= 3) return 'Medium';
    return 'Low';
  }

  var ADVICE = {
    High: 'Treat this as a scam. Do not click anything, do not reply, and never share codes, PINs, passwords, personal details, a seed phrase or a private key. Do not send money or gift cards, and do not connect a wallet. Block and report the sender. If you already acted, contact your bank right away, and for crypto move funds to a fresh wallet and revoke approvals.',
    Medium: 'Be careful. Some patterns here match common scams. Do not click links or run anything. Check by contacting the person or company through an official channel you find yourself.',
    Low: 'No strong scam patterns were found, but that does not mean the message is safe. This tool only knows the common tricks. Never share codes, passwords or your seed phrase, never open links from strangers, and verify anything unexpected through an official channel.'
  };

  var NOTE = 'No flags does not mean safe. A new scam script can slip past any checklist. When in doubt, stop and ask someone you trust.';

  function analyzeMessage(input) {
    var text = String(input === undefined || input === null ? '' : input);
    var flags = [];
    var score = 0;

    if (text.trim() === '') {
      return { level: 'Low', score: 0, flags: [], advice: '', note: NOTE, empty: true };
    }

    RULES.forEach(function (rule) {
      var result = rule.test(text);
      if (result) {
        score += result.weight;
        flags.push({ id: rule.id, title: rule.title, why: rule.why, weight: result.weight, evidence: result.evidence });
      }
    });

    // Biggest flags first so the most important reason is on top.
    flags.sort(function (a, b) { return b.weight - a.weight; });

    var level = levelFromScore(score);
    return { level: level, score: score, flags: flags, advice: ADVICE[level], note: NOTE, empty: false };
  }

  var api = { analyzeMessage: analyzeMessage, levelFromScore: levelFromScore, RULES: RULES };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmScamDm = api;
})();
