/*
 * app.js
 * ------
 * The "glue" between the page (index.html) and the checker logic.
 * It does three things:
 *   1. finds the buttons and text boxes on the page
 *   2. when you click, it calls the logic in address.js or scamdm.js
 *   3. it draws the answer on the page
 *
 * SAFETY NOTE FOR LEARNERS: we use textContent and createElement to show
 * anything the visitor pasted. We never use innerHTML with pasted text, because
 * that could let a pasted <script> run. textContent treats it as plain text.
 *
 * This file does not make any network requests. Nothing is saved or sent.
 */
(function () {
  'use strict';

  var CalmAddress = window.CalmAddress;
  var CalmScamDm = window.CalmScamDm;

  // ---------------------------------------------------------------------------
  // Small helper to build page elements:  el('p', 'my-class', 'Hello')
  // ---------------------------------------------------------------------------
  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  // Remove everything inside an element.
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // ---------------------------------------------------------------------------
  // Address checker
  // ---------------------------------------------------------------------------
  var meantBox = document.getElementById('addr-meant');
  var targetBox = document.getElementById('addr-target');
  var addrResult = document.getElementById('addr-result');

  // Example addresses. They are made up, they belong to nobody we know.
  var EXAMPLES = {
    evm: {
      meant: '0x6B03d5e52bd30f86dAE3aa9C37D47c3b40dB9A4C',
      target: '0x6b0366076994116Bdbd55012C6e8845dd5679a4C'
    },
    solana: {
      meant: '9RDvRsJeEVyStM1qTdiBV9JadrNPHx7KWgG3yWVG1iE1',
      target: '9RDvgheE6tvUpnxakrz4szNh67rT2qZdNCdmtWqz1iE1'
    }
  };

  // Draw an address one run at a time: normal text, then a highlighted run for
  // characters that differ from the other address, and so on.
  function drawAddress(container, diffList) {
    var runText = '';
    var runSame = true;

    function flush() {
      if (runText === '') return;
      var span = el('span', runSame ? '' : 'diff', runText);
      container.appendChild(span);
      runText = '';
    }

    diffList.forEach(function (item) {
      if (item.same !== runSame) {
        flush();
        runSame = item.same;
      }
      runText += item.ch;
    });
    flush();
  }

  // One labelled block: "You meant" + chain badge + the address + notes.
  function addressBlock(label, text, detection, diffList) {
    var block = el('div', 'addr-block');

    var labelLine = el('div', 'addr-label', label);
    var badge = el('span', 'addr-chain' + (detection.valid ? '' : ' bad'),
      detection.valid ? detection.chainName : (detection.chainName ? detection.chainName + ' (invalid)' : 'Not recognised'));
    labelLine.appendChild(badge);
    block.appendChild(labelLine);

    var addressLine = el('div', 'addr-text');
    if (diffList) drawAddress(addressLine, diffList);
    else addressLine.textContent = text;
    block.appendChild(addressLine);

    if (!detection.valid) {
      block.appendChild(el('p', 'addr-note bad', 'Problem: ' + detection.reason));
    } else {
      detection.notes.forEach(function (note) {
        block.appendChild(el('p', 'addr-note', note));
      });
    }
    return block;
  }

  function checkAddresses() {
    var meantText = meantBox.value.trim();
    var targetText = targetBox.value.trim();
    var result = CalmAddress.compareAddresses(meantText, targetText);

    clear(addrResult);

    if (result.status === 'empty') {
      // Only one box filled? Still show what we can tell about it.
      if (meantText === '' && targetText === '') return;
      addrResult.appendChild(el('p', 'small', result.headline));
      return;
    }

    // 1. The big status banner
    var titles = {
      exact: '\u2705 ' + result.headline,
      lookalike: '\u26A0\uFE0F ' + result.headline,
      different: '\u2139\uFE0F ' + result.headline,
      mismatch: '\u2139\uFE0F ' + result.headline,
      invalid: '\u26A0\uFE0F ' + result.headline
    };
    var banner = el('div', 'status ' + result.status);
    banner.appendChild(el('p', 'status-title', titles[result.status]));
    banner.appendChild(el('p', '', result.detail));
    addrResult.appendChild(banner);

    // 2. Some numbers for lookalikes
    if (result.status === 'lookalike' || result.status === 'different') {
      var stats = el('ul', 'stats');
      stats.appendChild(el('li', '', 'Matching at the start: ' + result.prefixMatch));
      stats.appendChild(el('li', '', 'Matching at the end: ' + result.suffixMatch));
      stats.appendChild(el('li', '', 'Different characters: ' + result.middleDiffers));
      addrResult.appendChild(stats);
    }

    // 3. Legend, then both addresses with differences highlighted
    if (result.diff) {
      var legend = el('p', 'legend');
      legend.appendChild(el('span', 'diff', 'abc'));
      legend.appendChild(document.createTextNode(' Highlighted characters are different between the two addresses.'));
      addrResult.appendChild(legend);
    }
    addrResult.appendChild(addressBlock('You meant', meantText, result.meant, result.diff && result.diff.meant));
    addrResult.appendChild(addressBlock('You are about to send to', targetText, result.target, result.diff && result.diff.target));

    // 4. A reminder that applies to every result
    if (result.status === 'exact') {
      addrResult.appendChild(el('p', 'small', 'A match only proves the two boxes agree. Make sure the first address came from a source you trust, such as your own saved contact.'));
    }
  }

  document.getElementById('addr-check').addEventListener('click', checkAddresses);
  // Also check while typing, so the answer updates as soon as both boxes are filled.
  meantBox.addEventListener('input', checkAddresses);
  targetBox.addEventListener('input', checkAddresses);

  document.getElementById('addr-example-evm').addEventListener('click', function () {
    meantBox.value = EXAMPLES.evm.meant;
    targetBox.value = EXAMPLES.evm.target;
    checkAddresses();
  });
  document.getElementById('addr-example-sol').addEventListener('click', function () {
    meantBox.value = EXAMPLES.solana.meant;
    targetBox.value = EXAMPLES.solana.target;
    checkAddresses();
  });
  document.getElementById('addr-clear').addEventListener('click', function () {
    meantBox.value = '';
    targetBox.value = '';
    clear(addrResult);
    meantBox.focus();
  });

  // ---------------------------------------------------------------------------
  // Scam DM checker
  // ---------------------------------------------------------------------------
  var dmBox = document.getElementById('dm-text');
  var dmResult = document.getElementById('dm-result');

  // A made up scam message so visitors can see how the tool works.
  var DM_EXAMPLE =
    'Hi, I am from MetaMask support. Your wallet has an issue and it will be suspended within 24 hours. ' +
    'Please validate your wallet now at https://metamask-validate.xyz and connect your wallet to claim your airdrop.';

  var LEVEL_TEXT = {
    High: '\uD83D\uDED1 High risk',
    Medium: '\u26A0\uFE0F Medium risk',
    Low: '\u2139\uFE0F Low risk (not the same as safe)'
  };

  function checkMessage() {
    var analysis = CalmScamDm.analyzeMessage(dmBox.value);
    clear(dmResult);
    if (analysis.empty) return;

    // Risk banner
    var banner = el('div', 'status ' + analysis.level.toLowerCase());
    banner.appendChild(el('p', 'status-title', LEVEL_TEXT[analysis.level]));
    banner.appendChild(el('p', '', analysis.advice));
    dmResult.appendChild(banner);

    // One card per flag that fired
    if (analysis.flags.length === 0) {
      dmResult.appendChild(el('p', '', 'No scam patterns found in this message.'));
    } else {
      dmResult.appendChild(el('h3', '', 'Red flags found (' + analysis.flags.length + ')'));
    }
    analysis.flags.forEach(function (flag) {
      var card = el('div', 'flag' + (flag.weight >= 4 ? ' strong' : ''));
      card.appendChild(el('h3', '', flag.title));
      card.appendChild(el('p', '', flag.why));

      var found = el('p', 'found', 'Found: ');
      flag.evidence.slice(0, 5).forEach(function (snippet, index) {
        if (index > 0) found.appendChild(document.createTextNode(', '));
        found.appendChild(el('q', '', snippet));
      });
      card.appendChild(found);
      dmResult.appendChild(card);
    });

    // The honest note, always shown
    dmResult.appendChild(el('p', 'note-box', analysis.note));
  }

  document.getElementById('dm-check').addEventListener('click', checkMessage);
  document.getElementById('dm-example').addEventListener('click', function () {
    dmBox.value = DM_EXAMPLE;
    checkMessage();
  });

  // Made up everyday scam messages so visitors can see how the tool works.
  var DM_EVERYDAY_EXAMPLES = {
    'dm-example-delivery':
      'DHL: Your parcel is on hold due to an unpaid customs fee of $1.99. ' +
      'Please pay within 24 hours to release it: http://dhl-redelivery.top/pay',
    'dm-example-job':
      'Hello dear, we are hiring for part-time online jobs. Earn $300 daily by completing simple tasks like liking videos. ' +
      'No experience needed. Contact our HR on WhatsApp. A small registration fee is required to start.',
    'dm-example-bank':
      'Dear customer, your bank account has been suspended due to unusual activity. ' +
      'Verify your identity immediately to avoid closure: https://bank-secure-verify.xyz and reply with the OTP you receive.',
    'dm-example-romance':
      'Good morning my dear love. I am stuck at the airport and my card was blocked. ' +
      'Please buy me two Google Play gift cards and send me the codes. I promise to pay you back soon, sweetheart.'
  };
  Object.keys(DM_EVERYDAY_EXAMPLES).forEach(function (buttonId) {
    var button = document.getElementById(buttonId);
    if (!button) return;
    button.addEventListener('click', function () {
      dmBox.value = DM_EVERYDAY_EXAMPLES[buttonId];
      checkMessage();
    });
  });
  document.getElementById('dm-clear').addEventListener('click', function () {
    dmBox.value = '';
    clear(dmResult);
    dmBox.focus();
  });

  // ---------------------------------------------------------------------------
  // Link checker
  // ---------------------------------------------------------------------------
  var CalmLinkCheck = window.CalmLinkCheck;
  var linkBox = document.getElementById('link-text');
  var linkResult = document.getElementById('link-result');

  // Made up examples. The lookalike and wrong-site names are not real services.
  var LINK_EXAMPLES = {
    'link-example-lookalike': 'https://paypa1.com/login',
    'link-example-brand': 'https://dhl.track-parcel.top/fee',
    'link-example-short': 'Your parcel is waiting: bit.ly/3xAmPl3'
  };

  var LINK_LEVEL_TEXT = {
    High: '\uD83D\uDED1 High risk',
    Medium: '\u26A0\uFE0F Medium risk',
    Low: '\u2139\uFE0F No warning signs found (not the same as safe)',
    invalid: '\u2753 Not a link we can read'
  };

  function checkLink() {
    var analysis = CalmLinkCheck.checkLink(linkBox.value);
    clear(linkResult);
    if (analysis.empty) return;

    var banner = el('div', 'status ' + (analysis.level === 'invalid' ? 'caution' : analysis.level.toLowerCase()));
    banner.appendChild(el('p', 'status-title', LINK_LEVEL_TEXT[analysis.level]));
    banner.appendChild(el('p', '', analysis.advice));
    linkResult.appendChild(banner);

    // The parts of the link, so the visitor can see where it would really go
    analysis.parts.forEach(function (part) {
      linkResult.appendChild(el('div', 'kv-label', part.label));
      linkResult.appendChild(el('div', 'kv-value', part.value));
    });

    if (analysis.level !== 'invalid') {
      if (analysis.flags.length === 0) {
        linkResult.appendChild(el('p', '', 'No warning signs found in the text of this link.'));
      } else {
        linkResult.appendChild(el('h3', '', 'Warning signs found (' + analysis.flags.length + ')'));
      }
      analysis.flags.forEach(function (flag) {
        var card = el('div', 'flag' + (flag.weight >= 4 ? ' strong' : ''));
        card.appendChild(el('h3', '', flag.title));
        card.appendChild(el('p', '', flag.why));
        if (flag.evidence.length) {
          var found = el('p', 'found', 'Found: ');
          flag.evidence.slice(0, 5).forEach(function (snippet, index) {
            if (index > 0) found.appendChild(document.createTextNode(', '));
            found.appendChild(el('q', '', snippet));
          });
          card.appendChild(found);
        }
        linkResult.appendChild(card);
      });
    }

    // The honest note, always shown
    linkResult.appendChild(el('p', 'note-box', analysis.note));
  }

  if (linkBox && linkResult && CalmLinkCheck) {
    document.getElementById('link-check').addEventListener('click', checkLink);
    Object.keys(LINK_EXAMPLES).forEach(function (buttonId) {
      document.getElementById(buttonId).addEventListener('click', function () {
        linkBox.value = LINK_EXAMPLES[buttonId];
        checkLink();
      });
    });
    document.getElementById('link-clear').addEventListener('click', function () {
      linkBox.value = '';
      clear(linkResult);
      linkBox.focus();
    });
  }

  // ---------------------------------------------------------------------------
  // Approval explainer
  // ---------------------------------------------------------------------------
  var CalmApproval = window.CalmApproval;
  var apBox = document.getElementById('ap-text');
  var apResult = document.getElementById('ap-result');

  // Invented examples. The spender address is made up; the checksum is real.
  var EX_SPENDER = '0x9f2B7c41D8e06A53b1c4F7a20d9e8B3C65A14F70';
  function padAddress(address) {
    return '0'.repeat(24) + address.toLowerCase().replace(/^0x/, '');
  }
  var EX_UNLIMITED = '0x095ea7b3' + padAddress(EX_SPENDER) + 'f'.repeat(64);
  var EX_NFT = '0xa22cb465' + padAddress(EX_SPENDER) + '0'.repeat(63) + '1';
  var EX_PERMIT = JSON.stringify({
    primaryType: 'Permit',
    domain: {
      name: 'Example Token',
      chainId: 1,
      verifyingContract: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'
    },
    message: {
      owner: '0x6B03d5e52bd30f86dAE3aa9C37D47c3b40dB9A4C',
      spender: EX_SPENDER,
      value: '1000000',
      nonce: 0,
      deadline: 1893456000
    }
  }, null, 2);

  var AP_LEVEL_TEXT = {
    high: '\uD83D\uDED1 ',
    caution: '\u26A0\uFE0F ',
    info: '\u2139\uFE0F ',
    unknown: '\uD83D\uDED1 ',
    error: '\u26A0\uFE0F '
  };

  function explainApproval() {
    var analysis = CalmApproval.explain(apBox.value);
    clear(apResult);
    if (analysis.kind === 'empty') return;

    var banner = el('div', 'status ' + analysis.level);
    var prefix = AP_LEVEL_TEXT[analysis.level] || '';
    banner.appendChild(el('p', 'status-title', prefix + analysis.title));
    if (analysis.lines[0]) banner.appendChild(el('p', '', analysis.lines[0]));
    apResult.appendChild(banner);

    if (analysis.lines.length > 1) {
      var list = el('ul', 'plain-list');
      analysis.lines.slice(1).forEach(function (line) {
        list.appendChild(el('li', '', line));
      });
      apResult.appendChild(list);
    }

    if (analysis.rows.length) {
      apResult.appendChild(el('h3', '', 'What is inside'));
      analysis.rows.forEach(function (row) {
        apResult.appendChild(el('div', 'kv-label', row.label));
        apResult.appendChild(el('div', 'kv-value', row.value));
      });
    }

    var notes = el('div', 'note-box');
    analysis.notes.forEach(function (note) {
      notes.appendChild(el('p', '', note));
    });
    apResult.appendChild(notes);
  }

  document.getElementById('ap-check').addEventListener('click', explainApproval);
  document.getElementById('ap-example-unlimited').addEventListener('click', function () {
    apBox.value = EX_UNLIMITED;
    explainApproval();
  });
  document.getElementById('ap-example-nft').addEventListener('click', function () {
    apBox.value = EX_NFT;
    explainApproval();
  });
  document.getElementById('ap-example-permit').addEventListener('click', function () {
    apBox.value = EX_PERMIT;
    explainApproval();
  });
  document.getElementById('ap-clear').addEventListener('click', function () {
    apBox.value = '';
    clear(apResult);
    apBox.focus();
  });

  // ---------------------------------------------------------------------------
  // Paste checks (logic in paste-checks.js). Every result uses the same shape:
  // { level, title, lines, rows, flags, notes }. Keys and secrets are already
  // masked by paste-checks.js, and we only ever draw text with textContent.
  // ---------------------------------------------------------------------------
  var CalmPasteChecks = window.CalmPasteChecks;

  var PASTE_ICON = {
    high: '\uD83D\uDED1 ',
    caution: '\u26A0\uFE0F ',
    info: '\u2139\uFE0F ',
    error: '\u26A0\uFE0F '
  };

  function drawPasteResult(container, result) {
    clear(container);
    if (!result || result.empty) return;

    var banner = el('div', 'status ' + (PASTE_ICON[result.level] ? result.level : 'info'));
    banner.appendChild(el('p', 'status-title', (PASTE_ICON[result.level] || '') + result.title));
    if (result.lines[0]) banner.appendChild(el('p', '', result.lines[0]));
    container.appendChild(banner);

    if (result.lines.length > 1) {
      var list = el('ul', 'plain-list');
      result.lines.slice(1).forEach(function (line) { list.appendChild(el('li', '', line)); });
      container.appendChild(list);
    }

    if (result.flags.length) {
      container.appendChild(el('h3', '', 'Red flags found (' + result.flags.length + ')'));
      result.flags.forEach(function (flag) {
        var card = el('div', 'flag' + (flag.strong ? ' strong' : ''));
        card.appendChild(el('h3', '', flag.title));
        card.appendChild(el('p', '', flag.why));
        if (flag.evidence.length) {
          var found = el('p', 'found', 'Found: ');
          flag.evidence.forEach(function (item, index) {
            if (index > 0) found.appendChild(document.createTextNode(', '));
            found.appendChild(el('q', '', item));
          });
          card.appendChild(found);
        }
        container.appendChild(card);
      });
    }

    if (result.rows.length) {
      container.appendChild(el('h3', '', 'What is inside'));
      result.rows.forEach(function (row) {
        container.appendChild(el('div', 'kv-label', row.label));
        container.appendChild(el('div', 'kv-value', row.value));
      });
    }

    if (result.notes.length) {
      var notes = el('div', 'note-box');
      result.notes.forEach(function (note) { notes.appendChild(el('p', '', note)); });
      container.appendChild(notes);
    }
  }

  // Wire one tool: a text box, a check button, example buttons and a clear button.
  function wirePasteTool(prefix, analyse, examples) {
    var box = document.getElementById(prefix + '-text');
    var out = document.getElementById(prefix + '-result');
    if (!box || !out) return;
    function run() { drawPasteResult(out, analyse(box.value)); }
    document.getElementById(prefix + '-check').addEventListener('click', run);
    Object.keys(examples).forEach(function (buttonId) {
      document.getElementById(buttonId).addEventListener('click', function () {
        box.value = examples[buttonId];
        run();
      });
    });
    document.getElementById(prefix + '-clear').addEventListener('click', function () {
      box.value = '';
      clear(out);
      box.focus();
    });
  }

  // Examples. Nothing here runs: they are plain text for the tools to read.
  // The note copies the worm's trick in harmless form. The key is the
  // public example from the NIP-19 docs, so it belongs to nobody.
  var PASTE_EXAMPLES = {
    note: 'gm \u26A1 javas&#99;ript:fetch(\'//blossom.primal.net/6eae344c365cf16df34245fe0f0931b5d0288ff4284f3249cc7609d0ed06c20b\')//https://player.twitch.tv/?channel=demo\n' +
      'Claim your free sats at pr\u0456mal\u200B.net',
    keys: 'Here is my settings backup for support:\n{"relays":["wss://relay.damus.io"],"key":"nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"}',
    follows: JSON.stringify({
      kind: 3,
      created_at: 1765900000,
      tags: [['p', '7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e']],
      content: ''
    }, null, 2),
    profile: JSON.stringify({
      kind: 0,
      created_at: 1765900000,
      tags: [],
      content: JSON.stringify({ name: 'Calm in chaos', about: 'Crypto safety', lud16: 'tips@example.com' })
    }, null, 2),
    bunker: 'bunker://83f3b2ae6aa368e8275397b9c26cf550101d63ebaab900d19dd4a4429f5ad8f5?relay=wss%3A%2F%2Frelay.example.com&secret=demo-only-secret&perms=sign_event%2Cnip44_decrypt',
  };

  if (CalmPasteChecks) {
    wirePasteTool('nn', CalmPasteChecks.inspectNote, { 'nn-example': PASTE_EXAMPLES.note });
    wirePasteTool('nk', CalmPasteChecks.findKeys, { 'nk-example': PASTE_EXAMPLES.keys });
    wirePasteTool('nw', CalmPasteChecks.explainNwc, {});
    wirePasteTool('ns', CalmPasteChecks.explainSigningRequest, { 'ns-example-follows': PASTE_EXAMPLES.follows, 'ns-example-profile': PASTE_EXAMPLES.profile });
    wirePasteTool('nl', CalmPasteChecks.explainSignerLink, { 'nl-example-bunker': PASTE_EXAMPLES.bunker });
  }

  // The message checker and the link checker live inside the Scam checker tab.
  var SCAM_SUB_IDS = ['message-check', 'link-checker'];
  var currentScamSub = SCAM_SUB_IDS[0];

  function showScamSub(id) {
    if (SCAM_SUB_IDS.indexOf(id) === -1) id = currentScamSub;
    currentScamSub = id;
    SCAM_SUB_IDS.forEach(function (subId) {
      var panel = document.getElementById(subId);
      if (panel) panel.hidden = subId !== id;
    });
    document.querySelectorAll('#dm-checker .sub-nav .sub-tab').forEach(function (link) {
      if (link.getAttribute('aria-controls') === id) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  }

  document.querySelectorAll('#dm-checker .sub-nav .sub-tab').forEach(function (link) {
    link.addEventListener('click', function (event) {
      event.preventDefault();
      var id = link.getAttribute('aria-controls');
      showScamSub(id);
      if (history.replaceState) history.replaceState(null, '', '#' + id);
      else location.hash = id;
    });
  });

  // The five paste checks live inside one tab. Each has its own link, such as
  // #key-leak, which opens the Paste checks tab with that tool showing.
  var PASTE_SUB_IDS = ['hidden-code', 'key-leak', 'wallet-link', 'signing-request', 'signer-link'];

  var currentPasteSub = PASTE_SUB_IDS[0];

  function showPasteSub(id) {
    if (PASTE_SUB_IDS.indexOf(id) === -1) id = currentPasteSub;
    currentPasteSub = id;
    PASTE_SUB_IDS.forEach(function (subId) {
      var panel = document.getElementById(subId);
      if (panel) panel.hidden = subId !== id;
    });
    document.querySelectorAll('#paste-checks .sub-nav .sub-tab').forEach(function (link) {
      if (link.getAttribute('aria-controls') === id) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  }

  document.querySelectorAll('#paste-checks .sub-nav .sub-tab').forEach(function (link) {
    link.addEventListener('click', function (event) {
      event.preventDefault();
      var id = link.getAttribute('aria-controls');
      showPasteSub(id);
      if (history.replaceState) history.replaceState(null, '', '#' + id);
      else location.hash = id;
    });
  });

  // ---------------------------------------------------------------------------
  // Tabs: with JavaScript, show one tool at a time. Hash links still work.
  // Without JavaScript, every section stays visible and the nav just scrolls.
  // ---------------------------------------------------------------------------
  var PANEL_IDS = ['address-checker', 'dm-checker', 'approval-explainer', 'paste-checks', 'red-flags', 'tools'];

  function showPanel(id) {
    var subId = null;
    var scamSubId = null;
    if (PASTE_SUB_IDS.indexOf(id) !== -1) { subId = id; id = 'paste-checks'; }
    if (SCAM_SUB_IDS.indexOf(id) !== -1) { scamSubId = id; id = 'dm-checker'; }
    if (PANEL_IDS.indexOf(id) === -1) id = 'address-checker';
    if (id === 'paste-checks') showPasteSub(subId);
    if (id === 'dm-checker') showScamSub(scamSubId);
    document.body.classList.add('tabbed');
    PANEL_IDS.forEach(function (panelId) {
      var panel = document.getElementById(panelId);
      var selected = panelId === id;
      if (panel) panel.hidden = !selected;
    });
    document.querySelectorAll('.tool-nav [role="tab"]').forEach(function (tab) {
      var selected = tab.getAttribute('aria-controls') === id;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.tabIndex = selected ? 0 : -1;
      // On narrow phones the tab bar scrolls sideways: bring the chosen tab into view.
      var nav = tab.parentNode;
      if (selected && nav && nav.scrollWidth > nav.clientWidth) {
        nav.scrollLeft = Math.max(0, tab.offsetLeft - nav.offsetLeft - 16);
      }
    });
    var skip = document.querySelector('.skip-link');
    if (skip) skip.setAttribute('href', '#' + id);
  }

  document.querySelectorAll('.tool-nav [role="tab"]').forEach(function (tab) {
    tab.addEventListener('click', function (event) {
      event.preventDefault();
      var id = tab.getAttribute('aria-controls');
      showPanel(id);
      if (history.replaceState) history.replaceState(null, '', '#' + id);
      else location.hash = id;
    });
    tab.addEventListener('keydown', function (event) {
      var tabs = Array.prototype.slice.call(document.querySelectorAll('.tool-nav [role="tab"]'));
      var index = tabs.indexOf(tab);
      var next = -1;
      if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      if (next >= 0) {
        event.preventDefault();
        tabs[next].focus();
        tabs[next].click();
      }
    });
  });
  window.addEventListener('hashchange', function () {
    var id = location.hash.replace(/^#/, '');
    if (PANEL_IDS.indexOf(id) !== -1 || PASTE_SUB_IDS.indexOf(id) !== -1 || SCAM_SUB_IDS.indexOf(id) !== -1) showPanel(id);
  });
  showPanel(location.hash.replace(/^#/, '') || 'address-checker');
})();
