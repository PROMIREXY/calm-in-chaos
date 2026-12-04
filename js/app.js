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
  document.getElementById('dm-clear').addEventListener('click', function () {
    dmBox.value = '';
    clear(dmResult);
    dmBox.focus();
  });
})();
