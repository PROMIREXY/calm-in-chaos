/*
 * approval.js
 * -----------
 * The brain of the Approval explainer.
 * Paste transaction data (a hex string starting with 0x) or a signing request
 * (JSON). This file tells you, in plain words, what a few common actions do.
 *
 * Two important promises:
 *   1. If we do not recognise the data, we say so. We never guess.
 *   2. We never say a request is "safe". Even a familiar action can be
 *      dangerous if it is sent to the wrong contract or the wrong spender.
 *
 * No page code in here, so it runs in the browser and in Node for tests.
 *
 *   explain(text)              -> one result object (auto detects hex or JSON)
 *   explainCalldata(hex)       -> result for a 0x... data field
 *   explainTypedData(object)   -> result for an EIP 712 signing request
 */
(function () {
  'use strict';

  var Keccak = typeof require === 'function' ? require('./keccak.js') : window.CalmKeccak;

  var U256_MAX = (1n << 256n) - 1n;
  var U160_MAX = (1n << 160n) - 1n;
  var ZERO_ADDR = '0x0000000000000000000000000000000000000000';

  // A number this large is treated as "unlimited". Many tokens use the maximum
  // uint256 value, or any value with the top bit set, as an infinite allowance.
  function isUnlimited(value, type) {
    if (value === null || value === undefined) return false;
    if (type === 'uint160') return value === U160_MAX;
    return value >= (1n << 255n);
  }

  function amountText(value, type) {
    if (value === 0n) return 'zero';
    if (isUnlimited(value, type)) return 'UNLIMITED (the maximum possible amount)';
    return value.toString() + ' raw units';
  }

  // Unix timestamps (seconds) to a short UTC date, or a plain explanation.
  function whenText(value) {
    if (value === 0n) return 'a time of zero, which means it is not set or expires at once';
    if (value >= (1n << 64n)) return 'no expiry';
    var ms = Number(value) * 1000;
    if (!isFinite(ms) || ms > 8.64e15) return 'no expiry';
    return new Date(ms).toISOString().slice(0, 10) + ' (UTC)';
  }

  // EIP 55 mixed case checksum, same idea as in address.js.
  function toChecksumAddress(address) {
    var lower = String(address).toLowerCase().replace(/^0x/, '');
    if (!/^[0-9a-f]{40}$/.test(lower)) return String(address);
    var hash = Keccak.keccak256Hex(lower);
    var result = '0x';
    for (var i = 0; i < 40; i++) {
      result += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
    }
    return result;
  }

  function formatAddress(address) {
    var text = String(address);
    if (!/^0x[0-9a-fA-F]{40}$/.test(text)) return text;
    return toChecksumAddress(text);
  }

  // ---------------------------------------------------------------------------
  // Known function codes (the first 4 bytes of keccak256(signature)).
  // t = types of the fixed arguments, l = plain labels for the result table.
  // dyn = true means extra bytes at the end are expected (a dynamic argument
  // such as "bytes"), so we do not warn about them.
  // ---------------------------------------------------------------------------
  var CALLS = {
    '095ea7b3': { kind: 'approve', name: 'approve', sig: 'approve(address,uint256)', types: ['address', 'uint256'], labels: ['Spender', 'Amount (or NFT token ID)'] },
    'a9059cbb': { kind: 'transfer', name: 'transfer', sig: 'transfer(address,uint256)', types: ['address', 'uint256'], labels: ['Recipient', 'Amount'] },
    '23b872dd': { kind: 'transferFrom', name: 'transferFrom', sig: 'transferFrom(address,address,uint256)', types: ['address', 'address', 'uint256'], labels: ['From', 'To', 'Amount (or NFT token ID)'] },
    'a22cb465': { kind: 'setApprovalForAll', name: 'setApprovalForAll', sig: 'setApprovalForAll(address,bool)', types: ['address', 'bool'], labels: ['Operator', 'Approved'] },
    '39509351': { kind: 'increaseAllowance', name: 'increaseAllowance', sig: 'increaseAllowance(address,uint256)', types: ['address', 'uint256'], labels: ['Spender', 'Amount added'] },
    'a457c2d7': { kind: 'decreaseAllowance', name: 'decreaseAllowance', sig: 'decreaseAllowance(address,uint256)', types: ['address', 'uint256'], labels: ['Spender', 'Amount removed'] },
    'd505accf': { kind: 'permit', name: 'permit', sig: 'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', types: ['address', 'address', 'uint256', 'uint256', 'uint8', 'bytes32', 'bytes32'], labels: ['Owner', 'Spender', 'Value', 'Deadline', 'v', 'r', 's'] },
    '42842e0e': { kind: 'safeTransferFrom', name: 'safeTransferFrom', sig: 'safeTransferFrom(address,address,uint256)', types: ['address', 'address', 'uint256'], labels: ['From', 'To', 'NFT token ID'] },
    'b88d4fde': { kind: 'safeTransferFrom', name: 'safeTransferFrom', sig: 'safeTransferFrom(address,address,uint256,bytes)', types: ['address', 'address', 'uint256'], labels: ['From', 'To', 'NFT token ID'], dynamic: true },
    'f242432a': { kind: 'safeTransferFrom1155', name: 'safeTransferFrom (ERC1155)', sig: 'safeTransferFrom(address,address,uint256,uint256,bytes)', types: ['address', 'address', 'uint256', 'uint256'], labels: ['From', 'To', 'Token ID', 'Amount'], dynamic: true },
    '87517c45': { kind: 'permit2Approve', name: 'approve (Permit2)', sig: 'approve(address,address,uint160,uint48)', types: ['address', 'address', 'uint160', 'uint48'], labels: ['Token', 'Spender', 'Amount', 'Expiration'] },
    'f2fde38b': { kind: 'transferOwnership', name: 'transferOwnership', sig: 'transferOwnership(address)', types: ['address'], labels: ['New owner'] }
  };

  function decodeWord(type, word) {
    if (type === 'address') {
      return /^0{24}/.test(word) ? { value: '0x' + word.slice(24) } : { bad: true };
    }
    if (type === 'bool') {
      if (word === '0'.repeat(64)) return { value: false };
      if (word === '0'.repeat(63) + '1') return { value: true };
      return { bad: true };
    }
    if (type === 'bytes32') return { value: '0x' + word };
    var bits = { uint8: 8n, uint48: 48n, uint160: 160n, uint256: 256n }[type];
    if (!bits) return { bad: true };
    var value = BigInt('0x' + word);
    return (value >> bits) === 0n ? { value: value } : { bad: true };
  }

  var NOTE_CONTRACT = 'The data does not show which contract it is sent to. Check the contract address in your wallet and confirm it is the token or site you expect.';
  var NOTE_ADDR = 'Read the full address, not just the first and last few characters, and compare it with the official site.';
  var NOTE_DEC = 'Amounts are raw units. Divide by 10 to the power of the token decimals to get the normal number (USDT and USDC use 6, most others use 18).';
  var NOTE_NOT_SAFE = 'This tool only explains common actions. It never says a request is safe. A familiar action sent to the wrong contract, or with the wrong spender, can still take your funds.';

  function emptyResult() {
    return {
      kind: 'empty',
      recognized: false,
      level: 'info',
      unlimited: false,
      title: '',
      lines: [],
      notes: [NOTE_NOT_SAFE],
      rows: [],
      error: ''
    };
  }

  function errorResult(message) {
    return {
      kind: 'error',
      recognized: false,
      level: 'error',
      unlimited: false,
      title: 'Could not read this',
      lines: [message],
      notes: [NOTE_NOT_SAFE],
      rows: [],
      error: message
    };
  }

  function unknownCalldata(selector) {
    return {
      kind: 'unknown',
      recognized: false,
      level: 'unknown',
      unlimited: false,
      selector: selector,
      title: 'Unknown action. Do not sign it.',
      lines: [
        'The function code is 0x' + selector + ', which this tool does not recognise.',
        'It may be a legitimate action we do not cover, such as a swap, a mint or a stake. It may also be hiding something. If you cannot confirm what it does from the official site and your wallet, do not sign.'
      ],
      notes: [NOTE_CONTRACT, NOTE_NOT_SAFE],
      rows: [{ label: 'Function code', value: '0x' + selector }],
      error: ''
    };
  }

  function displayValue(arg) {
    if (arg.type === 'address') return formatAddress(arg.value);
    if (typeof arg.value === 'bigint') return arg.value.toString();
    return String(arg.value);
  }

  function warnZero(lines, address) {
    if (address === ZERO_ADDR) {
      lines.push('Warning: this is the zero address, a burn address. Anything sent there is lost for good.');
    }
  }

  function explainCalldata(raw) {
    var hex = String(raw === undefined || raw === null ? '' : raw).trim().replace(/\s+/g, '');
    if (hex === '') return emptyResult();
    if (/^0x/i.test(hex)) hex = hex.slice(2);
    if (!/^[0-9a-fA-F]+$/.test(hex)) {
      return errorResult('This is not hex data. Paste only the data field, starting with 0x.');
    }
    if (hex.length % 2) {
      return errorResult('There is an odd number of hex characters, so some data is missing.');
    }
    if (hex.length < 8) {
      return errorResult('This is too short. Transaction data needs at least 4 bytes.');
    }

    hex = hex.toLowerCase();
    var selector = hex.slice(0, 8);
    var body = hex.slice(8);
    var def = CALLS[selector];
    if (!def) return unknownCalldata(selector);

    if (body.length < def.types.length * 64) {
      return errorResult(
        'The data is cut short for ' + def.name + '. It should have ' + def.types.length +
        ' blocks of 64 characters after the function code. Copy the whole data field.'
      );
    }

    var args = [];
    for (var i = 0; i < def.types.length; i++) {
      var decoded = decodeWord(def.types[i], body.slice(i * 64, i * 64 + 64));
      if (decoded.bad) {
        return errorResult(
          'Block ' + (i + 1) + ' does not fit the type ' + def.types[i] +
          ', so this data is malformed. Do not sign it.'
        );
      }
      args.push({ type: def.types[i], label: def.labels[i], value: decoded.value });
    }

    var extra = body.length > def.types.length * 64 && !def.dynamic;
    var valueAt = function (index) { return args[index].value; };
    var addressAt = function (index) { return formatAddress(valueAt(index)); };

    var level = 'caution';
    var title = '';
    var lines = [];
    var notes = [NOTE_CONTRACT, NOTE_ADDR, NOTE_NOT_SAFE];
    var unlimited = false;

    switch (selector) {
      case '095ea7b3':
        if (valueAt(1) === 0n) {
          level = 'info';
          title = 'Sets a spending allowance to zero';
          lines = [
            'Sets the allowance of ' + addressAt(0) + ' to zero, so that address should no longer be able to spend this token.',
            'This only applies to the contract this call is sent to. Confirm that contract in your wallet before you sign.'
          ];
        } else {
          unlimited = isUnlimited(valueAt(1), 'uint256');
          level = unlimited ? 'high' : 'caution';
          title = unlimited ? 'Unlimited spending permission' : 'Spending permission';
          lines = [
            'Lets ' + addressAt(0) + ' spend your tokens, up to ' + amountText(valueAt(1), 'uint256') + '.',
            'Nothing moves right now. But that address can take the tokens at any time later, without asking you again.',
            'If this is an NFT contract, the number is a token ID and this lets that address take that one NFT.'
          ];
          notes.push(NOTE_DEC);
        }
        break;

      case 'a9059cbb':
        title = 'Sends tokens right now';
        lines = ['Sends ' + amountText(valueAt(1), 'uint256') + ' to ' + addressAt(0) + '. This happens as soon as you confirm and cannot be reversed.'];
        warnZero(lines, valueAt(0));
        notes.push(NOTE_DEC);
        break;

      case '23b872dd':
        title = 'Moves tokens from one address to another';
        lines = [
          'Moves ' + amountText(valueAt(2), 'uint256') + ' from ' + addressAt(0) + ' to ' + addressAt(1) + '.',
          'This only works if the sender already gave permission. If the number is an NFT token ID, it moves that NFT.'
        ];
        warnZero(lines, valueAt(1));
        notes.push(NOTE_DEC);
        break;

      case 'a22cb465':
        if (valueAt(1) === true) {
          level = 'high';
          title = 'Control of ALL your NFTs in this collection';
          lines = [
            'Gives ' + addressAt(0) + ' permission to move every NFT you own in this collection, now and in the future.',
            'Only approve this for a marketplace you chose yourself. Drainer sites ask for exactly this.'
          ];
        } else {
          level = 'info';
          title = 'Removes an NFT operator permission';
          lines = [
            'Turns off the permission of ' + addressAt(0) + ' over your NFTs in this collection.',
            'This only applies to the contract this call is sent to. Confirm that contract in your wallet before you sign.'
          ];
        }
        break;

      case '39509351':
        unlimited = isUnlimited(valueAt(1), 'uint256');
        level = unlimited ? 'high' : 'caution';
        title = unlimited ? 'Unlimited spending permission' : 'Raises a spending permission';
        lines = [
          'Raises what ' + addressAt(0) + ' can spend by ' + amountText(valueAt(1), 'uint256') + '.',
          'Nothing moves right now, but that address can take the tokens later.'
        ];
        notes.push(NOTE_DEC);
        break;

      case 'a457c2d7':
        level = 'info';
        title = 'Lowers a spending permission';
        lines = [
          'Lowers what ' + addressAt(0) + ' can spend by ' + amountText(valueAt(1), 'uint256') + '.',
          'This only applies to the contract this call is sent to. Confirm that contract in your wallet before you sign.'
        ];
        break;

      case 'd505accf':
        unlimited = isUnlimited(valueAt(2), 'uint256');
        level = unlimited ? 'high' : 'caution';
        title = unlimited ? 'Unlimited spending permission by signature' : 'Spending permission by signature';
        lines = [
          'Uses a signed permit so that ' + addressAt(1) + ' can spend ' + amountText(valueAt(2), 'uint256') + ' of tokens owned by ' + addressAt(0) + '.',
          'The permit is valid until ' + whenText(valueAt(3)) + '.',
          'A permit signature costs no gas and shows no transaction, but the permission is real.'
        ];
        notes.push(NOTE_DEC);
        break;

      case '42842e0e':
      case 'b88d4fde':
        title = 'Moves an NFT';
        lines = ['Moves NFT number ' + valueAt(2).toString() + ' from ' + addressAt(0) + ' to ' + addressAt(1) + '.'];
        warnZero(lines, valueAt(1));
        break;

      case 'f242432a':
        title = 'Moves tokens (ERC1155)';
        lines = ['Moves ' + valueAt(3).toString() + ' of token ID ' + valueAt(2).toString() + ' from ' + addressAt(0) + ' to ' + addressAt(1) + '.'];
        warnZero(lines, valueAt(1));
        break;

      case '87517c45':
        unlimited = isUnlimited(valueAt(2), 'uint160');
        level = unlimited ? 'high' : 'caution';
        title = unlimited ? 'Unlimited permission through Permit2' : 'Permission through Permit2';
        lines = [
          'Lets ' + addressAt(1) + ' spend ' + amountText(valueAt(2), 'uint160') + ' of the token at ' + addressAt(0) + ', until ' + whenText(valueAt(3)) + '.',
          'Nothing moves right now, but that address can take the tokens later.'
        ];
        notes.push(NOTE_DEC);
        break;

      case 'f2fde38b':
        level = 'high';
        title = 'Hands over control of a contract';
        lines = [
          'Makes ' + addressAt(0) + ' the new owner of the contract this is sent to. The owner can often change rules or take funds.',
          'If you did not expect to give up ownership, do not sign.'
        ];
        warnZero(lines, valueAt(0));
        break;
    }

    if (extra) lines.push('This data has extra bytes at the end that this tool does not explain. Be careful.');

    var rows = [{ label: 'Function', value: def.sig }];
    for (var r = 0; r < args.length; r++) {
      rows.push({ label: args[r].label, value: displayValue(args[r]) });
    }

    return {
      kind: def.kind,
      recognized: true,
      level: level,
      unlimited: unlimited,
      selector: selector,
      signature: def.sig,
      title: title,
      lines: lines,
      notes: notes,
      rows: rows,
      args: args,
      error: ''
    };
  }

  function toBig(value) {
    try {
      if (typeof value === 'bigint') return value;
      if (value === '' || value === null || value === undefined) return null;
      return BigInt(String(value));
    } catch (err) {
      return null;
    }
  }

  function typedAmount(value, type) {
    var big = toBig(value);
    if (big === null) return String(value);
    return isUnlimited(big, type || 'uint256') ? 'UNLIMITED (the maximum possible amount)' : big.toString() + ' raw units';
  }

  function typedUnlimited(value, type) {
    var big = toBig(value);
    return big !== null && isUnlimited(big, type || 'uint256');
  }

  function unknownTyped(primaryType) {
    return {
      kind: 'unknown',
      recognized: false,
      level: 'unknown',
      unlimited: false,
      primaryType: primaryType,
      title: 'Signing request we do not recognise. Do not sign it.',
      lines: [
        'We do not know the type ' + primaryType + '. It may be harmless, but we cannot tell you what it does, and we will not guess.',
        'If you cannot confirm what it does from the official site and your wallet, do not sign.'
      ],
      notes: [NOTE_NOT_SAFE, NOTE_ADDR],
      rows: [{ label: 'Request type', value: String(primaryType) }],
      error: ''
    };
  }

  function explainTypedData(object) {
    if (!object || typeof object !== 'object' || Array.isArray(object)) {
      return errorResult('This JSON does not look like a signing request, because it has no primaryType.');
    }

    // Some wallets wrap the hex data in a JSON object. If there is no signing
    // type, but there is a data or input field, treat it as transaction data.
    if (!object.primaryType) {
      var wrapped = object.data || object.input;
      if (typeof wrapped === 'string' && /^0x[0-9a-fA-F]+/i.test(wrapped.trim())) {
        return explainCalldata(wrapped);
      }
      return errorResult('This JSON does not look like a signing request, because it has no primaryType.');
    }

    var primaryType = String(object.primaryType);
    var message = object.message || {};
    var domain = object.domain || {};
    var rows = [];
    if (domain.name) rows.push({ label: 'Requested by', value: String(domain.name) });
    if (domain.verifyingContract) rows.push({ label: 'Contract', value: formatAddress(domain.verifyingContract) });
    if (domain.chainId !== undefined) rows.push({ label: 'Chain ID', value: String(domain.chainId) });
    rows.push({ label: 'Request type', value: primaryType });

    var notes = [
      'Signing costs no gas and shows no transaction, but the permission is real. Only sign requests you started yourself on a site you reached by your own bookmark.',
      NOTE_ADDR,
      NOTE_NOT_SAFE
    ];

    var level = 'high';
    var title = '';
    var lines = [];
    var unlimited = false;
    var kind = 'unknown';

    if (primaryType === 'Permit' && message.allowed !== undefined) {
      // DAI style permit: a yes or no, not an amount.
      kind = 'permit';
      if (message.allowed) {
        level = 'high';
        unlimited = true;
        title = 'Unlimited spending permission by signature';
        lines = ['Lets ' + formatAddress(message.spender) + ' spend ALL of your tokens of this kind, until ' + whenText(toBig(message.expiry) || 0n) + '.'];
      } else {
        level = 'info';
        title = 'Removes a spending permission by signature';
        lines = [
          'Turns off the permission of ' + formatAddress(message.spender) + ' to spend this token.',
          'Confirm the contract and the spender before you sign.'
        ];
      }
    } else if (primaryType === 'Permit' && message.spender !== undefined) {
      // ERC 2612 permit: owner, spender, value, deadline.
      kind = 'permit';
      unlimited = typedUnlimited(message.value);
      level = unlimited ? 'high' : 'caution';
      title = unlimited ? 'Unlimited spending permission by signature' : 'Spending permission by signature';
      lines = [
        'Lets ' + formatAddress(message.spender) + ' spend up to ' + typedAmount(message.value) + ' of the token at the contract above.',
        'It is valid until ' + (toBig(message.deadline) === null ? String(message.deadline) : whenText(toBig(message.deadline))) + '.'
      ];
    } else if (primaryType === 'PermitSingle' && message.details) {
      kind = 'permit2';
      var details = message.details;
      unlimited = typedUnlimited(details.amount, 'uint160');
      level = unlimited ? 'high' : 'caution';
      title = unlimited ? 'Unlimited permission through Permit2' : 'Permission through Permit2';
      lines = [
        'Lets ' + formatAddress(message.spender) + ' spend up to ' + typedAmount(details.amount, 'uint160') + ' of the token at ' + formatAddress(details.token) + '.',
        'The permission lasts until ' + (toBig(details.expiration) === null ? String(details.expiration) : whenText(toBig(details.expiration))) +
          '. The signature itself is valid until ' + (toBig(message.sigDeadline) === null ? String(message.sigDeadline) : whenText(toBig(message.sigDeadline))) + '.'
      ];
    } else if (primaryType === 'PermitBatch' && Array.isArray(message.details)) {
      kind = 'permit2';
      unlimited = message.details.some(function (item) { return typedUnlimited(item.amount, 'uint160'); });
      level = unlimited ? 'high' : 'caution';
      title = 'Permission for several tokens at once';
      lines = ['Lets ' + formatAddress(message.spender) + ' spend ' + message.details.length + ' different tokens:'].concat(
        message.details.map(function (item) {
          return 'Token ' + formatAddress(item.token) + ', up to ' + typedAmount(item.amount, 'uint160') + ', until ' +
            (toBig(item.expiration) === null ? String(item.expiration) : whenText(toBig(item.expiration)));
        })
      );
    } else if (primaryType === 'PermitTransferFrom' && message.permitted) {
      kind = 'permit2';
      unlimited = typedUnlimited(message.permitted.amount);
      level = unlimited ? 'high' : 'caution';
      title = 'Lets a contract pull your tokens';
      lines = [
        'Lets ' + formatAddress(message.spender) + ' pull up to ' + typedAmount(message.permitted.amount) +
          ' of the token at ' + formatAddress(message.permitted.token) + ' from your wallet, valid until ' +
          (toBig(message.deadline) === null ? String(message.deadline) : whenText(toBig(message.deadline))) + '.'
      ];
    } else if (primaryType === 'PermitBatchTransferFrom' && Array.isArray(message.permitted)) {
      kind = 'permit2';
      unlimited = message.permitted.some(function (item) { return typedUnlimited(item.amount); });
      level = unlimited ? 'high' : 'caution';
      title = 'Lets a contract pull several of your tokens';
      lines = ['Lets ' + formatAddress(message.spender) + ' pull these tokens from your wallet:'].concat(
        message.permitted.map(function (item) {
          return 'Token ' + formatAddress(item.token) + ', up to ' + typedAmount(item.amount);
        })
      );
    } else if (primaryType === 'OrderComponents' || primaryType === 'BulkOrder') {
      kind = 'marketplaceOrder';
      level = 'caution';
      title = 'Marketplace order';
      lines = [
        'This signs an order that anyone can fill on the marketplace.',
        'Check carefully what you give and what you receive. Scam orders offer your NFTs or tokens for almost nothing.'
      ];
    } else {
      return unknownTyped(primaryType);
    }

    return {
      kind: kind,
      recognized: true,
      level: level,
      unlimited: unlimited,
      primaryType: primaryType,
      title: title,
      lines: lines,
      notes: notes,
      rows: rows,
      error: ''
    };
  }

  function explain(input) {
    if (input !== null && typeof input === 'object' && !Array.isArray(input)) {
      return explainTypedData(input);
    }
    var text = String(input === undefined || input === null ? '' : input).trim();
    if (text === '') return emptyResult();
    if (text.charAt(0) === '{') {
      var parsed;
      try {
        parsed = JSON.parse(text);
      } catch (err) {
        return errorResult('This looks like JSON but could not be read. Copy the whole signing request, from the first brace to the last.');
      }
      return explainTypedData(parsed);
    }
    return explainCalldata(text);
  }

  var api = {
    explain: explain,
    explainCalldata: explainCalldata,
    explainTypedData: explainTypedData,
    isUnlimited: isUnlimited,
    toChecksumAddress: toChecksumAddress,
    CALLS: CALLS,
    NOTE_NOT_SAFE: NOTE_NOT_SAFE
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmApproval = api;
})();
