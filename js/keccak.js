/*
 * keccak.js
 * ---------
 * A small, readable Keccak-256 hash (the hash Ethereum uses).
 * We need it for ONE job: checking the EIP-55 "mixed case" checksum on
 * Ethereum style addresses (0x...). A typo in a checksummed address
 * changes the capital letters, and this lets us notice.
 *
 * IMPORTANT: Ethereum's Keccak-256 is NOT the same as the final NIST SHA3-256.
 * They differ only by one padding byte (0x01 here, 0x06 in SHA3).
 *
 * This file was written for this project (MIT licence, see LICENSE).
 * It uses BigInt so each 64 bit "lane" fits in one number. It is not built
 * for speed, only for clarity. It is plenty fast for a 40 character address.
 *
 * Works in the browser (window.CalmKeccak) and in Node (require).
 */
(function () {
  'use strict';

  // 64 bit mask. BigInt has no fixed size, so we trim results with this.
  var MASK = (1n << 64n) - 1n;

  // Round constants: one per round, 24 rounds.
  var ROUND_CONSTANTS = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];

  // How far each lane is rotated, and where it moves to (the "rho" and "pi" steps).
  var ROTATIONS = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
  var LANE_ORDER = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

  // Rotate a 64 bit number left by n bits.
  function rotateLeft(x, n) {
    var shift = BigInt(n);
    return ((x << shift) | (x >> (64n - shift))) & MASK;
  }

  // The core scrambling function. "state" is 25 lanes (5 x 5 grid).
  function keccakF(state) {
    var column = new Array(5);
    for (var round = 0; round < 24; round++) {
      // Step 1 (theta): mix each column into its neighbours.
      var i, j;
      for (i = 0; i < 5; i++) {
        column[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
      }
      for (i = 0; i < 5; i++) {
        var t = column[(i + 4) % 5] ^ rotateLeft(column[(i + 1) % 5], 1);
        for (j = 0; j < 25; j += 5) state[j + i] ^= t;
      }
      // Steps 2 and 3 (rho and pi): rotate lanes and move them around.
      var carry = state[1];
      for (i = 0; i < 24; i++) {
        var target = LANE_ORDER[i];
        var saved = state[target];
        state[target] = rotateLeft(carry, ROTATIONS[i]);
        carry = saved;
      }
      // Step 4 (chi): combine neighbours in each row.
      for (j = 0; j < 25; j += 5) {
        for (i = 0; i < 5; i++) column[i] = state[j + i];
        for (i = 0; i < 5; i++) {
          state[j + i] ^= (~column[(i + 1) % 5] & MASK) & column[(i + 2) % 5];
        }
      }
      // Step 5 (iota): add the round constant.
      state[0] ^= ROUND_CONSTANTS[round];
    }
  }

  // Turn text into bytes (UTF-8). Addresses are plain ASCII so this is simple.
  function toBytes(input) {
    if (typeof input === 'string') return new TextEncoder().encode(input);
    return input; // already a Uint8Array
  }

  // Main function: returns the 32 byte hash as a Uint8Array.
  function keccak256(input) {
    var bytes = toBytes(input);
    var RATE = 136; // bytes absorbed per block for a 256 bit hash

    // Padding: add 0x01, then zeros, and set the top bit of the last byte.
    var paddedLength = Math.ceil((bytes.length + 1) / RATE) * RATE;
    var padded = new Uint8Array(paddedLength);
    padded.set(bytes);
    padded[bytes.length] ^= 0x01;
    padded[paddedLength - 1] ^= 0x80;

    var state = new Array(25).fill(0n);

    // Absorb the message one block at a time.
    for (var offset = 0; offset < paddedLength; offset += RATE) {
      for (var lane = 0; lane < RATE / 8; lane++) {
        var value = 0n;
        for (var b = 7; b >= 0; b--) {
          value = (value << 8n) | BigInt(padded[offset + lane * 8 + b]); // little endian
        }
        state[lane] ^= value;
      }
      keccakF(state);
    }

    // Squeeze out the first 32 bytes.
    var out = new Uint8Array(32);
    for (var k = 0; k < 32; k++) {
      var laneValue = state[Math.floor(k / 8)];
      out[k] = Number((laneValue >> BigInt(8 * (k % 8))) & 0xffn);
    }
    return out;
  }

  // Same thing, but as a lowercase hex string (handy for testing).
  function keccak256Hex(input) {
    return Array.from(keccak256(input)).map(function (b) {
      return b.toString(16).padStart(2, '0');
    }).join('');
  }

  var api = { keccak256: keccak256, keccak256Hex: keccak256Hex };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.CalmKeccak = api;
})();
