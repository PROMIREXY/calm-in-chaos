/*
 * Refreshes the offline file list and cache version in sw.js.
 * Run after changing any site page or asset: node tests/update-offline-cache.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.join(__dirname, '..');

function buildPrecache() {
  const files = [];
  (function walk(dir) {
    fs.readdirSync(path.join(root, dir), { withFileTypes: true }).forEach((e) => {
      const rel = dir ? dir + '/' + e.name : e.name;
      if (e.isDirectory()) {
        if (!['.git', 'node_modules', 'tests'].includes(e.name)) walk(rel);
      } else if (/\.(html|css|js|png|jpe?g|gif|webp|svg|ico|woff2?|webmanifest)$/i.test(rel) && rel !== 'sw.js') {
        files.push(rel);
      }
    });
  })('');
  files.sort();
  const entries = files.map((file) => {
    const url = '/calm-in-chaos/' + file.replace(/(^|\/)index\.html$/, '$1');
    const integrity = 'sha256-' + crypto.createHash('sha256').update(fs.readFileSync(path.join(root, file))).digest('base64');
    return "  ['" + url + "', '" + integrity + "']";
  });
  const hash = crypto.createHash('sha256').update(entries.join('\n')).digest('hex').slice(0, 12);
  return '// BEGIN PRECACHE\n' +
    "const CACHE_NAME = CACHE_PREFIX + '" + hash + "';\n" +
    'const PRECACHE = [\n' + entries.join(',\n') + '\n];\n' +
    '// END PRECACHE';
}

function replaceBlock(sw) {
  return sw.replace(/\/\/ BEGIN PRECACHE[\s\S]*?\/\/ END PRECACHE/, () => buildPrecache());
}

module.exports = { replaceBlock };
if (require.main === module) {
  const file = path.join(root, 'sw.js');
  fs.writeFileSync(file, replaceBlock(fs.readFileSync(file, 'utf8')));
  console.log('Offline cache list updated.');
}
