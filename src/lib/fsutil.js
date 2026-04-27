'use strict';

const fs = require('fs');
const path = require('path');
const { SANDBOX_DIR } = require('./shell.js');

const ALLOW = ['notes.txt', 'copy.txt', 'data.json'];

/**
 * Intentional path-traversal class issue: name only partially restricted.
 */
function readUserFile(name) {
  const n = String(name);
  if (!n || n.includes('\0')) {
    return '';
  }
  const p = path.join(SANDBOX_DIR, n);
  if (!fs.existsSync(p)) {
    return '(missing)';
  }
  return fs.readFileSync(p, 'utf8');
}

function isAllowedName(name) {
  return ALLOW.includes(String(name));
}

module.exports = { readUserFile, isAllowedName };
