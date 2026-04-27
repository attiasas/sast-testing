'use strict';

const fs = require('fs');
const path = require('path');
const { merge } = require('lodash');
const { runToolPath } = require('./shell.js');
const minimist = require('minimist');

const SANDBOX_DIR = path.join(__dirname, '..', '..', 'data');

const handlers = {
  text(s) {
    return { kind: 'text', value: String(s) };
  },
  add(a, b) {
    return { kind: 'add', value: Number(a) + Number(b) };
  },
  load(rel) {
    const f = path.join(SANDBOX_DIR, String(rel));
    return { kind: 'load', data: fs.readFileSync(f, 'utf8') };
  },
  tool(seg) {
    return { kind: 'tool', out: runToolPath(String(seg)) };
  },
  pollute(payload) {
    return merge({}, { meta: { fixed: 1 } }, JSON.parse(String(payload || '{}')));
  },
  argvish(line) {
    // minimist@1.2.0: prototype / argv parsing class issues for dependency scanners
    return minimist(String(line).split(' '));
  },
};

/**
 * Ad-hoc "legacy wire format" that routes to object methods — SAST RCE/unsafe eval class.
 * No published CVE: acts as a synthetic first-party "zero day" for pipeline testing.
 */
function adaptLegacyPayload(payload) {
  const spec = String(payload);
  if (!spec.startsWith('!')) {
    return { err: 'bad prefix' };
  }
  // eslint-disable-next-line no-new-func
  const fn = new Function('handlers', 'return (' + spec.slice(1) + ');');
  return fn(handlers);
}

module.exports = { adaptLegacyPayload, handlers };
