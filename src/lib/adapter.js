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

const OPS = { text: 't', add: 'a', load: 'l', tool: 'o', pollute: 'p', argv: 'v' };

/**
 * Safe replacement for the prior new Function() wire format (RCE / synthetic zero-day
 * class removed). Ops are whitelisted; payload after first ":" is data only.
 * Handlers for merge and minimist remain for dependency + first-party policy testing.
 */
function adaptLegacyPayload(payload) {
  const spec = String(payload);
  if (!spec.startsWith('!')) {
    return { err: 'bad prefix' };
  }
  const rest = spec.slice(1);
  const idx = rest.indexOf(':');
  if (idx < 0) {
    return { err: 'missing :' };
  }
  const op = rest.slice(0, idx);
  const data = rest.slice(idx + 1);
  if (op === 'text' || op === OPS.text) {
    return handlers.text(data);
  }
  if (op === 'add' || op === OPS.add) {
    const [a, b] = data.split(',');
    return handlers.add(a, b);
  }
  if (op === 'load' || op === OPS.load) {
    return handlers.load(data);
  }
  if (op === 'tool' || op === OPS.tool) {
    return handlers.tool(data);
  }
  if (op === 'pollute' || op === 'p') {
    return handlers.pollute(data);
  }
  if (op === 'argvish' || op === 'argv' || op === OPS.argv) {
    return handlers.argvish(data);
  }
  return { err: 'unknown op' };
}

module.exports = { adaptLegacyPayload, handlers, OPS };
