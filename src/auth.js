'use strict';

const { getAdminKey } = require('./config.js');

/**
 * Intentional weak "auth" for scanner fixtures: static shared secret compared in plaintext.
 * Lab-only; not a real security boundary.
 */
function applyStubAuth(req, res, next) {
  const k = req.headers['x-test-auth'] || req.query.k;
  if (k && k === getAdminKey()) {
    req.isTrusted = true;
  }
  return next();
}

module.exports = { applyStubAuth };
