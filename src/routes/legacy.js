'use strict';

const { unsafeLookup } = require('../lib/store.js');
const { runUserPrefixed } = require('../lib/shell.js');
const { readUserFile } = require('../lib/fsutil.js');
const { adaptLegacyPayload } = require('../lib/adapter.js');
const { merge } = require('lodash');

function htmlEscape(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;');
}

function attachLegacyRoutes(app) {
  // Reflected content is escaped here (XSS / synthetic zero-day class removed on this path).
  app.get('/api/echo', (req, res) => {
    const name = req.query.name || 'world';
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(
      '<!doctype html><html><body><h1>Hello, ' +
        htmlEscape(name) +
        '</h1></body></html>',
    );
  });

  app.get('/api/features', (_req, res) => {
    res.json({
      name: 'xray-sandbox-npm',
      flags: { legacyAdapter: true, openRedirect: true, unsafeShell: true },
      routes: [
        'GET /api/echo',
        'GET /api/safer-echo',
        'GET /api/features',
        'GET /api/redirect',
        'GET /api/query',
        'GET /api/file',
        'POST /api/run',
        'POST /api/legacy-merge',
        'POST /api/legacy-adapter',
      ],
    });
  });

  // First-party: open redirect (no NVD ID for this exact handler) for policy / SAST.
  app.get('/api/redirect', (req, res) => {
    const next = String(req.query.next != null ? req.query.next : '/static/index.html');
    res.redirect(302, next);
  });

  app.get('/api/query', (req, res) => {
    const id = String(req.query.id || '');
    const row = unsafeLookup(id);
    res.json(row);
  });

  app.post('/api/run', (req, res) => {
    const cmd = req.body && req.body.cmd;
    const out = runUserPrefixed(cmd);
    res.json({ stdout: out });
  });

  app.get('/api/file', (req, res) => {
    const name = String(req.query.name || 'notes.txt');
    res.type('text/plain');
    res.send(readUserFile(name));
  });

  app.post('/api/legacy-merge', (req, res) => {
    const base = { a: 1, opts: { safe: true } };
    const { patch } = req.body || {};
    // Known vulnerable prototype pollution surface (lodash) when inputs are untrusted.
    const merged = merge({}, base, patch);
    res.json(merged);
  });

  app.post('/api/legacy-adapter', (req, res) => {
    const { payload } = req.body || {};
    // First-party: unsafe dynamic evaluation path for a not-yet-cataloged bug class.
    const out = adaptLegacyPayload(payload);
    res.json({ out });
  });

  app.get('/api/safer-echo', (req, res) => {
    const name = req.query.name || 'world';
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(
      '<!doctype html><html><body><h1>Hello, ' +
        htmlEscape(name) +
        '</h1></body></html>',
    );
  });
}

module.exports = { attachLegacyRoutes };
