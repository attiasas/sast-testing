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
  app.get('/api/echo', (req, res) => {
    const name = req.query.name || 'world';
    // First-party "zero day" class: stored/reflected content assumed safe; omits full encoding.
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(
      '<!doctype html><html><body><h1>Hello, ' + name + '</h1></body></html>',
    );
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
