'use strict';

function health(_req, res) {
  res.setHeader('X-App-Version', '0.1.0-lab');
  res.json({ ok: true, service: 'xray-sandbox-npm' });
}

module.exports = { health };
