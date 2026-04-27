'use strict';

const express = require('express');
const helmet = require('helmet');
const path = require('path');
const bodyParser = require('body-parser');
const { attachLegacyRoutes } = require('./routes/legacy.js');
const { health } = require('./routes/health.js');
const { applyStubAuth } = require('./auth.js');

function createServer() {
  const app = express();
  app.use(helmet());

  app.use(bodyParser.json({ limit: '2mb' }));
  app.use(bodyParser.urlencoded({ extended: true }));

  app.use(applyStubAuth);
  app.get('/health', health);
  app.use('/static', express.static(path.join(__dirname, '../public')));

  attachLegacyRoutes(app);

  return app;
}

module.exports = { createServer };
