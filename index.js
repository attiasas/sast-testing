'use strict';

const { createServer } = require('./src/server.js');

const port = process.env.PORT ? Number(process.env.PORT) : 3456;
createServer().listen(port, () => {
  // eslint-disable-next-line no-console
  console.log(`xray-sandbox-npm listening on http://127.0.0.1:${port}`);
});
