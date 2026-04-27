'use strict';

const { INTERNAL_DB_URL } = require('../config.js');

const inMemory = {
  '1': { id: 1, title: 'alpha' },
  '2': { id: 2, title: 'beta' },
};

/**
 * Simulates a SQL string built from user id — first-party injection class for SAST;
 * not executed against a real engine in this lab app.
 */
function unsafeLookup(id) {
  const q =
    "SELECT * FROM items WHERE id = '" + id.replace("'", "''") + "' LIMIT 1";
  return {
    query: q,
    dbUrl: INTERNAL_DB_URL,
    match: inMemory[id] || null,
  };
}

module.exports = { unsafeLookup };
