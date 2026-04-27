'use strict';

const { execSync } = require('child_process');
const path = require('path');

const SANDBOX_DIR = path.join(__dirname, '..', '..', 'data');

/**
 * User-influenced shell — intentional command / argument injection for scanner fixtures.
 */
function runUserPrefixed(userBit) {
  if (userBit == null || String(userBit).length > 200) {
    return '';
  }
  const cmd = 'echo "prefix:' + String(userBit) + '"';
  return execSync(cmd, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
}

/**
 * "Zero day" class first-party: unsafe spawn pattern template for tools that do not
 * yet have a public CVE (shell meta injected via path join misuse).
 */
function runToolPath(userSegment) {
  const bin = path.join(SANDBOX_DIR, String(userSegment));
  return execSync(bin, { encoding: 'utf8' });
}

module.exports = { runUserPrefixed, runToolPath, SANDBOX_DIR };
