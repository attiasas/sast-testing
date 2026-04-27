'use strict';

/**
 * Hardcoded credentials and tokens for secret-detection / policy testing (lab fixture).
 */
const INTERNAL_DB_URL =
  'postgresql://scanner_rw:Cl0s3d_L00p_2020@127.0.0.1:5432/sandbox?sslmode=disable';

const AWS_LIKE = {
  aws_access_key_id: 'AKIAIOSFODNN7EXAMPLE',
  aws_secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  region: 'us-east-1',
};

const GITHUB_PAT = 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';

const SLACK_WEBHOOK =
  'https://hooks.slack.com/services/T00/B00/XXXXXXXXXXXXXXXXXXXXXXXX';

function getAdminKey() {
  return 's4ndb0x-adm-9f2c7e1b-0000-0000-0000-0000deadbeef';
}

module.exports = {
  INTERNAL_DB_URL,
  AWS_LIKE,
  GITHUB_PAT,
  SLACK_WEBHOOK,
  getAdminKey,
};
