#!/usr/bin/env node
// Reproducible regression suite for evaluateGenesisProofResponse in website/index.html.
// Runs directly under Node.js (`node scripts/test_explorer_proof.js`) and is also compatible
// with macOS JavaScript for Automation (`osascript -l JavaScript scripts/test_explorer_proof.js`).

(function () {
  var isJxa = typeof ObjC !== 'undefined' && typeof $.NSString !== 'undefined';
  var html;

  if (isJxa) {
    ObjC.import('Foundation');
    var fm = $.NSFileManager.defaultManager;
    var cwd = ObjC.unwrap(fm.currentDirectoryPath);
    var path = cwd + '/website/index.html';
    var nsStr = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
    if (!nsStr) {
      throw new Error('Failed to read ' + path);
    }
    html = ObjC.unwrap(nsStr);
  } else {
    var fs = require('fs');
    var pathMod = require('path');
    html = fs.readFileSync(pathMod.join(__dirname, '..', 'website', 'index.html'), 'utf8');
  }

  var match = html.match(/function evaluateGenesisProofResponse\(proof, expectedRaw\) \{[\s\S]*?\n\}/);
  if (!match) {
    throw new Error('Could not extract evaluateGenesisProofResponse from website/index.html');
  }
  var evaluateGenesisProofResponse = new Function(match[0] + '\nreturn evaluateGenesisProofResponse;')();

  var ANCHOR_A = '0000000000000000000123456789abcdef0123456789abcdef0123456789abcd';
  var ANCHOR_B = '0000000000000000000fedcba9876543210fedcba9876543210fedcba9876543';

  var cases = [
    // Valid verified & pre-genesis
    ['verified without expected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, '', 'verified'],
    ['verified with matching expected', { current_height: 5, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, ANCHOR_A, 'verified'],
    ['verified with 0x-prefixed uppercase expected', { current_height: 5, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, '0X' + ANCHOR_A.toUpperCase(), 'verified'],
    ['pre-genesis without expected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, '', 'pre_genesis'],
    ['pre-genesis with matching expected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, ANCHOR_A, 'pre_genesis'],

    // Mismatches
    ['post-genesis anchor mismatch', { current_height: 2, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, ANCHOR_B, 'mismatch'],
    ['pre-genesis anchor mismatch', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, ANCHOR_B, 'mismatch'],

    // Expected input validation (reject bare 0x / 0X / short / non-hex)
    ['bare 0x expected rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, '0x', 'invalid_expected'],
    ['bare 0X expected rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, '  0X  ', 'invalid_expected'],
    ['short hex expected rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, '0x1234', 'invalid_expected'],
    ['non-hex expected rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, 'z'.repeat(64), 'invalid_expected'],

    // Strict block_1 type validation (reject boolean, number, string, array, undefined)
    ['block_1: false rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: false }, '', 'invalid_response'],
    ['block_1: true rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: true }, '', 'invalid_response'],
    ['block_1: 0 rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: 0 }, '', 'invalid_response'],
    ['block_1: empty string rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: '' }, '', 'invalid_response'],
    ['block_1: array rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: [] }, '', 'invalid_response'],
    ['block_1: undefined rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A }, '', 'invalid_response'],

    // Malformed payloads & inconsistent states
    ['null proof rejected', null, '', 'invalid_response'],
    ['array proof rejected', [], '', 'invalid_response'],
    ['negative height rejected', { current_height: -1, zero_premine_verified: true, supply_conserved: true, block_1: null }, '', 'invalid_response'],
    ['block_1 present at height 0 rejected', { current_height: 0, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: ANCHOR_A } }, '', 'inconsistent'],
    ['block_1 null at height > 0 rejected', { current_height: 3, zero_premine_verified: true, supply_conserved: true, genesis_anchor_configured: ANCHOR_A, block_1: null }, '', 'inconsistent'],
    ['malformed returned anchor rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: true, block_1: { prev_hash_anchor: 'not-64-hex' } }, '', 'malformed_anchor'],
    ['failed supply conservation rejected', { current_height: 1, zero_premine_verified: true, supply_conserved: false, block_1: { prev_hash_anchor: ANCHOR_A } }, '', 'failed_supply']
  ];

  var failures = [];
  for (var i = 0; i < cases.length; i++) {
    var name = cases[i][0];
    var proof = cases[i][1];
    var expRaw = cases[i][2];
    var wantState = cases[i][3];
    var got = evaluateGenesisProofResponse(proof, expRaw);
    if (!got || got.state !== wantState) {
      failures.push(name + ': expected ' + wantState + ', got ' + (got ? got.state : String(got)));
    }
  }

  if (failures.length > 0) {
    var msg = 'FAIL (' + failures.length + '/' + cases.length + '):\n' + failures.join('\n');
    if (isJxa) {
      throw new Error(msg);
    }
    console.error(msg);
    process.exit(1);
  }

  var okMsg = 'PASS: all ' + cases.length + '/' + cases.length + ' explorer genesis-proof evaluator tests passed.';
  if (isJxa) {
    return okMsg;
  }
  console.log(okMsg);
})();
