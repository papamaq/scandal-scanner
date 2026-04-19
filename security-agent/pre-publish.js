#!/usr/bin/env node
'use strict';

/**
 * Agent 1 — Pre-publish scanner
 * Hooks into `npm publish` via the prepublishOnly script.
 * Resolves the exact file manifest npm would upload and hard-blocks
 * on any secret, nmap file, or dangerous pattern found.
 *
 * Usage (package.json):
 *   "scripts": { "prepublishOnly": "node security-agent/pre-publish.js" }
 */

const fs   = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const { scanContent, isDangerousFile } = require('./patterns');

const SKIP = process.env.SKIP_SECRET_SCAN === '1';

function getPublishManifest() {
  try {
    const out = execSync('npm pack --dry-run --json 2>/dev/null', { encoding: 'utf8' });
    const pack = JSON.parse(out);
    return pack[0].files.map(f => f.path);
  } catch (e) {
    console.warn('⚠️  Could not resolve npm manifest — scanning all tracked files instead.');
    const out = execSync('git ls-files', { encoding: 'utf8' });
    return out.trim().split('\n').filter(Boolean);
  }
}

async function run() {
  console.log('\n🔍  Agent 1 · Pre-publish security scan\n' + '─'.repeat(50));

  if (SKIP) {
    console.warn('⚠️  SKIP_SECRET_SCAN=1 — scan bypassed. Use with extreme care.\n');
    process.exit(0);
  }

  const files = getPublishManifest();
  console.log(`   ${files.length} files in publish manifest\n`);

  const violations = [];

  for (const file of files) {
    // 1. filename check
    if (isDangerousFile(file)) {
      violations.push({ file, line: 0, rule: 'dangerous_filename', severity: 'critical',
        snippet: `This file type must never be published` });
      continue;
    }

    // 2. content check
    try {
      const content = fs.readFileSync(file, 'utf8');
      const findings = scanContent(content, file);
      findings.forEach(f => violations.push({ file, ...f }));
    } catch (_) { /* binary — skip */ }
  }

  if (violations.length === 0) {
    console.log('✅  No secrets or dangerous files found. Safe to publish.\n');
    process.exit(0);
  }

  // Group by severity
  const crit = violations.filter(v => v.severity === 'critical');
  const high = violations.filter(v => v.severity === 'high');
  const rest = violations.filter(v => !['critical','high'].includes(v.severity));

  console.error('❌  PUBLISH BLOCKED\n');
  console.error(`   ${crit.length} critical  |  ${high.length} high  |  ${rest.length} medium/info\n`);

  violations.forEach(v => {
    const icon = v.severity === 'critical' ? '🔴' : v.severity === 'high' ? '🟠' : '🟡';
    console.error(`${icon}  ${v.file}:${v.line}  [${v.rule}]`);
    console.error(`   ${v.snippet}\n`);
  });

  console.error('Fix the above issues, then re-run npm publish.');
  console.error('To bypass (dangerous): SKIP_SECRET_SCAN=1 npm publish\n');
  process.exit(1);
}

run().catch(e => { console.error(e); process.exit(1); });
