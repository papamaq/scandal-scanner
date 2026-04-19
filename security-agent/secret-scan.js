#!/usr/bin/env node
'use strict';

/**
 * Agent 2 — Git pre-commit secret scanner
 * Scans ONLY lines being added in this commit (+ diff lines).
 * Never re-flags old code. Blocks commit on any finding.
 *
 * Setup:
 *   cp security-agent/hooks/pre-commit .git/hooks/pre-commit
 *   chmod +x .git/hooks/pre-commit
 *
 * Override (use with care):
 *   SKIP_SECRET_SCAN=1 git commit -m "msg"
 */

const { execSync } = require('child_process');
const { scanContent, isDangerousFile } = require('./patterns');

const SKIP = process.env.SKIP_SECRET_SCAN === '1';

function getStagedFiles() {
  return execSync('git diff --cached --name-only --diff-filter=ACM', { encoding: 'utf8' })
    .trim().split('\n').filter(Boolean);
}

function getStagedAdditions(file) {
  const diff = execSync(`git diff --cached -U0 -- "${file}"`, { encoding: 'utf8' });
  return diff.split('\n')
    .filter(l => l.startsWith('+') && !l.startsWith('+++'))
    .map(l => l.slice(1))
    .join('\n');
}

async function run() {
  console.log('\n🔍  Agent 2 · Git pre-commit scan');

  if (SKIP) {
    console.warn('⚠️  SKIP_SECRET_SCAN=1 set — skipping.\n');
    process.exit(0);
  }

  const files = getStagedFiles();
  if (!files.length) { console.log('   No staged files.\n'); process.exit(0); }

  console.log(`   Scanning ${files.length} staged file(s)...\n`);

  const violations = [];

  for (const file of files) {
    // filename check first
    if (isDangerousFile(file)) {
      violations.push({ file, line: 0, rule: 'dangerous_filename', severity: 'critical',
        snippet: 'This file type should not be committed to git' });
      continue;
    }

    try {
      const additions = getStagedAdditions(file);
      if (!additions.trim()) continue;
      const findings = scanContent(additions, file);
      findings.forEach(f => violations.push({ file, ...f }));
    } catch (_) { /* binary */ }
  }

  if (violations.length === 0) {
    console.log('✅  No secrets detected in staged changes. Committing...\n');
    process.exit(0);
  }

  const crit = violations.filter(v => v.severity === 'critical').length;
  const high = violations.filter(v => v.severity === 'high').length;

  console.error('\n🚫  COMMIT BLOCKED — potential secrets found\n');
  console.error(`   ${crit} critical  |  ${high} high  |  ${violations.length - crit - high} other\n`);

  violations.forEach(v => {
    const icon = v.severity === 'critical' ? '🔴' : v.severity === 'high' ? '🟠' : '🟡';
    console.error(`${icon}  ${v.file}:${v.line}  [${v.rule}]`);
    console.error(`   ${v.snippet}\n`);
  });

  console.error('Remove the above secrets, then commit again.');
  console.error('Override (dangerous): SKIP_SECRET_SCAN=1 git commit\n');
  process.exit(1);
}

run().catch(e => { console.error(e); process.exit(1); });
