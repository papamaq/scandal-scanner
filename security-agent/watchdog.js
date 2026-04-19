#!/usr/bin/env node
'use strict';

/**
 * Agent 3 — Real-time filesystem watchdog
 * Monitors the project directory continuously. On any file create/change,
 * checks the filename and content against all patterns including nmap output.
 *
 * Usage:
 *   node security-agent/watchdog.js
 *   # or as a background process:
 *   node security-agent/watchdog.js &
 *
 * Requires: npm install chokidar --save-dev
 */

const fs   = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const { scanContent, isDangerousFile } = require('./patterns');

const PROJECT_ROOT = process.env.WATCH_DIR || process.cwd();
const AUDIT_LOG    = path.join(PROJECT_ROOT, '.security-audit.log');
const QUARANTINE   = path.join(PROJECT_ROOT, '.quarantine');

// ─── Logging ──────────────────────────────────────────────────────────────────
function log(msg, level = 'INFO') {
  const line = `[${new Date().toISOString()}] [${level}] ${msg}`;
  process.stdout.write(line + '\n');
  try { fs.appendFileSync(AUDIT_LOG, line + '\n'); } catch (_) {}
}

// ─── OS desktop notification ──────────────────────────────────────────────────
function osAlert(message) {
  try {
    if (process.platform === 'darwin')
      execSync(`osascript -e 'display notification "${message}" with title "Security Watchdog" sound name "Basso"'`);
    else if (process.platform === 'linux')
      execSync(`notify-send "Security Watchdog" "${message}" --urgency=critical`);
    else if (process.platform === 'win32')
      execSync(`powershell -c "Add-Type -AssemblyName PresentationFramework;[System.Windows.MessageBox]::Show('${message}','Security Alert')"`);
  } catch (_) { /* notifications not available */ }
}

// ─── Quarantine ───────────────────────────────────────────────────────────────
function quarantine(filepath) {
  try {
    if (!fs.existsSync(QUARANTINE)) fs.mkdirSync(QUARANTINE, { recursive: true });
    const dest = path.join(QUARANTINE, path.basename(filepath) + '.' + Date.now());
    fs.renameSync(filepath, dest);
    log(`QUARANTINED → ${path.relative(PROJECT_ROOT, dest)}`, 'ALERT');
  } catch (e) {
    log(`Could not quarantine ${filepath}: ${e.message}`, 'WARN');
  }
}

// ─── File handler ─────────────────────────────────────────────────────────────
async function handleFile(filepath) {
  // ignore internal paths
  if (/\.quarantine|node_modules|\.git|security-audit\.log/.test(filepath)) return;

  const rel = path.relative(PROJECT_ROOT, filepath);

  // 1. dangerous filename check (includes .nmap, .gnmap)
  if (isDangerousFile(filepath)) {
    const msg = `⚠️  Sensitive file detected: ${rel}`;
    log(msg, 'ALERT');
    osAlert(msg);
    quarantine(filepath);
    return;
  }

  // 2. content scan
  try {
    const content = fs.readFileSync(filepath, 'utf8');
    const findings = scanContent(content, rel);

    if (findings.length > 0) {
      const crit = findings.filter(f => f.severity === 'critical');
      const msg = `🔑 Secret detected in ${rel} — ${findings.length} finding(s) [${findings[0].rule}]`;
      log(msg, 'ALERT');
      osAlert(msg);
      findings.forEach(f => log(`  line ${f.line}: [${f.rule}] ${f.snippet}`, 'DETAIL'));

      // auto-quarantine critical findings (nmap files, private keys, etc.)
      if (crit.length > 0) {
        log(`Auto-quarantining ${rel} (${crit.length} critical finding(s))`, 'ALERT');
        quarantine(filepath);
      }
    }
  } catch (_) { /* binary file */ }
}

// ─── Start watcher ────────────────────────────────────────────────────────────
let chokidar;
try {
  chokidar = require('chokidar');
} catch (e) {
  console.error('❌  chokidar not found. Run: npm install chokidar --save-dev');
  process.exit(1);
}

// ensure audit log exists
if (!fs.existsSync(AUDIT_LOG)) fs.writeFileSync(AUDIT_LOG, '');

log(`🐕  Security watchdog started`, 'INFO');
log(`   Watching: ${PROJECT_ROOT}`, 'INFO');
log(`   Audit log: ${AUDIT_LOG}`, 'INFO');
log(`   Quarantine: ${QUARANTINE}`, 'INFO');

chokidar.watch(PROJECT_ROOT, {
  ignored: /node_modules|\.git|\.quarantine|security-audit\.log/,
  persistent: true,
  ignoreInitial: false,
  awaitWriteFinish: { stabilityThreshold: 200, pollInterval: 100 },
})
.on('add',    filepath => handleFile(filepath))
.on('change', filepath => handleFile(filepath))
.on('error',  error   => log(`Watcher error: ${error}`, 'ERROR'));

process.on('SIGINT', () => {
  log('Watchdog stopped.', 'INFO');
  process.exit(0);
});
