'use strict';
const path = require('path');

// ─── Regex pattern registry ───────────────────────────────────────────────────
const PATTERNS = {
  // Cloud / API keys
  aws_key:       /AKIA[0-9A-Z]{16}/,
  aws_secret:    /(?<![A-Za-z0-9\/+])[A-Za-z0-9\/+]{40}(?![A-Za-z0-9\/+])/,
  anthropic:     /sk-ant-[a-zA-Z0-9\-]{32,}/,
  openai:        /sk-[a-zA-Z0-9]{48}/,
  github_pat:    /ghp_[a-zA-Z0-9]{36}/,
  github_oauth:  /gho_[a-zA-Z0-9]{36}/,
  stripe_live:   /sk_live_[a-zA-Z0-9]{24,}/,
  stripe_test:   /sk_test_[a-zA-Z0-9]{24,}/,
  gcp_key:       /"private_key_id"\s*:/,

  // Tokens & auth
  slack_token:   /xox[baprs]-[0-9a-zA-Z\-]{10,}/,
  jwt:           /eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/,

  // Keys & certs
  private_key:   /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,

  // Secrets in env / config
  env_secret:    /(?:secret|password|passwd|api_key|apikey|token)\s*[=:]\s*['"]?[^\s'"]{8,}/i,
  conn_string:   /[a-z]+:\/\/[^:]+:[^@]{4,}@[a-zA-Z0-9]/,

  // ── Nmap / recon output ───────────────────────────────────────────────────
  nmap_header:   /Nmap scan report for .+/,
  nmap_port:     /\d+\/(tcp|udp)\s+(open|filtered)\s+\S+/,
  nmap_service:  /\d+\/(tcp|udp)\s+open\s+\S+\s+.{5,}/,   // port + version string
  nmap_os:       /OS(?: details| CPE)?:\s*.+/i,
  nmap_mac:      /MAC Address: [0-9A-Fa-f:]{17}/,
  nmap_xml:      /<!DOCTYPE nmaprun|<nmaprun\s+scanner="nmap"/,
  gnmap_host:    /^Host:\s+[\d.]+\s+\(.+\)\s+Ports:/m,
  nmap_done:     /Nmap done: \d+ IP address/,
};

// ─── Dangerous filenames / extensions ────────────────────────────────────────
const DANGEROUS_FILES = [
  // Secrets
  '.env', '.env.local', '.env.production', '.env.staging',
  '.pem', '.p12', '.pfx', '.key', '.keystore',
  'id_rsa', 'id_ed25519', 'id_dsa', 'id_ecdsa',
  'credentials.json', 'serviceAccount.json', 'service_account.json',

  // Source maps (leak minified source)
  '.map',

  // Database dumps
  '.dump', '.sql', '.bak', '.sqlite', '.db',

  // ── Nmap output files ────────────────────────────────────────────────────
  '.nmap',    // nmap -oN  (normal output)
  '.gnmap',   // nmap -oG  (greppable output)
  // .xml handled via content pattern (too generic as extension alone)
];

// ─── Severity map ─────────────────────────────────────────────────────────────
const SEVERITY = {
  aws_key: 'critical', aws_secret: 'high', anthropic: 'critical',
  openai: 'critical', github_pat: 'critical', github_oauth: 'high',
  stripe_live: 'critical', stripe_test: 'medium', gcp_key: 'critical',
  slack_token: 'high', jwt: 'medium', private_key: 'critical',
  env_secret: 'high', conn_string: 'high',
  nmap_header: 'critical', nmap_port: 'critical', nmap_service: 'critical',
  nmap_os: 'high', nmap_mac: 'medium', nmap_xml: 'critical',
  gnmap_host: 'critical', nmap_done: 'medium',
  dangerous_filename: 'critical', high_entropy: 'medium',
};

// ─── Shannon entropy ──────────────────────────────────────────────────────────
function shannonEntropy(str) {
  const freq = {};
  for (const c of str) freq[c] = (freq[c] || 0) + 1;
  return -Object.values(freq).reduce((sum, f) => {
    const p = f / str.length;
    return sum + p * Math.log2(p);
  }, 0);
}

// ─── Scan file content ────────────────────────────────────────────────────────
function scanContent(content, filename = '') {
  const findings = [];
  const lines = content.split('\n');

  lines.forEach((line, idx) => {
    // pattern matches
    for (const [name, pattern] of Object.entries(PATTERNS)) {
      if (pattern.test(line)) {
        findings.push({
          line: idx + 1,
          rule: name,
          severity: SEVERITY[name] || 'medium',
          snippet: line.trim().slice(0, 80),
        });
      }
    }

    // high-entropy token detection
    const tokens = line.match(/[a-zA-Z0-9+\/=_\-]{20,}/g) || [];
    tokens.forEach(tok => {
      if (shannonEntropy(tok) > 4.5 && !findings.some(f => f.snippet.includes(tok.slice(0, 20)))) {
        findings.push({
          line: idx + 1,
          rule: 'high_entropy',
          severity: 'medium',
          snippet: tok.slice(0, 60) + (tok.length > 60 ? '...' : ''),
        });
      }
    });
  });

  return findings;
}

// ─── Check filename ───────────────────────────────────────────────────────────
function isDangerousFile(filepath) {
  const base = path.basename(filepath);
  const ext  = path.extname(filepath);
  return DANGEROUS_FILES.some(d =>
    d.startsWith('.') ? (base === d || ext === d) : base === d
  );
}

module.exports = { PATTERNS, DANGEROUS_FILES, SEVERITY, scanContent, isDangerousFile, shannonEntropy };
