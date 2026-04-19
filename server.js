#!/usr/bin/env node
'use strict';

/**
 * server.js — lightweight Express server for the Scandal Scanner webapp
 * Serves the frontend and proxies Claude API calls (keeps API key server-side)
 *
 * Usage:
 *   ANTHROPIC_API_KEY=sk-ant-... node server.js
 *   # then open http://localhost:3000
 */

require('dotenv').config();

const express = require('express');
const path    = require('path');
const https   = require('https');

const app  = express();
const PORT = process.env.PORT || 3000;
const KEY  = process.env.ANTHROPIC_API_KEY;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Proxy endpoint — keeps API key server-side ────────────────────────────────
app.post('/api/scan', async (req, res) => {
  if (!KEY) {
    return res.status(500).json({ error: 'ANTHROPIC_API_KEY not set on server.' });
  }

  const { content, filename, scantype } = req.body;
  if (!content) return res.status(400).json({ error: 'No content provided.' });

  const SYSTEM = `You are a security scanner. Analyze for secrets AND network recon data.

SECRETS: AWS keys (AKIA...), Anthropic (sk-ant-...), OpenAI (sk-...), GitHub PATs (ghp_...), Stripe (sk_live_, sk_test_), private keys (-----BEGIN...PRIVATE KEY-----), JWTs (eyJ...), Slack tokens (xoxb-), GCP service accounts, database connection strings, env secrets (password=, api_key=, secret= with values), high-entropy random strings 20+ chars.

NMAP/RECON (critical — exposes network topology): "Nmap scan report for", PORT STATE SERVICE tables, port/tcp/open lines, OS details, MAC addresses, service version strings, gnmap Host: Ports: lines, nmaprun XML tags, internal hostnames or IP ranges.

DANGEROUS FILENAMES: .nmap, .gnmap → critical. .env, .pem, .p12, id_rsa → critical. .map → high.

Return ONLY a JSON array, no markdown. Each: {"rule":"name","severity":"critical|high|medium|info","line":0,"snippet":"fragment max 65 chars","explanation":"one sentence fix advice"}. Empty array [] if clean.`;

  const userMsg = `Filename: ${filename||'unknown'}\nFocus: ${scantype||'all'}\n\nContent:\n\`\`\`\n${content.slice(0,3500)}\n\`\`\``;

  const body = JSON.stringify({
    model: 'claude-sonnet-4-20250514',
    max_tokens: 1200,
    system: SYSTEM,
    messages: [{ role: 'user', content: userMsg }],
  });

  const options = {
    hostname: 'api.anthropic.com',
    path:     '/v1/messages',
    method:   'POST',
    headers: {
      'Content-Type':      'application/json',
      'Content-Length':    Buffer.byteLength(body),
      'x-api-key':         KEY,
      'anthropic-version': '2023-06-01',
    },
  };

  const apiReq = https.request(options, apiRes => {
    let data = '';
    apiRes.on('data', chunk => data += chunk);
    apiRes.on('end', () => {
      try {
        const parsed = JSON.parse(data);
        const text   = (parsed.content || []).map(i => i.text || '').join('');
        let findings = [];
        try { findings = JSON.parse(text.replace(/```json|```/g,'').trim()); } catch(_) {}
        res.json({ findings });
      } catch(e) {
        res.status(500).json({ error: 'Failed to parse Claude response.' });
      }
    });
  });

  apiReq.on('error', e => res.status(500).json({ error: e.message }));
  apiReq.write(body);
  apiReq.end();
});

app.listen(PORT, () => {
  console.log(`\n🛡️  Scandal Scanner running at http://localhost:${PORT}`);
  console.log(`   API key: ${KEY ? '✅ set' : '❌ missing (set ANTHROPIC_API_KEY)'}\n`);
});
