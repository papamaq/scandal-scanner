# Scandal Scanner v1.2

Live Demo :  https://scandal-scanner.onrender.com/

AI-powered secret, nmap, and dangerous-file detector.  
Three agents guard every stage of your workflow.

---

## Agents

| Agent | Trigger | Blocks |
|-------|---------|--------|
| **1 · pre-publish** | `npm publish` | Publishing secrets to npm |
| **2 · git hook** | `git commit` | Committing secrets to git |
| **3 · watchdog** | file system | Dangerous files appearing on disk |

## What it detects

**Secrets**
- AWS access keys & secrets
- Anthropic, OpenAI, GitHub PATs
- Stripe live & test keys
- Private keys (RSA, EC, DSA, OpenSSH)
- JWTs, Slack tokens, GCP service accounts
- Database connection strings
- `.env` secrets (password=, api_key=, …)
- High-entropy strings (Shannon entropy > 4.5)

**Nmap / recon output** ← new in v1.2
- `.nmap` files (normal output)
- `.gnmap` files (greppable output)
- Nmap XML (`nmaprun` tags)
- Port tables, service versions, OS fingerprints
- MAC addresses, internal hostnames

**Dangerous filenames**
`.env`, `.pem`, `.p12`, `.pfx`, `.key`, `id_rsa`, `id_ed25519`,
`credentials.json`, `serviceAccount.json`, `.map`, `.dump`, `.sql`,
`.nmap`, `.gnmap`

---

## Quick start

```bash
npm install
```

### Webapp (browser UI)
```bash
ANTHROPIC_API_KEY=sk-ant-... node server.js
# open http://localhost:3000
```

### Agent 2 — git hook
```bash
cp security-agent/hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

### Agent 3 — watchdog daemon
```bash
npm run watchdog
# or in background:
node security-agent/watchdog.js &
```

### Agent 1 — pre-publish (add to package.json)
```json
"scripts": {
  "prepublishOnly": "node security-agent/pre-publish.js"
}
```

---

## Override (escape hatch)
```bash
SKIP_SECRET_SCAN=1 git commit -m "intentional"
SKIP_SECRET_SCAN=1 npm publish
```

## Project structure
```
scandal-scanner/
├── public/
│   └── index.html              ← webapp frontend
├── security-agent/
│   ├── patterns.js             ← shared pattern engine (all rules)
│   ├── pre-publish.js          ← Agent 1
│   ├── secret-scan.js          ← Agent 2
│   ├── watchdog.js             ← Agent 3
│   └── hooks/
│       └── pre-commit          ← git hook script
├── server.js                   ← Express server (API key proxy)
├── package.json
└── README.md
```

## Adding custom patterns
Edit `security-agent/patterns.js` — add to `PATTERNS` (regex) or `DANGEROUS_FILES` (filename/extension).
