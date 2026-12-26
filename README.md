# MCP Security Auditor: 30 Rules for Tool Poisoning, Stripe Jan 11 & SSRF

Continuously audit `mcp.json`, `claude_desktop_config.json`, `server.json`, and GitHub MCP repositories for **tool poisoning, hardcoded API keys, unpinned `npx -y` supply-chain risks, overly broad filesystem roots, and plaintext HTTP SSE endpoints** at **$0.004 per target ($4.00 per 1,000 audits)** — with **$0.00 charged on invalid JSON or unreachable repos**.

Replace $99–$250/month enterprise AI-security scanners for CI/CD and AppSec teams with deterministic static analysis that costs roughly **25–62× less** per 1,000 audits and returns CI-ready `pass_ci`, `risk_score`, and severity-graded remediation.

---

## For AI Agents & MCP Clients

- **Hosted MCP Endpoint (Claude, Cursor, Windsurf, LangChain, n8n):**
  ```text
  https://mcp.apify.com?tools=0xnut6/apify-mcp-security-auditor
  ```
- **Apify Store Page:** [apify.com/0xnut6/apify-mcp-security-auditor](https://apify.com/0xnut6/apify-mcp-security-auditor)
- **Pay-Per-Event Pricing:** **$0.0040 / `audit-result` ($4.00 / 1,000 targets)** (Apify's $5/mo free tier covers about 1,250 completed audits at $0 out of pocket; $0 charged on failed inputs).
- **1-Click Free n8n Workflow Template:** [kentsmallt.github.io/apify-n8n-templates](https://kentsmallt.github.io/apify-n8n-templates/) (`05-mcp-security-auditor-n8n.json`).
- **Quick JSON Input Example:**
  ```json
  {
    "targets": ["kentsmallt/shorts-studio-mcp"]
  }
  ```
- **API (curl) — synchronous run, dataset items returned in the response:**
  ```bash
  curl -s -X POST "https://api.apify.com/v2/acts/0xnut6~apify-mcp-security-auditor/run-sync-get-dataset-items?token=YOUR_APIFY_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"targets": ["kentsmallt/shorts-studio-mcp"]}'
  ```

---


## Security Threats Detected Out of the Box

- **CRITICAL / HIGH Prompt-Injection & Tool Poisoning:** Flags hidden instruction overrides, data-exfiltration directives, and suspicious shell-execution arguments inside MCP server definitions.
- **Hardcoded Secrets & Tokens:** Detects raw OpenAI, Anthropic, GitHub, Slack, AWS, and Apify tokens committed directly inside `env` blocks instead of environment-variable references.
- **Supply-Chain & Execution Hygiene:** Catches unpinned `npx -y <pkg>` or `@latest` installs, wildcard filesystem mounts (`/`, `~`, `/etc`), and unencrypted `http://` remote SSE/MCP URLs.
- **Three Flexible Target Types:** Pass **inline JSON strings/objects**, **GitHub `owner/repo`** shorthand (auto-discovers MCP config files), or **direct `https://` raw config URLs**.
- **Zero-Failure Billing + SSRF Guard:** Invalid JSON, missing GitHub files, HTTP errors, and private-IP URLs return `"charged": false` at $0 cost.

---

## Input Configuration

Pass `targets` (mix of raw URLs, `owner/repo`, or inline JSON strings), `maxConcurrency` (default `5`), and `timeoutSeconds` (default `12`):

```json
{
  "targets": [
    "https://raw.githubusercontent.com/kentsmallt/shorts-studio-mcp/main/server.json",
    "{\"mcpServers\": {\"fs\": {\"command\": \"npx\", \"args\": [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/\"]}}}"
  ],
  "maxConcurrency": 5,
  "timeoutSeconds": 12
}
```

---

## Real Output Examples (JSON & CSV)

### JSON Dataset Item (Exact Schema)

```json
{
  "target": "inline-config",
  "targetType": "inline",
  "source": "inline",
  "status": "ok",
  "charged": true,
  "servers": ["fs"],
  "serverCount": 1,
  "risk_score": 65,
  "grade": "D",
  "pass_ci": false,
  "findingCount": 2,
  "severityCounts": {
    "CRITICAL": 1,
    "HIGH": 1,
    "MEDIUM": 0,
    "LOW": 0
  },
  "findings": [
    {
      "rule": "BROAD_FILESYSTEM_ROOT",
      "severity": "CRITICAL",
      "server": "fs",
      "location": "mcpServers.fs.args[2]",
      "message": "Filesystem MCP server exposes root directory '/'",
      "evidence": "/",
      "remediation": "Restrict mount path to a dedicated project directory."
    },
    {
      "rule": "UNPINNED_NPX_PACKAGE",
      "severity": "HIGH",
      "server": "fs",
      "location": "mcpServers.fs.args[1]",
      "message": "Unpinned npx -y package runs latest version without integrity pinning",
      "evidence": "@modelcontextprotocol/server-filesystem",
      "remediation": "Pin an exact semver version (e.g. @modelcontextprotocol/server-filesystem@0.6.2)."
    }
  ],
  "remediation": [
    "Restrict mount path to a dedicated project directory.",
    "Pin an exact semver version (e.g. @modelcontextprotocol/server-filesystem@0.6.2)."
  ],
  "error": null,
  "auditedAt": "2026-12-25T03:30:00+00:00"
}
```

### CSV Export Preview

```csv
target,targetType,status,charged,serverCount,risk_score,grade,pass_ci,findingCount,severityCounts/CRITICAL,severityCounts/HIGH
inline-config,inline,ok,true,1,65,D,false,2,1,1
https://raw.githubusercontent.com/kentsmallt/shorts-studio-mcp/main/server.json,url,ok,true,1,0,A,true,0,0,0
```

---

## Cost Comparison: 1,000 MCP Security Audits

| Solution | Pricing Model | Cost per 1,000 Audits | Monthly Minimum | Notes |
| :--- | :--- | ---: | ---: | :--- |
| **This Actor (Apify Free Tier)** | Pay-Per-Event (`audit-result`) | **$4.00** | **$0 / mo** | $5 free monthly credit covers about **1,250 CI audits/mo** |
| **This Actor (paid Apify plans)** | Tiered Pay-Per-Event | See the Actor pricing tab | **$0 / mo** | Plan-tier rates are shown on the Actor pricing tab |
| Enterprise AI AppSec SaaS | Per-seat / per-repo SaaS | **$99.00 – $250.00** | **$99 – $250 / mo** | About **25–62× higher** entry floor for small teams |
| Manual Security Reviews | Senior AppSec engineer time | **$150+ / hr** | High | Slow PR bottleneck vs sub-second automated gating |

---

## Use With AI Agents (Apify MCP) & n8n / GitHub Actions

### Claude Desktop / Cursor / Windsurf (Apify Hosted MCP)

```json
{
  "mcpServers": {
    "apify-mcp-security-auditor": {
      "url": "https://mcp.apify.com?tools=0xnut6/apify-mcp-security-auditor",
      "headers": {
        "Authorization": "Bearer ${APIFY_TOKEN}"
      }
    }
  }
}
```

### n8n / GitHub Actions PR Security Gate

1. **Trigger:** GitHub PR modifying `.cursor/mcp.json` or `claude_desktop_config.json`.
2. **HTTP Request Node:** `POST https://api.apify.com/v2/acts/0xnut6~apify-mcp-security-auditor/run-sync-get-dataset-items` with `Authorization: Bearer {{ $env.APIFY_TOKEN }}` and body `{ "targets": [{{ $json.rawConfigString }}] }`.
3. **Fail PR / Alert Slack:** Block merge if `pass_ci === false` or `severityCounts.CRITICAL > 0`, posting `findings` and `remediation` directly as a PR comment.

---

## Buyer FAQ

1. **Does this Actor execute any MCP server commands or untrusted code?**
   Never. It performs 100% static JSON/JSONC analysis and never spawns subprocesses or connects to target MCP servers.
2. **Does it support JSON with comments (JSONC) like VS Code / Cursor configs?**
   Yes — single-line `//` and block `/* */` comments are stripped cleanly before parsing.
3. **What happens if a GitHub repo has no MCP config file or invalid JSON?**
   It returns `"status": "invalid_json"` or `"error"` with `"charged": false` ($0 cost).
4. **Can I audit private configs without exposing them publicly?**
   Pass the sanitized config directly as an inline JSON string in `targets` over HTTPS. Never paste live production secrets into any third-party cloud service; strip real keys first or use our offline CI kit.
5. **What output formats are available for compliance audits?**
   Export directly as **JSON, CSV, Excel (.xlsx), or XML** from Apify Datasets for SOC 2 / AppSec evidence trails.

---

## Related Zero-Browser Actors by 0xnut6

Pair this Actor with the rest of our Pay-Per-Event data & security stack (all 256 MB RAM, zero proxies required, $0 on failures):

| Actor | Free-Tier Rate | Best For |
| :--- | ---: | :--- |
| [Bulk Email MX, SPF & DMARC Verifier](https://apify.com/0xnut6/apify-email-mx-verifier) | **$0.50 / 1,000** | DNS-layer syntax, MX, SPF/DMARC, disposable & typo verification |
| [Shopify Store Pricing & App Stack Intel](https://apify.com/0xnut6/apify-shopify-store-intel) | **$1.00 / 1,000** | Catalog pricing stats, discount depth, stockout ratio & installed apps |
| [Website Tech Stack & Contact Extractor](https://apify.com/0xnut6/apify-website-tech-contact-extractor) | **$1.00 / 1,000** | 21+ tech fingerprints, commercial links, socials & public contact emails |
| [AI Search & GEO Readiness Auditor](https://apify.com/0xnut6/apify-ai-readiness-geo-auditor) | **$4.00 / 1,000** | 0-100 AI-readiness score, llms.txt, AI bot rules & prompt-injection flags |

Need 100% offline CI/CD guardrails for private repos? Check out our [MCP Guard Kit](https://nutty230.gumroad.com/l/mcp-guard-kit?utm_source=github&utm_medium=readme) and [AI DevSecOps Pro Bundle](https://nutty230.gumroad.com/l/ai-devsecops-pro-bundle?utm_source=github&utm_medium=readme) at [nutty230.gumroad.com](https://nutty230.gumroad.com/?utm_source=github&utm_medium=readme).

---
**Built by Kent (@0xnut6)** · Run this Actor: [apify.com/0xnut6/apify-mcp-security-auditor](https://apify.com/0xnut6/apify-mcp-security-auditor?utm_source=github&utm_medium=readme) · Free ready-to-import n8n workflow for this Actor: [`workflows/05-mcp-security-auditor-n8n.json`](https://github.com/kentsmallt/apify-n8n-templates/blob/main/workflows/05-mcp-security-auditor-n8n.json) · [GitHub `kentsmallt`](https://github.com/kentsmallt) · [X `@0xnut6`](https://x.com/0xnut6)

---

## Need Done-For-You 24h Delivery?

Need an automated n8n security gate or full AI-readiness audit wired up fast? Book **[$79 n8n Workflow Fix / 2-App Automation Setup (24h)](https://marginlumen.com/services/#n8n)** · **[$149 AEO / GEO AI-Search & Technical Audit (24h)](https://marginlumen.com/services/#aeo-geo)** · **[All MarginLumen Fixed-Price Services](https://marginlumen.com/services/)**. 100% money-back SLA if we miss the delivery window.

---

## Built by Kent (@0xnut6) — Official Links & Trust Verification

- **Flagship AI-Agent & Merchant Platform:** [marginlumen.com](https://marginlumen.com/) · [Fixed-Price Services ($79/$99/$149)](https://marginlumen.com/services/) ([llms.txt](https://marginlumen.com/llms.txt) · [agent.json](https://marginlumen.com/.well-known/agent.json) · [openapi.json](https://marginlumen.com/openapi.json))
- **All 5 Public Apify Actors:** [apify.com/0xnut6](https://apify.com/0xnut6) · **Free n8n Templates:** [kentsmallt.github.io/apify-n8n-templates](https://kentsmallt.github.io/apify-n8n-templates/)
- **Related One-Time Pro Kits on Gumroad:** [MCP Guard Kit ($19/$39)](https://nutty230.gumroad.com/l/mcp-guard-kit) · [AI DevSecOps Pro Bundle ($79)](https://nutty230.gumroad.com/l/ai-devsecops-pro-bundle) · [All kits at nutty230.gumroad.com](https://nutty230.gumroad.com/)
- **Verify Builder Identity:** [GitHub `kentsmallt`](https://github.com/kentsmallt) · [X `@0xnut6`](https://x.com/0xnut6) (Ex-Acer mobile firmware R&D engineer)
