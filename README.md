<p align="center">
  <img src="docs/banner.svg" alt="prelaunch-check: find the Supabase and secret-key mistakes that leak data, before launch" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-F3C433?style=flat-square&labelColor=0E1A2E"></a>
  <img alt="Node 18 or later" src="https://img.shields.io/badge/node-%E2%89%A518-F3C433?style=flat-square&labelColor=0E1A2E&logo=node.js&logoColor=white">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-F3C433?style=flat-square&labelColor=0E1A2E">
  <img alt="No network code" src="https://img.shields.io/badge/network%20code-none-F3C433?style=flat-square&labelColor=0E1A2E">
  <img alt="18 tests" src="https://img.shields.io/badge/tests-18%20passing-2E7D32?style=flat-square&labelColor=0E1A2E">
</p>

<p align="center">
  <b><a href="https://www.pogan-cristian.com/prelaunch-check?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=browser_page">Try it in your browser</a></b>
  &nbsp;·&nbsp; <a href="#run-it-in-your-terminal">Run it in your terminal</a>
  &nbsp;·&nbsp; <a href="#what-it-finds">What it finds</a>
  &nbsp;·&nbsp; <a href="#how-it-stays-private">How it stays private</a>
</p>

---

Built your app with **Lovable, Bolt or Replit** on **Supabase**? Before real users arrive, check the code for the three mistakes behind the November 2026 Lovable leaks:

| | The mistake | What it means |
|:-:|---|---|
| 🔑 | The **service role key** in browser code | Anyone who opens your app can read, change or delete every row |
| 🔓 | A table **without row level security** | Anyone holding the public anon key (every visitor) can read it |
| 🚪 | A policy like **`using (true)`** for anon | The "rule" lets everyone in |

prelaunch-check reads your project **on your own machine** and tells you which of these you have, where, and how to fix each one. It never touches a running app.

## Run it in your terminal

```bash
npx github:CristianPogan/prelaunch-check            # in your project folder
npx github:CristianPogan/prelaunch-check ./my-app   # or point it at one
```

Node 18+, nothing to install, no dependencies.

<p align="center">
  <img src="docs/terminal.svg" alt="Terminal output: 2 critical and 3 high findings, each with the file and line" width="100%">
</p>

## No terminal? Use the browser page

Open **[pogan-cristian.com/prelaunch-check](https://www.pogan-cristian.com/prelaunch-check?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=browser_page)** and drop your project's zip or folder. It is read inside the tab and **nothing is uploaded**. Every finding comes with the reason, the fix, and a step-by-step guide.

<p align="center">
  <img src="docs/browser-page.png" alt="The browser page after checking a project: severity counts, then each finding with why, fix and location" width="760">
</p>

> **From Lovable:** connect GitHub, then on GitHub use **Code › Download ZIP**, and drop that zip on the page.

## What it finds

**Severity:** 🔴 critical, data or money exposed now · 🟠 high, exposed under common conditions · 🟡 medium, review it · 🔵 info, worth knowing

<table>
<tr><th>ID</th><th></th><th align="left">Mistake</th></tr>
<tr><td colspan="3"><b>Supabase</b></td></tr>
<tr><td><code>SB001</code></td><td>🔴</td><td>Supabase <b>service role key</b> in code that ships to the browser</td></tr>
<tr><td><code>SB002</code></td><td>🔴</td><td>Service role key behind a public env prefix (<code>VITE_</code>, <code>NEXT_PUBLIC_</code>, <code>EXPO_PUBLIC_</code>, <code>REACT_APP_</code>, <code>PUBLIC_</code>)</td></tr>
<tr><td><code>SB003</code></td><td>🟠</td><td>Table created in a migration <b>without row level security</b></td></tr>
<tr><td><code>SB004</code></td><td>🟠&nbsp;🟡</td><td>Policy that lets everyone write / read (<code>using (true)</code>, <code>with check (true)</code> for public or anon)</td></tr>
<tr><td><code>SB005</code></td><td>🟡</td><td>Any signed-in user can read every row of a per-user table</td></tr>
<tr><td><code>SB006</code></td><td>🟡</td><td><code>SECURITY DEFINER</code> function without a fixed <code>search_path</code></td></tr>
<tr><td><code>SB007</code></td><td>🔵</td><td>Public storage bucket</td></tr>
<tr><td><code>SB008</code></td><td>🔵</td><td>Edge Function with <code>verify_jwt = false</code></td></tr>
<tr><td colspan="3"><b>Secrets</b></td></tr>
<tr><td><code>SEC001</code></td><td>🔴&nbsp;🟠</td><td>Live Stripe, OpenAI, Anthropic, AWS, GitHub, Resend or Twilio keys in the code</td></tr>
<tr><td><code>SEC002</code></td><td>🟠</td><td><code>.env</code> with secrets that git would commit</td></tr>
<tr><td><code>SEC003</code></td><td>🟠</td><td>Any secret behind a public env prefix</td></tr>
<tr><td colspan="3"><b>Post-quantum readiness</b> (never critical, so <code>--fail-on high</code> ignores them)</td></tr>
<tr><td><code>PQ001</code></td><td>🟡</td><td>Node.js below 22.20 (no ML-KEM in its bundled OpenSSL)</td></tr>
<tr><td><code>PQ002</code></td><td>🔵</td><td>Login tokens signed with RS256, PS256 or ES256</td></tr>
<tr><td><code>PQ003</code></td><td>🔵</td><td>Library that only does classical public-key crypto (node-forge, jsrsasign, elliptic…)</td></tr>
<tr><td><code>PQ004</code></td><td>🟡</td><td>nginx, Apache or Node TLS settings that rule out post-quantum key exchange</td></tr>
<tr><td><code>PQ005</code></td><td>🟡</td><td>AWS load balancer policy without "PQ" in its name</td></tr>
<tr><td><code>PQ006</code></td><td>🟡</td><td>SSH <code>KexAlgorithms</code> without <code>mlkem768x25519-sha256</code> or <code>sntrup761x25519-sha512</code></td></tr>
<tr><td><code>PQ007</code></td><td>🔵</td><td>New P-256 key generated in code</td></tr>
</table>

**Not reported, on purpose:**
- The Supabase **anon / publishable** key. It is public by design; row level security is what protects your data.
- Keys shown as an input's **placeholder**, and documentation keys such as AWS's `AKIA…EXAMPLE`.
- Row level security on **plain Postgres or SQLite**. The SQL rules run only in Supabase projects (a `supabase/` folder, an `@supabase/` package, or `auth.*` in the SQL).

## Add it to CI

Fail the build on anything high or critical:

```yaml
# .github/workflows/prelaunch-check.yml
name: prelaunch-check
on: [push, pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npx --yes github:CristianPogan/prelaunch-check . --fail-on high
```

| Option | What it does |
|---|---|
| `--fail-on critical\|high\|medium\|info\|none` | Exit code 1 at or above this level (default: `critical`) |
| `--json` | Machine-readable output |
| `--no-color` | Plain text |

**Silence a finding** you have checked: put `prelaunch-check-ignore SB003` in a comment on that line or the line above, or list `SB003`, `path/to/file` or `path/to/file SB003` in a `.prelaunchcheckignore` file.

## How it stays private

```mermaid
flowchart LR
    subgraph M["Your machine: nothing leaves it"]
        direction LR
        A["Your project<br/>folder or zip"] --> B["Same rules<br/>src/rules.js · src/pq.js"]
        B --> C["Terminal<br/>no network code"]
        B --> D["Browser tab<br/>connect-src 'none'"]
        C --> E["Findings<br/>why · fix · guide"]
        D --> E
    end
    classDef box fill:#0E1A2E,stroke:#F3C433,stroke-width:2px,color:#FFFFFF
    classDef out fill:#F3C433,stroke:#F3C433,color:#0E1A2E
    class A,B,C,D box
    class E out
    style M fill:transparent,stroke:#8FB3FF,stroke-width:2px,stroke-dasharray:6 4,color:#8FB3FF
```

- **Command line:** there is no network code in the package (no `fetch`, `http`, `https`, `net`, `dgram`), and a test fails if any appears. Zero dependencies, so nothing else is pulled in.
- **Browser page:** one self-contained HTML file whose Content-Security-Policy is `connect-src 'none'`, so the browser itself refuses any request the page might make. No analytics, cookies, fonts or third-party scripts, and nothing is stored. The server that hosts it counts page visits (address, campaign tag and referring site; no cookies, no IP address); your files are never part of that. A test checks the policy, the script hashes and 19 forbidden APIs.
- **Check it yourself:** open the Network tab while a check runs, turn Wi-Fi off, or save the page and open it from disk.

## Why it exists

In November 2026, [Crissy Field's research](https://www.crissyfield.de/research/lovable-en/) found **24,664 Lovable sites** sending database records on page load, and **7,403** with readable tables holding email addresses. The causes were all in the projects' own code and are visible in the repository before anything goes live. [More on what happened](https://www.pogan-cristian.com/lovable-supabase-data-exposure?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide).

**Use it alongside Supabase's Security Advisor, not instead of it.** The Advisor checks the live database. prelaunch-check checks what the Advisor cannot see: your front-end code, your `.env` files and your migrations, before the database exists.

## What it does not do

- **It never tests a live app.** Do not use it, or anything like it, on apps you do not own.
- **A clean report is not proof of safety.** Also open your live app signed out in a private window and look at what the Network tab returns.

## Development

```bash
npm test            # node --test, 18 tests
npm run build:web   # builds dist/prelaunch-check.html
npm run preview     # serves it on localhost:4317 with the production CSP header
```

Rules live in `src/rules.js` (leaks) and `src/pq.js` (post-quantum readiness): pure functions over `[{path, text}]`, shared by the command line and the browser page. **False-positive reports are very welcome**: open an issue with a minimal example and it gets a fix and a test.

## Guides

- [Where the Supabase service role key must never be](https://www.pogan-cristian.com/supabase-service-role-key?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide)
- [Supabase row level security: how to check yours](https://www.pogan-cristian.com/supabase-row-level-security?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide)
- [Security checklist for vibe-coded apps](https://www.pogan-cristian.com/vibe-coded-app-security?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide)
- [Post-quantum encryption: what your host already did](https://www.pogan-cristian.com/post-quantum-encryption-small-business?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide)
- [Will Chrome block your site on 15 March 2027?](https://www.pogan-cristian.com/chrome-p256-certificate-deadline?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide)

Want a person to review the whole app before launch? [Launch review](https://www.pogan-cristian.com/vibe-coded-app-security?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide).

---

<p align="center"><sub>MIT licence · Node 18+ · no dependencies · by <a href="https://www.pogan-cristian.com?utm_source=github&utm_medium=readme&utm_campaign=prelaunch_check&utm_content=guide">Cristian Pogan</a></sub></p>
