# prelaunch-check

Check your Lovable, Bolt or Replit app's code for the Supabase and secret-key mistakes that leak data, plus the settings that block post-quantum encryption, **locally, before launch**.

```
npx prelaunch-check                            # in your project folder
npx prelaunch-check ./my-app --fail-on high    # in CI
```

> Not on npm yet. Until it is, run it from source (Node 18+, no install step):
> `git clone https://github.com/CristianPogan/prelaunch-check && node prelaunch-check/bin/prelaunch-check.js ./my-app`

**No terminal?** The same checks run in your browser at [pogan-cristian.com/prelaunch-check](https://www.pogan-cristian.com/prelaunch-check): drop your project's zip or folder and it is read inside the tab. Nothing is uploaded.

## What it finds

| ID | Severity | Mistake |
|---|---|---|
| SB001 | critical | Supabase **service role key** in code that ships to the browser |
| SB002 | critical | Service role key behind a public env prefix (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_`) |
| SB003 | high | Table created in a migration **without row level security** |
| SB004 | high / medium | Policy that lets everyone write / read (`using (true)`, `with check (true)` for public or anon) |
| SB005 | medium | Any signed-in user can read every row of a per-user table |
| SB006 | medium | `SECURITY DEFINER` function without a fixed `search_path` |
| SB007 | info | Public storage bucket |
| SB008 | info | Edge Function with `verify_jwt = false` |
| SEC001 | critical / high | Live Stripe, OpenAI, Anthropic, AWS, GitHub, Resend or Twilio keys in the code |
| SEC002 | high | `.env` with secrets that is not in `.gitignore` |
| SEC003 | high | Any secret behind a public env prefix |
| PQ001 | medium | Node.js version below 22.20 (no ML-KEM in its bundled OpenSSL) |
| PQ002 | info | Login tokens signed with RS256, PS256 or ES256 |
| PQ003 | info | Library that only does classical public-key crypto (node-forge, jsrsasign, elliptic…) |
| PQ004 | medium | nginx, Apache or Node TLS settings that rule out post-quantum key exchange |
| PQ005 | medium | AWS load balancer policy without "PQ" in its name |
| PQ006 | medium | SSH `KexAlgorithms` without mlkem768x25519-sha256 or sntrup761x25519-sha512 |
| PQ007 | info | New P-256 key generated in code |

The PQ rules are readiness checks, not leaks: they never raise a critical, so `--fail-on high` ignores them.

The SB rules on SQL run only in Supabase projects (a `supabase/` folder, an `@supabase/` package, or `auth.*` in the SQL): on plain Postgres or SQLite, row level security is not what protects the data.

The Supabase **anon / publishable** key is not reported: it is public by design, and row level security is what protects your data.

## How it stays private

- **Command line:** there is no network code in the package (no `fetch`, `http`, `https`, `net`, `dgram`), and `test/rules.test.js` fails if any appears. Zero dependencies, so nothing else is pulled in.
- **Browser page:** one self-contained HTML file with a Content-Security-Policy of `connect-src 'none'`, so the browser itself refuses any request the page might make. No analytics, cookies, fonts or third-party scripts, and nothing is stored. `test/web.test.js` checks the policy, the script hashes and 19 forbidden APIs.
- **Check it yourself:** open the Network tab while a check runs, run it with Wi-Fi off, or save the page and open it from disk.

## Why

In November 2026, [research into Lovable apps](https://www.pogan-cristian.com/lovable-supabase-data-exposure) found thousands whose databases answered strangers. The causes were all in the projects' own code: tables without row level security, policies that allow everyone, and service role keys in the browser. These are visible in the repository before anything goes live.

This tool does not replace Supabase's Security Advisor, which checks the live database. It checks what the Advisor cannot see: your front-end code, your `.env` files and your migrations, before the database exists.

## Options

- `--json`: machine-readable output.
- `--fail-on critical|high|medium|info|none`: exit code 1 at or above this level (default: critical).
- `--no-color`

**Silence a finding:**
- Put `prelaunch-check-ignore SB003` in a comment on that line or the line above.
- Or list `SB003`, `path/to/file`, or `path/to/file SB003` in a `.prelaunchcheckignore` file.

## What it does not do

- **It never tests a live app.** Do not use it, or anything like it, to test apps you do not own.
- **A clean report is not proof of safety.** Also open your live app signed out in a private window and check what the Network tab returns.

## Development

```
npm test            # node --test, 18 tests
npm run build:web   # builds dist/prelaunch-check.html
npm run preview     # serves it on localhost:4317 with the production CSP header
```

Rules live in `src/rules.js` (leaks) and `src/pq.js` (post-quantum readiness). They are pure functions over `[{path, text}]`, shared by the CLI and the browser page. Issues and false-positive reports are welcome.

## More

- [Where the Supabase service role key must never be](https://www.pogan-cristian.com/supabase-service-role-key)
- [Supabase row level security: how to check yours](https://www.pogan-cristian.com/supabase-row-level-security)
- [Security checklist for vibe-coded apps](https://www.pogan-cristian.com/vibe-coded-app-security)
- [Post-quantum encryption: what your host already did](https://www.pogan-cristian.com/post-quantum-encryption-small-business)
- [Will Chrome block your site on 15 March 2027?](https://www.pogan-cristian.com/chrome-p256-certificate-deadline)

Want a person to review the whole app before launch? [Launch review](https://www.pogan-cristian.com/vibe-coded-app-security).

MIT licence. Requires Node 18+. No dependencies.
