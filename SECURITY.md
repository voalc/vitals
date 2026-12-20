# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private "Report a vulnerability" (Security tab of the repository) or email security@voalc.com. We aim to acknowledge within 72 hours and fix confirmed issues promptly, with credit if you wish.

## Scope

SSRF bypasses and rate-limit bypasses in `/api/audit`, leakage of the Web Bot Auth private key, XSS in the report UI, dependency vulnerabilities.

## Design notes

- The server fetches only public http(s) hostnames on ports 80/443 (no IP addresses, no credentials in URLs, never its own host), re-checked on every redirect.
- Each audit is capped at 40 outbound requests and about 1 MB per response.
- `/api/audit` is rate limited per visitor, per target website and overall, and answers are cached for 10 minutes. Cross-site browser requests are refused.
- The crawler identifies itself honestly as `VoalcVitalsBot`, signs requests with Web Bot Auth (private key kept only as a Worker secret) and honors `robots.txt` rules addressed to it. There is no option to impersonate other crawlers.
- No third-party API keys pass through the server. The optional Google PageSpeed key is used directly from the browser to Google and kept in localStorage: use a restricted key and avoid shared computers.
- When self-hosting `server.js`, put it behind HTTPS and a reverse proxy; it has a basic in-memory rate limiter only.
