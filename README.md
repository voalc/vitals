# Voalc Vitals

Free, open-source on-page and technical SEO checker - live at **[vitals.voalc.com](https://vitals.voalc.com)**.

## Features

- On-page: title, meta description, H1, canonical, viewport, lang, image alt, Open Graph, HTTPS
- Indexing: indexability (status, meta robots, X-Robots-Tag), robots.txt, XML sitemap, llms.txt
- Technical: Google PageSpeed Insights (scores, Core Web Vitals, how-to-improve list)
- PageSpeed shows what passed as well as what to fix
- Single-page extras (no crawling): link summary, heading outline, image optimisation, robots.txt rules for Googlebot and AI crawlers, sitemap listing, redirect chain and HTTP→HTTPS check
- Extra checks: structured data, hreflang, content length, security headers
- Export report as **PDF** and **JSON**, with your logo and the Voalc Vitals logo

## Run locally

```bash
npm install
npm start            # Express server on http://localhost:3000
npm run dev:cf       # or the Cloudflare Worker locally (wrangler dev)
npm test             # offline tests
```

The Voalc Vitals logo lives in `public/`: `logo.png` (black on transparent, shown in the app; inverted automatically in dark mode) and `logo-white.png` (white on transparent, used on the PDF's dark header). Users add their own logo in Settings.

## Deploy on Cloudflare Workers

This is a Worker with static assets rather than Pages: the Rate Limiting binding that protects the API is not among the bindings Pages Functions support.

1. `npm run keygen` creates the Web Bot Auth signing key, then `npx wrangler secret put WBA_PRIVATE_JWK` and paste the JSON it printed.
2. Set `WBA_AGENT_URL` in `wrangler.toml` to your https origin, then `npx wrangler deploy` and attach your custom domain (for example vitals.voalc.com).
3. Check `https://YOUR-DOMAIN/.well-known/http-message-signatures-directory` returns the key, and that no WAF rule, challenge or Bot Fight Mode blocks it.

### Staying inside Cloudflare's limits

- Static files are served from assets and are not metered as Worker requests; only `/api/audit` runs code.
- Built-in guards: per-visitor (8/min), per-target-site (10/min) and overall (120/min) rate limits; 10-minute result cache; 40 outbound requests and about 1 MB per response per audit; cross-site browser calls refused; no IP-address or self targets.
- Rate-limit counters are per Cloudflare location and approximate, so they reduce abuse but are not an exact global cap. Add a **WAF rate limiting rule** on `/api/*` in the dashboard as a second layer, and consider Turnstile if bots appear.
- Free plan: 100,000 Worker requests/day, 10 ms CPU and 50 subrequests per request. Heavy pages can exceed 10 ms CPU, so the Workers Paid plan (about $5/month, 30 s CPU) is recommended for public use. Paid has no hard spending cap: set a billing notification in the Cloudflare dashboard.

<!--
### Cloudflare Verified Bot (optional)

Submit the bot in the dashboard under BotBase > Submission form: identity attestation **Web Bot Auth**, Signature URL `https://YOUR-DOMAIN/.well-known/http-message-signatures-directory`, category Search Engine Optimization, documentation `https://YOUR-DOMAIN/bot`. Approval is up to Cloudflare. Test signing at `https://crawltest.com/cdn-cgi/web-bot-auth`.

-->

## Privacy & keys

The optional Google PageSpeed key is stored only in the browser's localStorage and sent straight to Google. The server never sees third-party API keys. See [SECURITY.md](SECURITY.md) and the crawler page at `/bot`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).

## Roadmap ideas

Passphrase-encrypted key storage, Lighthouse crawlability results from PageSpeed, i18n, Docker image.
