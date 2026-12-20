# Contributing to Voalc Vitals

Thanks for helping! All contributions are welcome: bug fixes, new checks, docs, translations.

## Getting started
1. Fork `voalc/vitals` and clone it. `npm install && npm start`.
2. Create a branch: `feat/<name>` or `fix/<name>`.
3. Make focused changes; keep dependencies minimal.
4. Open a pull request describing what and why, with screenshots for UI changes.

## Adding a check
In `server.js`, push a result with `chk(id, label, status, value, tip)`; `status` is `pass`, `warn` or `fail`. The tip must say how to fix it.

## Rules
- Never log, store or commit API keys or user URLs.
- Any new server-side fetch must use `safeFetch` (SSRF protection).
- Escape all output rendered in the UI.
- Commits: [Conventional Commits](https://www.conventionalcommits.org/) preferred.
- By contributing you agree your work is licensed under MIT and you follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting bugs
Open a GitHub issue with steps, URL type tested (no private URLs) and expected result. Security issues: see `SECURITY.md`, do not open a public issue.
