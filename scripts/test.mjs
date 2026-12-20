// Offline tests: node scripts/test.mjs  (no network; fetch is mocked)
import assert from 'node:assert/strict';
import { webcrypto as crypto } from 'node:crypto';
import { audit } from '../src/audit.js';
import { makeSigner } from '../src/wba.js';
import worker from '../src/worker.js';

let passed = 0;
const test = async (name, fn) => { try { await fn(); passed++; console.log('ok  ', name); } catch (e) { console.error('FAIL', name, '\n    ', e.message); process.exitCode = 1; } };

const PAGE = '<html lang="en"><head><title>A reasonably long page title here</title></head><body><h1>Hi</h1><p>text</p></body></html>';
const calls = [];
const mockSite = (routes) => { globalThis.fetch = async (u, o) => { u = String(u); calls.push({ u, h: o?.headers || {} }); const r = routes[u]; return r ? new Response(r.body ?? '', { status: r.status ?? 200, headers: r.headers || {} }) : new Response('nf', { status: 404 }); }; };
const run = async (url, ctx = {}) => { let status = 200, body; await audit({ query: { url } }, { json: (b) => { body = b; }, status(s) { status = s; return this; } }, { n: 0, ...ctx }); return { status, body }; };

await test('normal page is audited with honest UA', async () => {
  calls.length = 0; mockSite({ 'https://ok.example/': { body: PAGE } });
  const { body } = await run('ok.example');
  assert.ok(body.checks.length > 15); assert.ok(!body.blocked);
  assert.ok(calls.every((c) => /^VoalcVitalsBot\/0\.1 \(\+https:\/\/vitals\.voalc\.com\/bot\)$/.test(c.h['user-agent'])));
});
await test('403/Cloudflare challenge page is not scored', async () => {
  mockSite({ 'https://cf.example/': { status: 403, headers: { 'cf-mitigated': 'challenge' }, body: 'x' } });
  const { body } = await run('cf.example'); assert.equal(body.blocked, true); assert.equal(body.checks.length, 2);
});
await test('robots.txt rule for VoalcVitalsBot stops the audit (wildcard does not)', async () => {
  mockSite({ 'https://r.example/': { body: PAGE }, 'https://r.example/robots.txt': { body: 'User-agent: VoalcVitalsBot\nDisallow: /' } });
  const a = await run('r.example'); assert.equal(a.body.blocked, true); assert.match(a.body.reason, /robots\.txt/);
  mockSite({ 'https://w.example/': { body: PAGE }, 'https://w.example/robots.txt': { body: 'User-agent: *\nDisallow: /' } });
  assert.ok(!(await run('w.example')).body.blocked);
});
await test('request budget caps outbound requests at 40', async () => {
  calls.length = 0; globalThis.fetch = async (u) => { calls.push(u); return new Response('', { status: 302, headers: { location: `https://loop.example/${calls.length}` } }); };
  const { status, body } = await run('loop.example'); assert.ok(calls.length <= 40, `made ${calls.length}`); assert.ok(status === 400 && body.error);
});
await test('blocks IP literals, private hosts and its own host', async () => {
  mockSite({});
  for (const u of ['127.0.0.1', 'http://10.0.0.5/', '2130706433', 'localhost', 'http://[::1]/', 'user:pw@a.example', 'a.example:8080'])
    assert.ok((await run(u)).body.error, `should reject ${u}`);
  assert.match((await run('vitals.example', { selfHost: 'vitals.example' })).body.error, /itself/);
});
await test('very long URLs are rejected', async () => { assert.match((await run('a.example/' + 'x'.repeat(3000))).body.error, /too long/); });

// ---- Check-rule regressions (each one was a wrong or misleading result before) ----
const pg = (head = '', body = '<h1>Hi</h1>') => `<!doctype html><html lang="en"><head><title>A reasonably long page title here</title>${head}</head><body>${body}</body></html>`;
const row = (b, id) => b.checks.find((c) => c.id === id);
const audited = async (routes, url = 'k.example') => { mockSite(routes); return (await run(url)).body; };

await test('word count is not undercounted on minified HTML', async () => {
  const body = '<h1>H</h1>' + Array.from({ length: 100 }, () => '<p>aa bb</p>').join('');
  assert.equal(row(await audited({ 'https://k.example/': { body: pg('', body) } }), 'words').value, '201 words');
});
await test('meta names are case-insensitive; robots "none" and ROBOTS=noindex are noindex', async () => {
  let b = await audited({ 'https://k.example/': { body: pg(`<meta name="Description" content="${'d'.repeat(100)}">`) } });
  assert.equal(row(b, 'meta').status, 'pass');
  for (const v of ['none', 'noindex, follow']) {
    b = await audited({ 'https://k.example/': { body: pg(`<meta name="ROBOTS" content="${v}">`) } });
    assert.equal(row(b, 'index').status, 'fail', v);
  }
  b = await audited({ 'https://k.example/': { body: pg() } });
  assert.match(row(b, 'index').value, /meta robots: \(not set\)/);
});
await test('an HTML page at /robots.txt is not "found"; line count ignores blank lines', async () => {
  let b = await audited({ 'https://k.example/': { body: pg() }, 'https://k.example/robots.txt': { body: pg() } });
  assert.equal(row(b, 'robots').status, 'warn');
  b = await audited({ 'https://k.example/': { body: pg() }, 'https://k.example/robots.txt': { body: 'User-agent: *\nAllow: /\n\n' } });
  assert.equal(row(b, 'robots').value, 'Found (2 lines)');
});
await test('title comes from <head>, not an inline SVG', async () => {
  const b = await audited({ 'https://k.example/': { body: '<html lang="en"><head></head><body><svg><title>Logo</title></svg><h1>x</h1></body></html>' } });
  assert.equal(row(b, 'title').status, 'fail');
});
await test('Open Graph needs title, description and image; canonical must match the page', async () => {
  let b = await audited({ 'https://k.example/': { body: pg('<meta property="og:title" content="t">') } });
  assert.equal(row(b, 'og').status, 'warn'); assert.match(row(b, 'og').value, /og:description, og:image/);
  b = await audited({ 'https://k.example/': { body: pg('<meta property="og:title" content="t"><meta property="og:description" content="d"><meta property="og:image" content="i"><link rel="canonical" href="/">') } });
  assert.equal(row(b, 'og').status, 'pass'); assert.equal(row(b, 'canonical').status, 'pass');
  b = await audited({ 'https://k.example/': { body: pg('<link rel="canonical" href="https://other.example/">') } });
  assert.equal(row(b, 'canonical').status, 'warn');
});
await test('JSON-LD must parse; several H1s are a note; CSP/referrer via <meta> count', async () => {
  let b = await audited({ 'https://k.example/': { body: pg('<script type="application/ld+json">{oops</script>') } });
  assert.equal(row(b, 'schema').status, 'warn');
  b = await audited({ 'https://k.example/': { body: pg('', '<h1>A</h1><h1>B</h1>') } });
  assert.equal(row(b, 'h1').status, 'info');
  b = await audited({ 'https://k.example/': { body: pg('<meta http-equiv="Content-Security-Policy" content="default-src \'self\'"><meta name="referrer" content="origin">') } });
  assert.match(row(b, 'headers').value, /^Missing: strict-transport-security, x-content-type-options$/);
});
await test('client-side-rendered shell is a note, not a content failure', async () => {
  const b = await audited({ 'https://k.example/': { body: '<!doctype html><html lang="en"><head><title>An app with a long enough title</title></head><body><div id="root"></div><script src="/a.js"></script></body></html>' } });
  assert.equal(row(b, 'words').status, 'info'); assert.equal(row(b, 'h1').status, 'info');
});
await test('links: www equals apex, #links are ignored; header images are not "below the fold"', async () => {
  let b = await audited({ 'https://k.example/': { body: pg('', '<h1>x</h1><a href="https://www.k.example/a">A</a><a href="#top">Top</a>') } });
  assert.match(row(b, 'links').value, /^1 internal, 0 external/);
  const img = (n) => `<img src="/${n}.webp" width="10" height="10" alt="${n}">`;
  b = await audited({ 'https://k.example/': { body: pg('', `<header>${img('a')}${img('b')}${img('c')}</header><h1>x</h1>`) } });
  assert.equal(row(b, 'images').status, 'pass');
});
await test('sitemap: #fragment, &amp;, index children, http-only listing and huge sitemaps', async () => {
  const urlset = (...l) => `<urlset>${l.map((u) => `<url><loc>${u}</loc></url>`).join('')}</urlset>`;
  const home = { 'https://k.example/': { body: pg() } };
  let b = await audited({ ...home, 'https://k.example/sitemap.xml': { body: urlset('https://k.example/') } }, 'https://k.example/#top');
  assert.equal(row(b, 'insitemap').status, 'pass');
  b = await audited({ 'https://k.example/?a=1&b=2': { body: pg() }, 'https://k.example/sitemap.xml': { body: urlset('https://k.example/?a=1&amp;b=2') } }, 'https://k.example/?a=1&b=2');
  assert.equal(row(b, 'insitemap').status, 'pass');
  const idx = `<sitemapindex>${[1, 2, 3].map((n) => `<sitemap><loc>https://k.example/s${n}.xml</loc></sitemap>`).join('')}</sitemapindex>`;
  b = await audited({ ...home, 'https://k.example/sitemap.xml': { body: idx }, 'https://k.example/s1.xml': { body: urlset('https://k.example/a') }, 'https://k.example/s2.xml': { body: urlset('https://k.example/b') }, 'https://k.example/s3.xml': { body: urlset('https://k.example/') } });
  assert.equal(row(b, 'insitemap').status, 'pass');
  b = await audited({ ...home, 'https://k.example/sitemap.xml': { body: urlset('http://k.example/') } });
  assert.equal(row(b, 'insitemap').status, 'warn'); assert.match(row(b, 'insitemap').value, /only as http/);
  b = await audited({ ...home, 'https://k.example/sitemap.xml': { body: urlset(...Array.from({ length: 5100 }, (_, i) => `https://k.example/p${i}`)) } });
  assert.equal(row(b, 'insitemap').status, 'info'); assert.match(row(b, 'insitemap').value, /inconclusive/);
});
await test('HTTP→HTTPS redirect: 301 passes, 302 or two hops warn, none fails', async () => {
  const home = { 'https://k.example/': { body: pg() } };
  const r301 = { 'http://k.example/': { status: 301, headers: { location: 'https://k.example/' } } };
  assert.equal(row(await audited({ ...home, ...r301 }), 'httpredirect').status, 'pass');
  assert.equal(row(await audited({ ...home, 'http://k.example/': { status: 302, headers: { location: 'https://k.example/' } } }), 'httpredirect').status, 'warn');
  assert.equal(row(await audited({ ...home, 'http://k.example/': { status: 301, headers: { location: 'https://www.k.example/' } }, 'https://www.k.example/': { status: 301, headers: { location: 'https://k.example/' } } }), 'httpredirect').status, 'warn');
  assert.equal(row(await audited({ ...home, 'http://k.example/': { body: pg() } }), 'httpredirect').status, 'fail');
});

// ---- Web Bot Auth: verify signatures with the public key ----
const gen = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', gen.privateKey);
const privJson = JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, d: jwk.d });
const pub = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, { name: 'Ed25519' }, false, ['verify']);
const verify = async (sigB64, base) => crypto.subtle.verify({ name: 'Ed25519' }, pub, Buffer.from(sigB64, 'base64'), new TextEncoder().encode(base));

await test('signed request headers verify and follow Cloudflare profile', async () => {
  const s = await makeSigner(privJson, 'https://vitals.example');
  const h = await s.requestHeaders('target.example');
  assert.equal(h['signature-agent'], '"https://vitals.example"');
  const params = h['signature-input'].replace(/^sig1=/, '');
  assert.match(params, /^\("@authority" "signature-agent"\);created=\d+;keyid="[\w-]+";alg="ed25519";expires=\d+;nonce="[^"]+";tag="web-bot-auth"$/);
  const base = `"@authority": target.example\n"signature-agent": "https://vitals.example"\n"@signature-params": ${params}`;
  assert.ok(await verify(h.signature.match(/^sig1=:(.+):$/)[1], base));
  const created = +params.match(/created=(\d+)/)[1], expires = +params.match(/expires=(\d+)/)[1]; assert.equal(expires - created, 60);
});
await test('signed requests are sent on every outbound fetch', async () => {
  calls.length = 0; mockSite({ 'https://ok.example/': { body: PAGE } });
  await run('ok.example', { signer: await makeSigner(privJson, 'https://vitals.example') });
  assert.ok(calls.length > 3 && calls.every((c) => c.h['signature'] && c.h['signature-agent'] && c.h['signature-input']));
});

// ---- Worker: limits, caching, directory ----
const store = new Map();
globalThis.caches = { default: { match: async (k) => { const r = store.get(k.url); return r ? r.clone() : undefined; }, put: async (k, r) => { store.set(k.url, r); } } };
const limiter = (max) => { let n = 0; return { limit: async () => ({ success: ++n <= max }) }; };
const assets = { fetch: async () => new Response('static') };
const ex = { waitUntil: (p) => p };
const req = (path, h = {}) => new Request('https://vitals.example' + path, { headers: h });

await test('static files fall through to assets; unknown /api is 404', async () => {
  assert.equal(await (await worker.fetch(req('/'), { ASSETS: assets }, ex)).text(), 'static');
  assert.equal((await worker.fetch(req('/api/nope'), { ASSETS: assets }, ex)).status, 404);
});
await test('cross-site browser requests are refused', async () => {
  assert.equal((await worker.fetch(req('/api/audit?url=ok.example', { 'sec-fetch-site': 'cross-site' }), { ASSETS: assets }, ex)).status, 403);
});
await test('per-IP limit returns 429 with retry-after', async () => {
  mockSite({ 'https://ok.example/': { body: PAGE } }); store.clear();
  const env = { ASSETS: assets, LIMIT_IP: limiter(2) };
  const codes = []; for (let i = 0; i < 4; i++) codes.push((await worker.fetch(req(`/api/audit?url=ok${i}.example`), env, ex)).status);
  assert.deepEqual(codes.slice(2), [429, 429]); assert.equal((await worker.fetch(req('/api/audit?url=z.example'), env, ex)).headers.get('retry-after'), '60');
});
await test('per-target limit protects third-party sites; cached answers do not hit it', async () => {
  mockSite({ 'https://ok.example/': { body: PAGE } }); store.clear();
  const env = { ASSETS: assets, LIMIT_HOST: limiter(1) };
  const a = await worker.fetch(req('/api/audit?url=ok.example'), env, ex);
  const b = await worker.fetch(req('/api/audit?url=ok.example'), env, ex);   // cache hit, no limiter call
  const c = await worker.fetch(req('/api/audit?url=ok.example/other'), env, ex); // different URL, same host -> limited
  assert.deepEqual([a.status, b.status, c.status], [200, 200, 429]); assert.equal(b.headers.get('x-cache'), 'HIT');
});
await test('global limit returns 429', async () => {
  mockSite({ 'https://ok.example/': { body: PAGE } }); store.clear();
  assert.equal((await worker.fetch(req('/api/audit?url=ok.example'), { ASSETS: assets, LIMIT_GLOBAL: limiter(0) }, ex)).status, 429);
});
await test('cannot audit itself through the API', async () => {
  const r = await worker.fetch(req('/api/audit?url=vitals.example'), { ASSETS: assets }, ex); assert.equal(r.status, 400);
});
await test('directory: 404 without key; signed JWKS with key', async () => {
  assert.equal((await worker.fetch(req('/.well-known/http-message-signatures-directory'), { ASSETS: assets }, ex)).status, 404);
  const env = { ASSETS: assets, WBA_PRIVATE_JWK: privJson, WBA_AGENT_URL: 'https://vitals.example' };
  const r = await worker.fetch(req('/.well-known/http-message-signatures-directory'), env, ex);
  assert.match(r.headers.get('content-type'), /^application\/http-message-signatures-directory\+json/);
  const body = await r.json(); assert.equal(body.keys.length, 1); assert.ok(!('d' in body.keys[0])); assert.equal(body.keys[0].crv, 'Ed25519');
  const params = r.headers.get('signature-input').replace(/^sig1=/, '');
  assert.match(params, /tag="http-message-signatures-directory"/); assert.match(params, /^\("@authority";req\)/);
  const base = `"@authority";req: vitals.example\n"@signature-params": ${params}`;
  assert.ok(await verify(r.headers.get('signature').match(/^sig1=:(.+):$/)[1], base));
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
