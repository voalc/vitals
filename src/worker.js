import { audit } from './audit.js';
import { makeSigner } from './wba.js';

const json = (body, status = 200, headers = {}) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store', ...headers } });

// One signer per isolate (the key never changes while the secret is the same).
let signerCache = { key: null, signer: null };
async function getSigner(env) {
  const key = `${env.WBA_PRIVATE_JWK || ''}|${env.WBA_AGENT_URL || ''}`;
  if (signerCache.key !== key) {
    let signer = null;
    try { signer = await makeSigner(env.WBA_PRIVATE_JWK, env.WBA_AGENT_URL); } catch (e) { console.error('Web Bot Auth disabled:', e.message); }
    signerCache = { key, signer };
  }
  return signerCache.signer;
}

// Every limiter is optional so local dev works, but production has all three (see wrangler.toml).
async function limited(binding, key) {
  if (!binding) return false;
  try { return !(await binding.limit({ key })).success; } catch { return false; }
}
const tooMany = (msg) => json({ error: msg }, 429, { 'retry-after': '60' });

async function handleAudit(request, env, execCtx, url) {
  if (request.method !== 'GET') return json({ error: 'Method not allowed' }, 405, { allow: 'GET' });
  // Only this site's own pages may call the API from a browser (stops other sites spending our quota).
  if (request.headers.get('sec-fetch-site') === 'cross-site') return json({ error: 'Cross-site requests are not allowed' }, 403);

  const raw = url.searchParams.get('url') || '';
  if (!raw || raw.length > 2048) return json({ error: 'Enter a URL (max 2048 characters)' }, 400);
  let target;
  try { target = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`); } catch { return json({ error: 'That does not look like a URL' }, 400); }

  // 1) per visitor, 2) cached answers are free, 3) per target site, 4) overall.
  if (await limited(env.LIMIT_IP, request.headers.get('cf-connecting-ip') || 'unknown')) return tooMany('Too many audits from your connection. Please wait a minute.');

  const cache = caches.default;
  const cacheKey = new Request(`${url.origin}/__audit-cache?u=${encodeURIComponent(target.href)}`);
  const hit = await cache.match(cacheKey);
  if (hit) return new Response(hit.body, { status: hit.status, headers: { ...Object.fromEntries(hit.headers), 'x-cache': 'HIT', 'cache-control': 'no-store' } });

  if (await limited(env.LIMIT_HOST, target.hostname.toLowerCase())) return tooMany('This site was audited a lot just now. Please try again in a minute.');
  if (await limited(env.LIMIT_GLOBAL, 'all')) return tooMany('The tool is busy. Please try again in a minute.');

  let status = 200, body;
  const res = { json: (b) => { body = b; }, status(s) { status = s; return this; } };
  await audit({ query: { url: raw } }, res, { n: 0, signer: await getSigner(env), selfHost: url.hostname });

  if (status === 200) {
    const toCache = Response.json(body, { headers: { 'cache-control': 'public, max-age=600' } });
    execCtx.waitUntil(cache.put(cacheKey, toCache));
  }
  return json(body, status, { 'x-cache': 'MISS' });
}

export default {
  async fetch(request, env, execCtx) {
    const url = new URL(request.url);
    if (url.pathname === '/.well-known/http-message-signatures-directory') {
      const signer = await getSigner(env);
      return signer ? signer.directoryResponse(url.host) : new Response('Not found', { status: 404 });
    }
    if (url.pathname === '/api/audit') return handleAudit(request, env, execCtx, url);
    if (url.pathname.startsWith('/api/')) return json({ error: 'Not found' }, 404);
    return env.ASSETS.fetch(request);
  },
};
