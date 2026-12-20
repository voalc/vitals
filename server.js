// Local / self-hosted server. Production on Cloudflare uses src/worker.js instead.
// Both run the same audit code (src/audit.js); this adds DNS-based SSRF checks and in-memory rate limits.
import express from 'express';
import dns from 'node:dns/promises';
import net from 'node:net';
import { audit } from './src/audit.js';

const app = express();
app.disable('x-powered-by');
app.use(express.static('public'));

const isPrivate = (ip) =>
  net.isIPv4(ip)
    ? /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip)
    : /^(::1|fc|fd|fe80|::ffff:)/i.test(ip) || ip === '::';

async function assertPublic(u, ctx = {}) {
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http(s) URLs are allowed');
  if (u.username || u.password || (u.port && !['80', '443'].includes(u.port))) throw new Error('Blocked: unsupported URL');
  if (ctx.selfHost && u.hostname.toLowerCase() === ctx.selfHost.toLowerCase()) throw new Error('Blocked: this tool cannot audit itself');
  if (net.isIP(u.hostname) || u.hostname.startsWith('[')) throw new Error('Use a domain name, not an IP address');
  const addrs = await dns.lookup(u.hostname, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivate(a.address))) throw new Error('Blocked: non-public address');
}

// Simple fixed-window limiter (per process). Fine for one small server; use a shared store if you scale out.
const buckets = new Map();
function hit(key, limit, windowMs = 60_000) {
  const now = Date.now(); const b = buckets.get(key);
  if (!b || now - b.start >= windowMs) { buckets.set(key, { start: now, n: 1 }); return true; }
  return ++b.n <= limit;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (now - b.start >= 60_000) buckets.delete(k); }, 60_000).unref();

app.get('/api/audit', async (req, res) => {
  if (req.get('sec-fetch-site') === 'cross-site') return res.status(403).json({ error: 'Cross-site requests are not allowed' });
  const raw = String(req.query.url || '');
  let host = '';
  try { host = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`).hostname.toLowerCase(); } catch { return res.status(400).json({ error: 'That does not look like a URL' }); }
  if (!hit(`ip:${req.ip}`, 8) || !hit(`host:${host}`, 10) || !hit('all', 120)) {
    res.set('retry-after', '60');
    return res.status(429).json({ error: 'Too many audits. Please wait a minute.' });
  }
  res.set('cache-control', 'no-store');
  await audit({ query: { url: raw } }, res, { n: 0, assertPublic, selfHost: req.hostname });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Voalc Vitals running on http://localhost:${port}`));
