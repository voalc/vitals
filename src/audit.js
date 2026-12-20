import * as cheerio from 'cheerio';
import { robotsAllows } from '../robots.js';

const UA = 'VoalcVitalsBot/0.1 (+https://vitals.voalc.com/bot)';
// Hard ceiling on outbound requests per audit (Workers Free allows 50 subrequests per invocation).
const MAX_SUBREQUESTS = 40;

// SSRF guard for Workers: public hostnames on default ports only (Cloudflare also cannot reach private networks).
async function assertPublic(u, ctx = {}) {
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http(s) URLs are allowed');
  if (u.username || u.password || (u.port && !['80', '443'].includes(u.port))) throw new Error('Blocked: unsupported URL');
  const h = u.hostname.toLowerCase();
  if (ctx.selfHost && h === ctx.selfHost.toLowerCase()) throw new Error('Blocked: this tool cannot audit itself');
  if (/^[\d.]+$/.test(h) || h.includes(':')) throw new Error('Use a domain name, not an IP address');
  if (h.startsWith('[') || !h.includes('.') || /\.(local|localhost|internal|lan|home)$/.test(h)
    || /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(h)) throw new Error('Blocked: non-public address');
}

async function send(u, ctx, timeout) {
  if (++ctx.n > MAX_SUBREQUESTS) throw new Error('This page needs too many requests to audit');
  const headers = { 'user-agent': UA, ...(ctx.signer ? await ctx.signer.requestHeaders(u.host) : {}) };
  return fetch(u, { redirect: 'manual', headers, signal: AbortSignal.timeout(timeout) });
}

async function safeFetch(url, hops = 4, ctx) {
  let u = new URL(url);
  for (let i = 0; i <= hops; i++) {
    await (ctx.assertPublic || assertPublic)(u, ctx);
    const r = await send(u, ctx, 10000);
    if (r.status >= 300 && r.status < 400 && r.headers.get('location')) { u = new URL(r.headers.get('location'), u); continue; }
    return { r, finalUrl: u.href };
  }
  throw new Error('Too many redirects');
}

// Follow redirects manually and record each hop (max 6 requests).
async function trace(url, ctx) {
  const hops = []; let u = new URL(url);
  for (let i = 0; i < 6; i++) {
    await (ctx.assertPublic || assertPublic)(u, ctx);
    const r = await send(u, ctx, 8000);
    hops.push(`${r.status} ${u.href}`);
    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) { u = new URL(loc, u); continue; }
    break;
  }
  return hops;
}
const text = async (r) => (await r.text()).slice(0, 1_000_000);
const chk = (id, label, status, value, tip) => ({ id, label, status, value, tip });

export async function audit(req, res, ctx = {}) {
  ctx.n = 0;
  try {
    if (String(req.query.url || '').length > 2048) throw new Error('URL is too long');
    const target = new URL(/^https?:\/\//i.test(req.query.url) ? req.query.url : `https://${req.query.url}`);
    // Politeness: if robots.txt has a group addressed to VoalcVitalsBot that disallows this page, stop.
    let robotsPre = '';
    try { const rr = await safeFetch(`${target.origin}/robots.txt`, 4, ctx); if (rr.r.ok) robotsPre = await text(rr.r); } catch {}
    if (/^\s*user-agent:\s*voalcvitalsbot\b/im.test(robotsPre) && !robotsAllows(robotsPre, 'VoalcVitalsBot', target.pathname + target.search)) {
      return res.json({
        url: target.href, fetchedAt: new Date().toISOString(), status: 0, blocked: true,
        reason: "This site's robots.txt asks VoalcVitalsBot not to fetch this page, so it was not audited.",
        checks: [chk('robotsrule', 'robots.txt allows VoalcVitalsBot', 'fail', 'Disallowed for VoalcVitalsBot', 'Remove or adjust the User-agent: VoalcVitalsBot rule to audit this page.')],
      });
    }
    const { r, finalUrl } = await safeFetch(target.href, 4, ctx);
    const html = await text(r);
    const $ = cheerio.load(html);
    const origin = new URL(finalUrl).origin;
    const c = [];

    // An error or bot-challenge page is not the real page: report it instead of scoring it.
    const mitigated = r.headers.get('cf-mitigated');
    if (r.status >= 400 || mitigated) {
      const bot = mitigated || [401, 403, 429, 503].includes(r.status);
      const xr = (r.headers.get('x-robots-tag') || '').toLowerCase();
      return res.json({
        url: finalUrl, fetchedAt: new Date().toISOString(), status: r.status, blocked: true,
        reason: bot
          ? `The site answered HTTP ${r.status} to our crawler, which usually means bot protection (for example Cloudflare). The response is an error page, not your real page, so on-page checks were not scored.`
          : `The page returned HTTP ${r.status}, so its content was not audited.`,
        checks: [
          chk('index', 'Indexability', 'fail', `HTTP ${r.status}; X-Robots-Tag: ${xr || 'none'}`, 'Return 200 for the page. If a firewall blocks our crawler, allow the VoalcVitalsBot user agent (see /bot) or audit a URL it can reach.'),
          chk('https', 'HTTPS', finalUrl.startsWith('https') ? 'pass' : 'fail', finalUrl, 'Serve the site over HTTPS and redirect HTTP to it.'),
        ],
      });
    }

    const title = $('title').first().text().trim();
    c.push(chk('title', 'Title tag', !title ? 'fail' : title.length < 30 || title.length > 60 ? 'warn' : 'pass', title || 'Missing', 'Aim for 30–60 characters, unique per page, primary keyword near the start.'));
    const md = $('meta[name="description"]').attr('content')?.trim();
    c.push(chk('meta', 'Meta description', !md ? 'fail' : md.length < 70 || md.length > 160 ? 'warn' : 'pass', md ? `${md} (${md.length})` : 'Missing', 'Write a compelling 70–160 character summary.'));
    const h1 = $('h1').map((_, e) => $(e).text().trim()).get();
    c.push(chk('h1', 'H1 heading', h1.length === 1 ? 'pass' : 'warn', h1.length ? `${h1.length} found: ${h1[0]}` : 'Missing', 'Use exactly one descriptive H1 per page.'));
    const canon = $('link[rel="canonical"]').attr('href');
    c.push(chk('canonical', 'Canonical URL', canon ? 'pass' : 'warn', canon || 'Missing', 'Add a self-referencing canonical to avoid duplicate content.'));
    c.push(chk('viewport', 'Mobile viewport', $('meta[name="viewport"]').length ? 'pass' : 'fail', $('meta[name="viewport"]').attr('content') || 'Missing', 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'));
    c.push(chk('lang', 'HTML lang', $('html').attr('lang') ? 'pass' : 'warn', $('html').attr('lang') || 'Missing', 'Set the lang attribute on <html>.'));
    const imgs = $('img'), noAlt = imgs.filter((_, e) => $(e).attr('alt') === undefined).length;
    // Links whose only content is image(s) with empty alt and no other accessible name (Lighthouse "link-name")
    const unnamedLinks = $('a[href]').filter((_, a) => {
      const $a = $(a);
      if ($a.attr('aria-label')?.trim() || $a.attr('aria-labelledby') || $a.attr('title')?.trim()) return false;
      if ($a.clone().find('img,svg').remove().end().text().trim()) return false;
      const im = $a.find('img');
      return im.length > 0 && im.toArray().every((e) => !($(e).attr('alt') || '').trim());
    }).length;
    c.push(chk('alt', 'Image alt text', noAlt || unnamedLinks ? 'warn' : 'pass', `${noAlt} of ${imgs.length} images lack alt; ${unnamedLinks} image link(s) have no accessible name`, 'Describe meaningful images; use alt="" only for decorative ones, and give image-only links a descriptive alt or aria-label.'));
    c.push(chk('og', 'Open Graph tags', $('meta[property="og:title"]').length ? 'pass' : 'warn', $('meta[property="og:title"]').attr('content') || 'Missing', 'Add og:title, og:description, og:image for better sharing.'));
    c.push(chk('https', 'HTTPS', finalUrl.startsWith('https') ? 'pass' : 'fail', finalUrl, 'Serve the site over HTTPS and redirect HTTP to it.'));

    // Extra checks: structured data, hreflang, content depth, security headers
    const ld = $('script[type="application/ld+json"]').length;
    c.push(chk('schema', 'Structured data (JSON-LD)', ld ? 'pass' : 'warn', ld ? `${ld} block(s)` : 'None found', 'Add schema.org JSON-LD (Organization, Article, Product, FAQ…) for rich results.'));
    const hl = $('link[rel="alternate"][hreflang]').length;
    c.push(chk('hreflang', 'Hreflang', hl ? 'pass' : 'info', hl ? `${hl} alternate(s)` : 'None (fine for single-language sites)', 'Multilingual sites should declare hreflang alternates, including x-default.'));
    const words = $('body').clone().find('script,style,noscript').remove().end().text().split(/\s+/).filter(Boolean).length;
    c.push(chk('words', 'Content length', words < 300 ? 'warn' : 'pass', `${words} words`, 'Thin pages rarely rank; cover the topic fully and match search intent.'));
    const missing = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'referrer-policy'].filter((h) => !r.headers.get(h));
    c.push(chk('headers', 'Security headers', missing.length ? 'warn' : 'pass', missing.length ? `Missing: ${missing.join(', ')}` : 'All key headers present', 'Add HSTS, CSP, X-Content-Type-Options and Referrer-Policy at your server or CDN.'));

    // Indexability
    const robotsMeta = ($('meta[name="robots"]').attr('content') || '').toLowerCase();
    const xrobots = (r.headers.get('x-robots-tag') || '').toLowerCase();
    const noindex = /noindex/.test(robotsMeta + xrobots);
    const idxOk = r.status === 200 && !noindex;
    c.push(chk('index', 'Indexability', idxOk ? 'pass' : 'fail', `HTTP ${r.status}; meta robots: ${robotsMeta || 'none'}; X-Robots-Tag: ${xrobots || 'none'}`, 'Return 200 and remove noindex if the page should rank.'));

    // robots.txt, sitemap, llms.txt
    let robots = '', sitemapUrls = [];
    if (origin === target.origin) robots = robotsPre;
    else try { const rr = await safeFetch(`${origin}/robots.txt`, 4, ctx); if (rr.r.ok) robots = await text(rr.r); } catch {}
    c.push(chk('robots', 'robots.txt', robots ? 'pass' : 'warn', robots ? `Found (${robots.split('\n').length} lines)` : 'Not found', 'Provide /robots.txt and reference your sitemap in it.'));
    sitemapUrls = [...robots.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
    if (!sitemapUrls.length) sitemapUrls = [`${origin}/sitemap.xml`];
    let smOk = null;
    for (const s of sitemapUrls.slice(0, 3)) {
      try { const sr = await safeFetch(s, 4, ctx); if (sr.r.ok && /<(urlset|sitemapindex)/.test(await text(sr.r))) { smOk = s; break; } } catch {}
    }
    const smInsecure = !!smOk && origin.startsWith('https:') && /^http:/i.test(smOk);
    c.push(chk('sitemap', 'XML sitemap', smOk && !smInsecure ? 'pass' : 'warn', smOk ? (smInsecure ? `${smOk} (http:// sitemap on an https:// site)` : smOk) : 'Not found', smInsecure ? 'Reference the https:// sitemap URL in robots.txt.' : 'Publish /sitemap.xml and list it in robots.txt.'));
    let llms = null;
    try { const lr = await safeFetch(`${origin}/llms.txt`, 4, ctx); if (lr.r.ok && !/<html/i.test((await text(lr.r)).slice(0, 300))) llms = `${origin}/llms.txt`; } catch {}
    c.push(chk('llms', 'llms.txt', llms ? 'pass' : 'info', llms || 'Not found', 'Optional: add /llms.txt to guide AI crawlers (see llmstxt.org).'));

    // Lightweight single-page checks (no crawling)
    const fu = new URL(finalUrl), pagePath = fu.pathname + fu.search;
    let internal = 0, external = 0, nofollow = 0, generic = 0;
    $('a[href]').each((_, a) => {
      let u; try { u = new URL($(a).attr('href'), finalUrl); } catch { return; }
      if (!/^https?:$/.test(u.protocol)) return;
      u.hostname === fu.hostname ? internal++ : external++;
      if (/nofollow/i.test($(a).attr('rel') || '')) nofollow++;
      if (/^(click here|here|read more|more|learn more|this link)$/i.test($(a).text().trim())) generic++;
    });
    const manyLinks = internal + external > 250 || external > 100;
    c.push(chk('links', 'Links on this page', !internal || generic ? 'warn' : manyLinks ? 'info' : 'pass', `${internal} internal, ${external} external, ${nofollow} nofollow, ${generic} generic anchors`, 'Link to related pages with descriptive anchor text, not "click here".'));
    const hs = $('h1,h2,h3,h4,h5,h6').map((_, e) => +e.name[1]).get();
    const skips = hs.filter((l, i) => i && l - hs[i - 1] > 1).length;
    c.push(chk('headings', 'Heading structure', !hs.length ? 'info' : skips ? 'warn' : 'pass', `${hs.length} headings, ${skips} skipped level(s)`, 'Keep a logical H1 → H2 → H3 outline without skipping levels.'));
    const noDim = imgs.filter((_, e) => !$(e).attr('width') || !$(e).attr('height')).length;
    const legacy = imgs.filter((_, e) => /\.(jpe?g|png|gif)(\?|$)/i.test($(e).attr('src') || '')).length;
    const eager = imgs.filter((i, e) => i > 1 && $(e).attr('loading') !== 'lazy').length;
    c.push(chk('images', 'Image optimisation', noDim || eager ? 'warn' : 'pass', `${imgs.length} images: ${noDim} without width/height, ${eager} below the fold not lazy-loaded, ${legacy} in JPEG/PNG/GIF`, 'Set width/height (prevents layout shift), lazy-load below-the-fold images, prefer WebP/AVIF.'));
    c.push(chk('robotsrule', 'Googlebot allowed by robots.txt', !robots ? 'info' : robotsAllows(robots, 'Googlebot', pagePath) ? 'pass' : 'fail', !robots ? 'Allowed (no robots.txt present)' : robotsAllows(robots, 'Googlebot', pagePath) ? 'Allowed' : 'Blocked by a Disallow rule', 'Remove the matching Disallow rule if this page should be crawled.'));
    const bots = ['GPTBot', 'ClaudeBot', 'Google-Extended', 'PerplexityBot', 'CCBot'];
    const blockedBots = bots.filter((b) => !robotsAllows(robots, b, pagePath));
    c.push(chk('aibots', 'AI crawler access', 'info', blockedBots.length ? `Blocked: ${blockedBots.join(', ')}` : 'No AI crawlers blocked', 'Decide on purpose which AI crawlers may use your content, and set it in robots.txt.'));
    try {
      const sm = await readSitemap(origin, ctx, robots);
      const listed = sm.has(strip(finalUrl));
      c.push(chk('insitemap', 'This URL in sitemap', !smOk ? 'info' : !sm.size ? 'warn' : listed ? 'pass' : 'warn', !smOk ? 'Skipped: no sitemap found' : sm.size ? `${listed ? 'Listed' : 'Not listed'} (${sm.size} URLs read)` : 'No sitemap URLs read', 'Include every indexable canonical URL in your XML sitemap.'));
    } catch {}
    try {
      const hops = await trace(target.href, ctx), n = hops.length - 1;
      c.push(chk('redirects', 'Redirect chain', n > 1 ? 'warn' : 'pass', hops.join(' → '), 'Redirect straight to the final URL in one hop.'));
      if (target.protocol === 'https:') {
        const h2 = await trace(`http://${target.host}${target.pathname}`, ctx), last = h2[h2.length - 1] || '';
        c.push(chk('httpredirect', 'HTTP → HTTPS redirect', /^\d+ https:/.test(last) && h2.length <= 3 ? 'pass' : 'fail', h2.join(' → '), 'Force a single 301 from http:// to https://.'));
      }
    } catch {}

    res.json({ url: finalUrl, fetchedAt: new Date().toISOString(), checks: c });
  } catch (e) { res.status(400).json({ error: e.message }); }
}

// ---- Sitemap helpers (max 3 fetches) ----
const norm = (u) => (/^https?:\/\//i.test(u) ? u : `https://${u}`);
const strip = (h) => h.replace(/\/$/, '');
async function readSitemap(origin, ctx, robots = '') {
  let queue = [...robots.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
  if (!queue.length) queue = [`${origin}/sitemap.xml`];
  const out = new Map(); let fetched = 0;
  while (queue.length && fetched++ < 3) {
    try {
      const { r } = await safeFetch(queue.shift(), 4, ctx); if (!r.ok) continue;
      const x = await text(r);
      if (/<sitemapindex/.test(x)) { queue.push(...[...x.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)].map((m) => m[1]).slice(0, 2)); continue; }
      for (const m of x.matchAll(/<url>([\s\S]*?)<\/url>/g)) {
        const loc = m[1].match(/<loc>\s*([^<\s]+)\s*<\/loc>/)?.[1]; const pr = m[1].match(/<priority>\s*([\d.]+)/)?.[1];
        if (loc && out.size < 1000) out.set(strip(loc), pr ? +pr : null);
      }
    } catch {}
  }
  return out;
}
