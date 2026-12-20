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
  let u = new URL(url); u.hash = '';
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
// Many single-page-app hosts answer /robots.txt with the HTML app shell (HTTP 200): that is not a robots.txt.
const looksHtml = (t) => /^\s*<(!doctype|html|head|body)\b/i.test(t);
const robotsText = async (r) => { const t = r.ok ? await text(r) : ''; return looksHtml(t) ? '' : t; };
const decodeXml = (s) => s.replace(/^<!\[CDATA\[|\]\]>$/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');

export async function audit(req, res, ctx = {}) {
  ctx.n = 0;
  try {
    if (String(req.query.url || '').length > 2048) throw new Error('URL is too long');
    const target = new URL(/^https?:\/\//i.test(req.query.url) ? req.query.url : `https://${req.query.url}`);
    target.hash = ''; // fragments are never sent to the server
    // Politeness: if robots.txt has a group addressed to VoalcVitalsBot that disallows this page, stop.
    let robotsPre = '';
    try { const rr = await safeFetch(`${target.origin}/robots.txt`, 4, ctx); robotsPre = await robotsText(rr.r); } catch {}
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

    // Meta names are case-insensitive in practice (name="Description", name="ROBOTS" are common).
    const metaTag = (n) => $('meta').filter((_, e) => ($(e).attr('name') || '').trim().toLowerCase() === n).map((_, e) => $(e).attr('content') || '').get().join(', ');
    // Only the <head> title counts; an inline SVG <title> in the body is not the page title.
    const title = $('head title').first().text().trim();
    c.push(chk('title', 'Title tag', !title ? 'fail' : title.length < 30 || title.length > 60 ? 'warn' : 'pass', title || 'Missing', 'Aim for 30–60 characters, unique per page, primary keyword near the start.'));
    const md = metaTag('description').trim();
    c.push(chk('meta', 'Meta description', !md ? 'fail' : md.length < 70 || md.length > 160 ? 'warn' : 'pass', md ? `${md} (${md.length})` : 'Missing', 'Write a compelling 70–160 character summary.'));
    const h1 = $('h1').map((_, e) => $(e).text().trim()).get();
    // A page whose HTML is an empty shell filled in by JavaScript: Googlebot renders JS, this tool does not.
    const bodyWords = (() => { const b = $('body').clone(); b.find('script,style,noscript,template').remove(); b.find('*').after(' '); return b.text().split(/\s+/).filter(Boolean).length; })();
    const csr = bodyWords < 50 && $('script[src]').length > 0;
    // Several H1s are allowed by HTML5 and Google, so more than one is a note, not a warning.
    c.push(chk('h1', 'H1 heading', h1.length === 1 ? 'pass' : h1.length ? 'info' : csr ? 'info' : 'warn',
      h1.length ? `${h1.length} found: ${h1[0]}` : csr ? 'Missing in the HTML (the page looks client-side rendered, so the H1 may be added by JavaScript)' : 'Missing',
      'Prefer one descriptive H1 per page, present in the server HTML.'));
    const canon = $('link[rel="canonical"]').attr('href')?.trim();
    const pageNoHash = new URL(finalUrl); pageNoHash.hash = '';
    let canonOther = false;
    try { if (canon) canonOther = strip(new URL(canon, finalUrl).href.split('#')[0]) !== strip(pageNoHash.href); } catch { canonOther = true; }
    c.push(chk('canonical', 'Canonical URL', !canon || canonOther ? 'warn' : 'pass', !canon ? 'Missing' : canonOther ? `${canon} (differs from this page's URL ${pageNoHash.href}; fine only if intentional)` : canon, 'Add a self-referencing canonical to avoid duplicate content.'));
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
    const og = (k) => $(`meta[property="og:${k}" i],meta[name="og:${k}" i]`).attr('content')?.trim();
    const ogMissing = ['title', 'description', 'image'].filter((k) => !og(k)).map((k) => `og:${k}`);
    c.push(chk('og', 'Open Graph tags', ogMissing.length ? 'warn' : 'pass', ogMissing.length ? `${og('title') || 'No og:title'} (missing: ${ogMissing.join(', ')})` : og('title'), 'Add og:title, og:description, og:image for better sharing.'));
    c.push(chk('https', 'HTTPS', finalUrl.startsWith('https') ? 'pass' : 'fail', finalUrl, 'Serve the site over HTTPS and redirect HTTP to it.'));

    // Extra checks: structured data, hreflang, content depth, security headers
    const ldBlocks = $('script[type="application/ld+json"]').map((_, e) => $(e).text()).get();
    const ldBad = ldBlocks.filter((t) => { try { JSON.parse(t); return false; } catch { return true; } }).length;
    const ld = ldBlocks.length;
    c.push(chk('schema', 'Structured data (JSON-LD)', !ld || ldBad ? 'warn' : 'pass', ld ? `${ld} block(s)${ldBad ? `, ${ldBad} with invalid JSON` : ''}` : 'None found', 'Add valid schema.org JSON-LD (Organization, Article, Product, FAQ…) for rich results.'));
    const hl = $('link[rel="alternate"][hreflang]').length;
    c.push(chk('hreflang', 'Hreflang', hl ? 'pass' : 'info', hl ? `${hl} alternate(s)` : 'None (fine for single-language sites)', 'Multilingual sites should declare hreflang alternates, including x-default.'));
    // bodyWords inserts a space after every element, so minified HTML ("<p>a b</p><p>c d</p>") is not undercounted.
    const words = bodyWords;
    c.push(chk('words', 'Content length', csr ? 'info' : words < 300 ? 'warn' : 'pass', csr ? `${words} words in the HTML (the page looks client-side rendered; Googlebot runs JavaScript, this tool does not)` : `${words} words`, 'Thin pages rarely rank; cover the topic fully and match search intent.'));
    // CSP and Referrer-Policy can also be set with <meta>; HSTS and nosniff cannot.
    const viaMeta = { 'content-security-policy': $('meta[http-equiv="content-security-policy" i]').length > 0, 'referrer-policy': $('meta[name="referrer" i]').length > 0 };
    const missing = ['strict-transport-security', 'content-security-policy', 'x-content-type-options', 'referrer-policy'].filter((h) => !r.headers.get(h) && !viaMeta[h]);
    c.push(chk('headers', 'Security headers', missing.length ? 'warn' : 'pass', missing.length ? `Missing: ${missing.join(', ')}` : 'All key headers present', 'Add HSTS, CSP, X-Content-Type-Options and Referrer-Policy at your server or CDN.'));

    // Indexability
    // "none" is itself a directive (= noindex, nofollow); also honour <meta name="googlebot">.
    const robotsMeta = `${metaTag('robots')}, ${metaTag('googlebot')}`.replace(/^, |, $/g, '').toLowerCase();
    const xrobots = (r.headers.get('x-robots-tag') || '').toLowerCase();
    const noindex = /(^|[\s,:])(noindex|none)(?=$|[\s,])/.test(robotsMeta + ' ' + xrobots);
    const idxOk = r.status === 200 && !noindex;
    c.push(chk('index', 'Indexability', idxOk ? 'pass' : 'fail', `HTTP ${r.status}; meta robots: ${robotsMeta || '(not set)'}; X-Robots-Tag: ${xrobots || '(not set)'}`, 'Return 200 and remove noindex if the page should rank.'));

    // robots.txt, sitemap, llms.txt
    let robots = '', sitemapUrls = [];
    if (origin === target.origin) robots = robotsPre;
    else try { const rr = await safeFetch(`${origin}/robots.txt`, 4, ctx); robots = await robotsText(rr.r); } catch {}
    c.push(chk('robots', 'robots.txt', robots.trim() ? 'pass' : 'warn', robots.trim() ? `Found (${robots.split(/\r?\n/).filter((l) => l.trim()).length} lines)` : 'Not found', 'Provide /robots.txt and reference your sitemap in it.'));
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
    const bare = (h) => h.replace(/^www\./, ''); // www and the bare domain are the same site
    $('a[href]').each((_, a) => {
      const href = ($(a).attr('href') || '').trim();
      if (href.startsWith('#')) return; // in-page jump links are neither internal nor external pages
      let u; try { u = new URL(href, finalUrl); } catch { return; }
      if (!/^https?:$/.test(u.protocol)) return;
      bare(u.hostname) === bare(fu.hostname) ? internal++ : external++;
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
    // Images in the header/nav or marked fetchpriority=high are above the fold (logo, hero) and should not be lazy.
    const eager = imgs.filter((_, e) => !$(e).closest('header,nav').length && ($(e).attr('fetchpriority') || '').toLowerCase() !== 'high').filter((i, e) => i > 1 && $(e).attr('loading') !== 'lazy').length;
    c.push(chk('images', 'Image optimisation', noDim || eager ? 'warn' : 'pass', `${imgs.length} images: ${noDim} without width/height, ${eager} below the fold not lazy-loaded, ${legacy} in JPEG/PNG/GIF`, 'Set width/height (prevents layout shift), lazy-load below-the-fold images, prefer WebP/AVIF.'));
    c.push(chk('robotsrule', 'Googlebot allowed by robots.txt', !robots ? 'info' : robotsAllows(robots, 'Googlebot', pagePath) ? 'pass' : 'fail', !robots ? 'Allowed (no robots.txt present)' : robotsAllows(robots, 'Googlebot', pagePath) ? 'Allowed' : 'Blocked by a Disallow rule', 'Remove the matching Disallow rule if this page should be crawled.'));
    const bots = ['GPTBot', 'ClaudeBot', 'Google-Extended', 'PerplexityBot', 'CCBot'];
    const blockedBots = bots.filter((b) => !robotsAllows(robots, b, pagePath));
    c.push(chk('aibots', 'AI crawler access', 'info', blockedBots.length ? `Blocked: ${blockedBots.join(', ')}` : 'No AI crawlers blocked', 'Decide on purpose which AI crawlers may use your content, and set it in robots.txt.'));
    try {
      const key = strip(pageNoHash.href), sm = await readSitemap(origin, ctx, robots, key);
      const listed = sm.has(key), listedHttp = !listed && key.startsWith('https:') && sm.has(key.replace(/^https:/, 'http:'));
      // Unlisted + sitemap only partly read = we cannot tell, so say so instead of warning.
      const status = !smOk ? 'info' : !sm.size ? 'warn' : listed ? 'pass' : listedHttp ? 'warn' : sm.partial ? 'info' : 'warn';
      const value = !smOk ? 'Skipped: no sitemap found' : !sm.size ? 'No sitemap URLs read'
        : listed ? `Listed (${sm.size} URLs read)`
        : listedHttp ? `Listed only as http:// (${sm.size} URLs read); list the https:// URL`
        : sm.partial ? `Not found in the ${sm.size} URLs read; the sitemap is too large to read fully, so this is inconclusive`
        : `Not listed (${sm.size} URLs read)`;
      c.push(chk('insitemap', 'This URL in sitemap', status, value, 'Include every indexable canonical URL in your XML sitemap.'));
    } catch {}
    try {
      const hops = await trace(target.href, ctx), n = hops.length - 1;
      c.push(chk('redirects', 'Redirect chain', n > 1 ? 'warn' : 'pass', hops.join(' → '), 'Redirect straight to the final URL in one hop.'));
      if (target.protocol === 'https:') {
        const h2 = await trace(`http://${target.host}${target.pathname}`, ctx), last = h2[h2.length - 1] || '';
        const toHttps = /^\d+ https:/.test(last) && h2.length >= 2 && h2.length <= 3;
        // Pass only for one permanent hop (301/308); a 302/307 or a two-hop chain still works but is a warning.
        const status = !toHttps ? 'fail' : h2.length === 2 && /^30[18] /.test(h2[0]) ? 'pass' : 'warn';
        c.push(chk('httpredirect', 'HTTP → HTTPS redirect', status, h2.join(' → '), 'Force a single 301 from http:// to https://.'));
      }
    } catch {}

    res.json({ url: finalUrl, fetchedAt: new Date().toISOString(), checks: c });
  } catch (e) { res.status(400).json({ error: e.message }); }
}

// ---- Sitemap helpers (max 3 fetches) ----
const norm = (u) => (/^https?:\/\//i.test(u) ? u : `https://${u}`);
const strip = (h) => h.replace(/\/$/, '');
// Reads up to 5 sitemap files (index children included) and stops as soon as `want` is found.
// out.partial is true when something was left unread (file limit, URL cap or 1 MB text cap).
async function readSitemap(origin, ctx, robots = '', want = '') {
  let queue = [...robots.matchAll(/^sitemap:\s*(\S+)/gim)].map((m) => m[1]);
  if (!queue.length) queue = [`${origin}/sitemap.xml`];
  const out = new Map(); let fetched = 0; out.partial = false;
  const wantHttp = want.replace(/^https:/, 'http:');
  while (queue.length) {
    if (fetched++ >= 5) { out.partial = true; break; }
    try {
      const { r } = await safeFetch(queue.shift(), 4, ctx); if (!r.ok) continue;
      const x = await text(r);
      if (x.length >= 1_000_000) out.partial = true;
      if (/<sitemapindex/.test(x)) {
        const kids = [...x.matchAll(/<loc>\s*([\s\S]+?)\s*<\/loc>/g)].map((m) => decodeXml(m[1]));
        queue.push(...kids.slice(0, 4)); if (kids.length > 4) out.partial = true; continue;
      }
      for (const m of x.matchAll(/<url>([\s\S]*?)<\/url>/g)) {
        const loc = m[1].match(/<loc>\s*([\s\S]+?)\s*<\/loc>/)?.[1]; const pr = m[1].match(/<priority>\s*([\d.]+)/)?.[1];
        if (!loc) continue;
        if (out.size < 5000) out.set(strip(decodeXml(loc)), pr ? +pr : null); else out.partial = true;
      }
      if (want && (out.has(want) || out.has(wantHttp))) { out.partial = false; break; }
    } catch {}
  }
  if (queue.length) out.partial = true;
  return out;
}
