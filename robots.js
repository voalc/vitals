// Minimal robots.txt matcher (longest match wins, Allow wins ties).
export function robotsAllows(txt, agent, path) {
  const groups = []; let cur = null, lastUA = false;
  for (const raw of txt.split(/\r?\n/)) {
    const m = raw.split('#')[0].trim().match(/^([a-z-]+)\s*:\s*(.*)$/i);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === 'user-agent') { if (!lastUA) { cur = { agents: [], rules: [] }; groups.push(cur); } cur.agents.push(v.toLowerCase()); lastUA = true; }
    else { lastUA = false; if (cur && (k === 'allow' || k === 'disallow') && v) cur.rules.push([k, v]); }
  }
  const a = agent.toLowerCase();
  const own = groups.filter((g) => g.agents.includes(a));
  const use = own.length ? own : groups.filter((g) => g.agents.includes('*'));
  let best = { len: -1, allow: true };
  for (const g of use) for (const [k, v] of g.rules) {
    const end = v.endsWith('$');
    const pat = (end ? v.slice(0, -1) : v).replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    if (new RegExp('^' + pat + (end ? '$' : '')).test(path) && (v.length > best.len || (v.length === best.len && k === 'allow'))) best = { len: v.length, allow: k === 'allow' };
  }
  return best.allow;
}
