// Weekly link check. A page counts as missing only on 404, 410 or a domain that no longer exists;
// blocks, timeouts and server errors are ignored because many sites refuse automated visitors.
import { readFileSync, writeFileSync } from 'node:fs';
import { LINKS } from '../js/links.js';
import { fill } from '../js/lib.js';

const file = name => new URL(`../data/${name}`, import.meta.url);
const tools = JSON.parse(readFileSync(file('tools.json'), 'utf8'));
const { checked, dead: before } = JSON.parse(readFileSync(file('status.json'), 'utf8'));
const today = new Date().toISOString().slice(0, 10);
const strike = checked === today ? 0 : 1; // running it twice in a day isn't a second week

async function missing(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(20000), headers: { 'user-agent': 'Mozilla/5.0 (compatible; BosaTek-OSINT-link-check; +https://osint.bosatek.com)' } });
    await res.body?.cancel();
    return res.status === 404 || res.status === 410;
  } catch (e) { return e.cause?.code === 'ENOTFOUND'; }
}
async function check(urls) {
  const gone = [], queue = [...urls];
  await Promise.all(Array.from({ length: 20 }, async () => { for (let url; (url = queue.shift());) if (await missing(url)) gone.push(url); }));
  return gone.sort();
}

const gone = await check(tools.map(t => t.url));
if (gone.length > tools.length * 0.3) throw new Error(`${gone.length} of ${tools.length} looked missing. That points to a network problem, so nothing was saved.`);
const dead = Object.fromEntries(gone.map(url => [url, Math.max(1, (before[url] ?? 0) + strike)]));
writeFileSync(file('status.json'), JSON.stringify({ checked: today, dead }, null, 1) + '\n');
console.log(`${gone.length} of ${tools.length} missing, ${Object.values(dead).filter(n => n >= 2).length} hidden`);

// Prefilled links are only reported, for a person to fix in js/links.js.
const sample = { company: 'Cloudflare', domain: 'iana.org', email: 'info@example.com', username: 'github', ip: '1.1.1.1', person: 'Ada Lovelace' };
const prefilled = new Map(LINKS.map(l => [fill(l.url, { q: sample[l.types[0]], c: 'Cloudflare' }), l.name]));
for (const url of await check(prefilled.keys())) console.log(`::warning::Prefilled link may be broken: ${prefilled.get(url)} ${url}`);
