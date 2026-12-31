// Weekly link check. A page counts as missing only on 404, 410, a domain that no longer exists or one that's up for sale;
// blocks, timeouts and server errors are ignored because many sites refuse automated visitors.
// GitHub tools that are archived or untouched for three years stay listed, with a label.
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { LINKS } from '../js/links.js';
import { fill } from '../js/lib.js';

const SELLERS = /(^|\.)(sedo|sedoparking|hugedomains|afternic|dan|bodis|parkingcrew|undeveloped|atom|squadhelp|brandbucket|forsale\.godaddy)\.com$/;
// What parking pages load, or how they bounce visitors to the ad page.
const PARKED = /src=["'][^"']*(sedoparking\.com|parkingcrew\.net|wsimg\.com\/parking|parklogic)|window\.location(\.href)?\s*=\s*["']\/lander/i;
const FOR_SALE = /<title[^>]*>[^<]*(domain( name)? (is )?for sale|buy this domain|(this )?domain is parked|parked domain)/i;

/** True when a tool's address now lands on a domain seller or a "for sale" page. */
export const sold = (url, final, html) => !SELLERS.test(new URL(url).hostname) && (SELLERS.test(new URL(final || url).hostname) || FOR_SALE.test(html) || PARKED.test(html));
const siteOf = url => new URL(url).hostname.split('.').slice(-2).join('.');
/** Automation can't tell a rename from a takeover, so these are listed for a person to look at. */
export const movedAway = (url, final) => !!final && siteOf(url) !== siteOf(final);
/** A shortcut that lands on a login page or a parent page, without the search term, has probably stopped working. */
export const lostSearch = (url, final, term) => {
  if (!final) return false;
  let text = final; // redirects often encode the term twice
  for (let prev; prev !== text;) { prev = text; text = text.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
  if (text.replaceAll('+', ' ').toLowerCase().includes(term.toLowerCase())) return false;
  const to = new URL(final).pathname;
  // fetch() drops the #fragment, so compare without it
  return /log-?in|sign-?in/i.test(to) || (final.split('#')[0] !== url.split('#')[0] && new URL(url).pathname.startsWith(to));
};
export const repoOf = url => url.match(/^https:\/\/(?:www\.)?github\.com\/([\w.-]+\/[\w.-]+?)\/?$/)?.[1];
export const staleNote = (repo, now = Date.now()) => (repo.archived ? 'Archived by its author'
  : now - Date.parse(repo.pushed_at) > 3 * 365 * 864e5 ? `Code unchanged since ${repo.pushed_at.slice(0, 4)}` : undefined);

async function start(res) {
  if (!res.ok || !res.headers.get('content-type')?.includes('html')) { await res.body?.cancel(); return ''; }
  let html = '';
  const decoder = new TextDecoder();
  for await (const chunk of res.body) { html += decoder.decode(chunk, { stream: true }); if (html.length > 30000) break; }
  return html;
}

/** One made-up or public lookup of each type, to try the prefilled links with. */
export const SAMPLE = { company: 'Cloudflare', domain: 'iana.org', email: 'info@example.com', username: 'github', ip: '1.1.1.1', person: 'Ada Lovelace', phone: '800-275-2273' };

async function visit(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(20000), headers: { 'user-agent': 'Mozilla/5.0 (compatible; BosaTek-OSINT-link-check; +https://osint.bosatek.com)' } });
    const html = await start(res);
    return { gone: res.status === 404 || res.status === 410 || sold(url, res.url, html), ok: res.ok, final: res.url };
  } catch (e) { return { gone: e.cause?.code === 'ENOTFOUND' }; }
}
async function check(urls) {
  const seen = new Map(), queue = [...urls];
  await Promise.all(Array.from({ length: 20 }, async () => { for (let url; (url = queue.shift());) seen.set(url, await visit(url)); }));
  return seen;
}

async function main() {
  const file = name => new URL(`../data/${name}`, import.meta.url);
  const tools = JSON.parse(readFileSync(file('tools.json'), 'utf8'));
  const { checked, dead: before, stale: staleBefore = {} } = JSON.parse(readFileSync(file('status.json'), 'utf8'));
  const today = new Date().toISOString().slice(0, 10);
  const strike = checked === today ? 0 : 1; // running it twice in a day isn't a second week

  const seen = await check(tools.map(t => t.url));
  const gone = [...seen].filter(([, v]) => v.gone).map(([url]) => url).sort();
  for (const [url, v] of seen) if (!v.gone && v.ok && movedAway(url, v.final)) console.log(`Moved: ${url} -> ${v.final}`);
  if (gone.length > tools.length * 0.3) throw new Error(`${gone.length} of ${tools.length} looked missing. That points to a network problem, so nothing was saved.`);
  const dead = Object.fromEntries(gone.map(url => [url, Math.max(1, (before[url] ?? 0) + strike)]));
  // Only api.github.com gets the token. If it won't answer, last week's label is kept.
  const headers = { 'user-agent': 'BosaTek-OSINT-link-check', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) };
  const stale = {};
  for (const { url } of tools) {
    const repo = repoOf(url);
    if (!repo) continue;
    const res = await fetch(`https://api.github.com/repos/${repo}`, { headers, signal: AbortSignal.timeout(20000) }).catch(() => null);
    const note = res?.ok ? staleNote(await res.json()) : staleBefore[url];
    if (note) stale[url] = note;
  }
  writeFileSync(file('status.json'), JSON.stringify({ checked: today, dead, stale }, null, 1) + '\n');
  console.log(`${Object.keys(stale).length} GitHub tools labelled as unmaintained`);
  console.log(`${gone.length} of ${tools.length} missing, ${Object.values(dead).filter(n => n >= 2).length} hidden`);

  // Prefilled links are only reported, for a person to fix in js/links.js.
  const better = { Mastodon: 'Gargron' }; // the usual sample has no account there
  const prefilled = new Map(LINKS.map(l => { const term = better[l.name] ?? SAMPLE[l.types[0]]; return [fill(l.url, { q: term, c: 'Cloudflare', n: term }), { name: l.name, term, login: l.login }]; }));
  for (const [url, v] of await check(prefilled.keys())) {
    const { name, term, login } = prefilled.get(url);
    // OpenPGP answers 404 when there's simply no key for the address.
    if (v.gone && name !== 'OpenPGP keys') console.log(`::warning::Prefilled link may be broken: ${name} ${url}`);
    else if (!login && lostSearch(url, v.final, term)) console.log(`::warning::Prefilled link may drop the search: ${name} ${url} -> ${v.final}`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main();
