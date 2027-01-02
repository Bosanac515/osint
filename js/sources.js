// Live lookups. Every host used here must also be in the connect-src list in index.html (a test checks).
import { tabKey } from './dom.js?v=040e330f28';
import { describePort } from './issues.js?v=040e330f28';
import { dnsRecords, mailPolicy, parseCertspotter, parseCrt, parseGleif, parseHostList, parseHostSearch, parseRdap, parseRealm, parseSec, parseUrlscan, servicesFrom } from './lib.js?v=040e330f28';
import { parseDnc, parseFcc, parsePrefix, phoneFacts } from './phone.js?v=040e330f28';
import { namesakes, parseOrcid } from './people.js?v=040e330f28';

const MAX_BYTES = 15e6;

/** GET with no cookies, no referrer, a deadline and a size cap. `allow` lists non-200 statuses the caller handles. */
export async function get(url, { signal, as = 'json', wait = 20000, headers, body, allow = [] } = {}) {
  let res;
  try {
    res = await fetch(url, { method: body ? 'POST' : 'GET', body, headers, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store', signal: AbortSignal.any([AbortSignal.timeout(wait), ...(signal ? [signal] : [])]) });
  } catch (e) {
    if (signal?.aborted) throw e;
    throw new Error(e.name === 'TimeoutError' ? 'Took too long to answer' : 'Didn’t answer');
  }
  if (allow.includes(res.status)) return null;
  if (res.status === 401) throw new Error('That key was rejected');
  if (res.status === 429 || res.status === 403) throw new Error('Too many lookups from your connection, try again later');
  if (!res.ok) throw new Error(`Answered with error ${res.status}`);
  const chunks = [];
  let size = 0;
  for (const reader = res.body.getReader(); ;) {
    const { done, value } = await reader.read();
    if (done) break;
    if ((size += value.length) > MAX_BYTES) { reader.cancel(); throw new Error('Answer was too large to load here'); }
    chunks.push(value);
  }
  const text = await new Blob(chunks).text();
  if (as === 'text') return text;
  try { return JSON.parse(text); } catch { throw new Error('Sent back something unreadable'); }
}

const DOH = 'https://cloudflare-dns.com/dns-query';
export const dns = async (name, type, signal) => dnsRecords(await get(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { signal, headers: { accept: 'application/dns-json' } }));

/** Follows a name to its addresses. `missing` means DNS says the name, or what it points to, doesn't exist. */
export async function resolve(name, signal) {
  const ask = type => get(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { signal, headers: { accept: 'application/dns-json' } });
  let json = await ask('A');
  if (json.Status !== 3 && !dnsRecords(json).some(r => r.type === 'A')) json = await ask('AAAA');
  if (json.Status !== 0 && json.Status !== 3) throw new Error('DNS error');
  const records = dnsRecords(json);
  return { missing: json.Status === 3, cnames: records.filter(r => r.type === 'CNAME').map(r => r.data.toLowerCase()), ips: records.filter(r => ['A', 'AAAA'].includes(r.type)).map(r => r.data) };
}

// Addresses on these networks are shared by thousands of sites, so their ports and versions say nothing about the target.
const SHARED = /cloudflare|akamai|fastly|incapsula|imperva|sucuri|edgecast|github|squarespace|shopify|weebly|wix|automattic|netlify|vercel/i;
const MAX_IPS = 60;
let kev; // CISA's known-exploited list, copied into this site weekly

/** Looks up what Shodan has already seen on each address, then ranks possible CVEs by how likely they are to be used. */
export async function exposure(ips, signal, tell = () => {}, cdn = new Map()) {
  const list = [...ips.keys()].slice(0, MAX_IPS), queue = [...list], out = [], owners = new Map(), cves = new Map();
  let done = 0, failed = 0;
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let ip; (ip = queue.shift());) {
      try {
        const [seen, net] = await Promise.all([
          get(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, { signal, allow: [404] }),
          get(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`, { signal }),
        ]);
        const owner = cdn.get(ip) ?? net.data.asns[0]?.holder?.replace(/^\S+ - /, '').replace(/,? (inc|llc|ltd|corp|co)\.?$/i, '') ?? 'Unknown network', shared = cdn.has(ip) || SHARED.test(owner) || !!seen?.tags?.includes('cdn');
        const entry = owners.get(owner) ?? { ips: [], hosts: new Set(), shared };
        entry.ips.push(ip); for (const h of ips.get(ip)) entry.hosts.add(h);
        owners.set(owner, entry);
        if (seen && !shared) {
          const where = ips.get(ip).slice(0, 3).join(', ');
          for (const port of seen.ports.filter(p => p !== 80 && p !== 443)) {
            const { name, issues } = describePort(port);
            out.push({ group: 'Exposed services', value: `${ip} port ${port}`, note: [name, where].filter(Boolean).join(' on '), issues, ips: [ip], hosts: ips.get(ip), href: `https://www.shodan.io/host/${encodeURIComponent(ip)}` });
          }
          for (const id of seen.vulns) cves.set(id, [...(cves.get(id) ?? []), ip]);
        }
      } catch (e) { if (signal?.aborted) throw e; failed++; }
      if (++done % 5 === 0) tell(`${done} of ${list.length}`);
    }
  }));
  if (list.length && failed === list.length) throw new Error('Didn’t answer');
  const anyShared = [...owners.values()].some(o => o.shared);
  for (const [owner, o] of owners) for (const value of o.hosts) out.push({ annotate: true, group: 'Subdomains', value, behind: o.shared ? owner : undefined, issues: anyShared && !o.shared ? ['direct'] : [] });
  for (const [owner, o] of owners) out.push({ shared: o.shared, hosts: [...o.hosts], nets: o.ips, group: 'Network', value: owner, note: `${o.ips.length} address${o.ips.length === 1 ? '' : 'es'}${o.hosts.size ? ` for ${o.hosts.size} host${o.hosts.size === 1 ? '' : 's'}` : ''}${o.shared ? '. Shared network, so its ports and versions were ignored' : ''}` });
  return [...out, ...await rankCves(cves, signal, ips)];
}

async function rankCves(cves, signal, hosts) {
  if (!cves.size) return [];
  kev ??= await (await fetch('data/kev.json')).json();
  const ids = [...cves.keys()], scores = new Map();
  for (let i = 0; i < Math.min(ids.length, 300); i += 100) {
    const { data } = await get(`https://api.first.org/data/v1/epss?limit=100&cve=${ids.slice(i, i + 100).join(',')}`, { signal }).catch(() => ({ data: [] }));
    for (const d of data) scores.set(d.cve, Number(d.epss));
  }
  const rows = ids.map(id => ({ id, known: Object.hasOwn(kev.cves, id) ? kev.cves[id] : '', score: scores.get(id) ?? 0, ips: cves.get(id) }))
    .sort((a, b) => !!b.known - !!a.known || b.score - a.score);
  const matter = rows.filter(r => r.known || r.score >= 0.5), rest = rows.length - matter.length;
  return [...matter.map(r => ({
    group: 'Possible vulnerabilities', value: r.id, href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.id)}`, issues: [r.known ? 'kev' : 'cve-likely'], ips: r.ips, hosts: [...new Set(r.ips.flatMap(ip => hosts?.get(ip) ?? []))],
    note: [r.known && `${r.known}, used in real attacks`, r.score && `${Math.round(r.score * 100)}% chance of attack in 30 days`, `matched by version on ${r.ips.slice(0, 3).join(', ')}`].filter(Boolean).join('; '),
  })), ...(rest ? [{ group: 'Possible vulnerabilities', value: `${rest} lower-risk match${rest === 1 ? '' : 'es'}`, note: 'Matched by version only, and unlikely to be attacked soon' }] : [])];
}

// shortcut: registries checked by hand to allow browser lookups, other endings fall back to the ICANN link
export const RDAP = {
  com: 'https://rdap.verisign.com/com/v1/', net: 'https://rdap.verisign.com/net/v1/', org: 'https://rdap.publicinterestregistry.org/rdap/',
  ai: 'https://rdap.identitydigital.services/rdap/', info: 'https://rdap.identitydigital.services/rdap/', agency: 'https://rdap.identitydigital.services/rdap/',
  app: 'https://pubapi.registry.google/rdap/', dev: 'https://pubapi.registry.google/rdap/', gov: 'https://rdap.nic.gov/rdap/', bank: 'https://rdap.nic.bank/', biz: 'https://rdap.nic.biz/',
  ca: 'https://rdap.ca.fury.ca/rdap/', cloud: 'https://rdap.registry.cloud/rdap/', fr: 'https://rdap.nic.fr/', in: 'https://rdap.nixiregistry.in/rdap/', nl: 'https://rdap.sidn.nl/',
  online: 'https://rdap.radix.host/rdap/', store: 'https://rdap.radix.host/rdap/', tech: 'https://rdap.radix.host/rdap/', uk: 'https://rdap.nominet.uk/uk/', xyz: 'https://rdap.centralnic.com/xyz/', au: 'https://rdap.cctld.au/rdap/',
};

// --- Wikidata: one search, then the chosen entry's facts ---
const WD = 'https://www.wikidata.org/w/api.php?format=json&origin=*&';
const FACTS = { P159: 'Headquarters', P571: 'Founded', P169: 'Chief executive', P1128: 'Employees', P749: 'Parent company', P355: 'Subsidiary', P1830: 'Owns' };
const current = claims => (claims ?? []).filter(c => c.rank !== 'deprecated' && !c.qualifiers?.P582 && c.mainsnak.datavalue).map(c => c.mainsnak.datavalue.value);

async function wikidata({ value, qid, state, signal }) {
  const { search } = await get(`${WD}action=wbsearchentities&language=en&limit=6&search=${encodeURIComponent(value)}`, { signal });
  const pick = qid ?? search?.[0]?.id;
  if (!pick) return [];
  const { entities } = await get(`${WD}action=wbgetentities&props=claims|labels|descriptions&languages=en&ids=${pick}`, { signal });
  const { claims = {}, labels = {}, descriptions = {} } = entities[pick];
  const linked = Object.keys(FACTS).flatMap(p => current(claims[p]).slice(0, 25).map(v => v.id)).filter(Boolean).slice(0, 50);
  const names = linked.length ? (await get(`${WD}action=wbgetentities&props=labels&languages=en&ids=${linked.join('|')}`, { signal })).entities : {};
  state.cik = current(claims.P5531)[0];

  const out = [{ group: 'Company', value: labels.en?.value ?? value, note: descriptions.en?.value ?? '', href: `https://www.wikidata.org/wiki/${pick}` }];
  for (const site of new Set(current(claims.P856))) {
    const host = URL.canParse(site) && new URL(site).hostname.replace(/^www\./, '');
    if (host) out.push({ group: 'Company', value: host, note: 'Official website', kind: 'domain' });
  }
  for (const [prop, note] of Object.entries(FACTS)) for (const v of current(claims[prop]).slice(prop === 'P1128' ? -1 : 0).slice(0, 25)) {
    const text = v.id ? names[v.id]?.labels?.en?.value : v.time ? v.time.slice(1, 5) : v.amount ? Number(v.amount).toLocaleString('en-US') : null;
    if (text) out.push({ group: ['P355', 'P1830', 'P749'].includes(prop) ? 'Related companies' : 'Company', value: text, note, kind: ['P355', 'P1830', 'P749'].includes(prop) ? 'company' : undefined });
  }
  for (const s of search.filter(s => s.id !== pick)) out.push({ group: 'Other matches for this name', value: s.label, note: s.description ?? '', qid: s.id });
  return out;
}

const profile = (id, name, host, url, page, exists) => ({
  id, name, host, types: ['username'],
  run: async ({ value, signal }) => (exists(await get(url(encodeURIComponent(value)), { signal, allow: [404, 400] }), value)
    ? [{ group: 'Accounts with this name', value: name, note: 'Same name doesn’t prove it’s the same person', href: page(encodeURIComponent(value)) }] : []),
});

export const relay = (source, domain, signal, key) => get('relay', { signal, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ source, domain, key }), allow: [404] });
const urlscanKey = tabKey('urlscan-key');
/** Extra sources that refuse browsers. They run only when the visitor turns on "More sources". */
export const RELAYED = [
  { id: 'urlscan', name: 'urlscan.io', host: 'urlscan.io, through this site’s relay', types: ['domain'], run: async ({ value, signal }) => parseUrlscan(await relay('urlscan', value, signal, urlscanKey.get() ?? undefined) ?? {}, value) },
  { id: 'realm', name: 'Microsoft 365 setup', host: 'login.microsoftonline.com, through this site’s relay', types: ['domain'], run: async ({ value, signal }) => parseRealm(await relay('microsoft', value, signal) ?? {}) },
];

export const SOURCES = [
  { id: 'number', name: 'Number check', host: 'this page', types: ['phone'], run: async subject => phoneFacts(subject) },
  { id: 'block', name: 'Number block', host: 'localcallingguide.com through this site’s relay, first six digits only', types: ['phone'], run: async ({ nanp, signal }) => {
    if (!nanp || /^(800|833|844|855|866|877|888|900)/.test(nanp)) return [];
    const json = await relay('prefix', nanp.slice(0, 6), signal); // the relay's "domain" field carries the six digits
    if (!json) throw new Error('Couldn’t look up the number block');
    return parsePrefix(json.xml, nanp);
  } },
  { id: 'fcc', name: 'FCC complaints', host: 'opendata.fcc.gov', types: ['phone'], run: async ({ value, nanp, signal }) => (nanp
    ? parseFcc(await get(`https://opendata.fcc.gov/resource/3xyp-aqkj.json?caller_id_number=${value}&$select=ticket_created,type_of_call_or_messge&$order=ticket_created%20DESC&$limit=1000`, { signal })) : []) },
  { id: 'ftc', name: 'FTC reported calls', host: 'this site’s copy of the FTC files, your number isn’t sent', types: ['phone'], run: async ({ nanp, signal }) => {
    if (!nanp) return [];
    const dates = await get('data/dnc/index.json', { signal });
    const area = await get(`data/dnc/${nanp.slice(0, 3)}.json`, { signal, allow: [404] });
    return parseDnc(area?.[nanp.slice(3)], dates);
  } },

  { id: 'orcid', name: 'ORCID', host: 'pub.orcid.org', types: ['person'], run: async ({ value, company, signal }) => {
    const words = value.replace(/["\\]/g, '').split(' '), family = words.pop();
    const q = `family-name:"${family}"${words.length ? ` AND given-names:"${words.join(' ')}"` : ''}`;
    const json = await get(`https://pub.orcid.org/v3.0/expanded-search/?rows=20&q=${encodeURIComponent(q)}`, { signal, headers: { accept: 'application/json' } });
    return parseOrcid(json, company);
  } },
  { id: 'wikipeople', name: 'Wikidata', host: 'www.wikidata.org', types: ['person'], run: async ({ value, company, signal }) => {
    const api = q => get(`https://www.wikidata.org/w/api.php?format=json&origin=*&${q}`, { signal });
    const { search = [] } = await api(`action=wbsearchentities&language=en&type=item&limit=15&search=${encodeURIComponent(value)}`);
    if (!search.length) return [];
    const { entities } = await api(`action=wbgetentities&props=claims&ids=${search.map(s => s.id).join('|')}`);
    const human = search.filter(s => entities[s.id]?.claims?.P31?.some(c => c.mainsnak.datavalue?.value.id === 'Q5'));
    return namesakes(human.map(s => ({ value: s.label, text: s.description ?? '', note: s.description ?? 'Listed in Wikidata', href: `https://www.wikidata.org/wiki/${s.id}` })), company);
  } },
  { id: 'ghpeople', name: 'GitHub', host: 'api.github.com', types: ['person'], run: async ({ value, signal }) =>
    ((await get(`https://api.github.com/search/users?q=${encodeURIComponent(value)}+in:name+type:user&per_page=6`, { signal })).items ?? [])
      .map(u => ({ group: 'People with this name', value: u.login, note: 'GitHub account that matched a search for this name, may be someone else', href: `https://github.com/${encodeURIComponent(u.login)}` })) },

  { id: 'wikidata', name: 'Wikidata', host: 'www.wikidata.org', types: ['company'], run: wikidata },
  { id: 'sec', name: 'SEC EDGAR', host: 'data.sec.gov', types: ['company'], after: 'wikidata', run: async ({ state, signal }) => {
    if (!/^\d{1,10}$/.test(state.cik ?? '')) return [];
    return parseSec(await get(`https://data.sec.gov/submissions/CIK${state.cik.padStart(10, '0')}.json`, { signal }));
  } },
  { id: 'gleif', name: 'GLEIF', host: 'api.gleif.org', types: ['company'], run: async ({ value, signal }) =>
    parseGleif(await get(`https://api.gleif.org/api/v1/lei-records?filter[fulltext]=${encodeURIComponent(value)}&page[size]=10`, { signal })) },
  { id: 'ghorgs', name: 'GitHub', host: 'api.github.com', types: ['company'], run: async ({ value, signal }) =>
    (await get(`https://api.github.com/search/users?q=${encodeURIComponent(value)}+type:org&per_page=6`, { signal })).items
      .map(o => ({ group: 'GitHub organizations', value: o.login, note: 'Matched on name only', href: `https://github.com/${encodeURIComponent(o.login)}` })) },

  { id: 'rdap', name: 'Domain registry', host: 'the domain’s registry', types: ['domain'], run: async ({ value, signal }) => {
    const base = RDAP[value.split('.').pop()];
    if (!base) throw new Error('This ending has no browser-friendly registry, use the ICANN link');
    const json = await get(`${base}domain/${value}`, { signal, allow: [404] });
    return json ? parseRdap(json) : [{ group: 'Registration', value: 'Not registered', note: 'The registry has no record of this domain' }];
  } },
  { id: 'dns', name: 'Cloudflare DNS', host: 'cloudflare-dns.com', types: ['domain', 'email'], run: async ({ value, domain, type, signal }) => {
    const name = domain ?? value;
    const [mx, txt, dmarc, a, aaaa] = await Promise.all([dns(name, 'MX', signal), dns(name, 'TXT', signal), dns('_dmarc.' + name, 'TXT', signal), dns(name, 'A', signal), dns(name, 'AAAA', signal)]);
    const text = rs => rs.filter(r => r.type === 'TXT').map(r => r.data);
    return [
      ...(type === 'domain' ? [...a, ...aaaa].filter(r => r.type !== 'CNAME').map(r => ({ group: 'Addresses', value: r.data, note: `${r.type} record`, kind: 'ip' })) : []),
      ...(mx.length ? mx.map(r => ({ group: 'Mail', value: r.data.replace(/^\d+ /, '') || 'Accepts no mail', note: 'Mail server' })) : [{ group: 'Mail', value: 'No mail server', note: 'This domain can’t receive email' }]),
      ...mailPolicy(text(txt), text(dmarc)),
      ...servicesFrom([...mx, ...txt]),
    ];
  } },
  { id: 'm365', name: 'Microsoft sign-in', host: 'login.microsoftonline.com', types: ['domain'], run: async ({ value, signal }) => {
    const json = await get(`https://login.microsoftonline.com/${value}/.well-known/openid-configuration`, { signal, allow: [400, 404] });
    const tenant = json?.token_endpoint?.match(/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/i)?.[0];
    return tenant ? [{ group: 'Services in use', value: 'Microsoft Entra ID', note: `Tenant ${tenant}` }] : [];
  } },
  { id: 'certs', name: 'Certificate logs', host: 'crt.sh', types: ['domain'], run: async ({ value, signal }) => {
    try { return parseCrt(await get(`https://crt.sh/?q=${value}&deduplicate=Y&output=json`, { signal, wait: 45000 }), value); } catch (e) {
      if (signal.aborted) throw e;
      try {
        const rows = parseCertspotter(await get(`https://api.certspotter.com/v1/issuances?domain=${value}&include_subdomains=true&expand=dns_names`, { signal }), value);
        rows.partial = 'from a backup, may be incomplete';
        return rows;
      } catch { throw e; }
    }
  } },
  { id: 'hackertarget', name: 'HackerTarget', host: 'api.hackertarget.com', types: ['domain'], run: async ({ value, signal }) =>
    parseHostSearch(await get(`https://api.hackertarget.com/hostsearch/?q=${value}`, { signal, as: 'text' }), value) },
  { id: 'anubis', name: 'AnubisDB', host: 'anubisdb.com', types: ['domain'], run: async ({ value, signal }) =>
    parseHostList(await get(`https://anubisdb.com/anubis/subdomains/${value}`, { signal, allow: [404] }) ?? [], value) },
  { id: 'hibp', name: 'Have I Been Pwned', host: 'haveibeenpwned.com', types: ['domain'], run: async ({ value, signal }) =>
    (await get(`https://haveibeenpwned.com/api/v3/breaches?domain=${value}`, { signal })).map(b => ({
      group: 'Known breaches', value: b.Title, note: `${b.BreachDate}; ${Number(b.PwnCount).toLocaleString('en-US')} accounts; ${b.DataClasses.slice(0, 5).join(', ')}`, href: `https://haveibeenpwned.com/Breach/${encodeURIComponent(b.Name)}`, issues: ['breach'] })) },

  { id: 'ripestat', name: 'RIPEstat', host: 'stat.ripe.net', types: ['ip'], run: async ({ value, signal }) => {
    const [net, abuse, geo] = await Promise.all(['prefix-overview', 'abuse-contact-finder', 'maxmind-geo-lite'].map(call => get(`https://stat.ripe.net/data/${call}/data.json?resource=${encodeURIComponent(value)}`, { signal })));
    return [...net.data.asns.map(a => ({ group: 'Network', value: a.holder, note: `AS${a.asn}, ${net.data.resource}` })),
      ...abuse.data.abuse_contacts.map(c => ({ group: 'Network', value: c, note: 'Abuse contact' })),
      ...geo.data.located_resources.slice(0, 1).flatMap(g => g.locations.slice(0, 1)).map(l => ({ group: 'Location', value: [l.city, l.country].filter(Boolean).join(', '), note: 'Estimate from the IP range, often wrong at city level' }))];
  } },
  { id: 'ptr', name: 'Cloudflare DNS', host: 'cloudflare-dns.com', types: ['ip'], run: async ({ value, signal }) => (value.includes(':') ? []
    : (await dns(value.split('.').reverse().join('.') + '.in-addr.arpa', 'PTR', signal)).filter(r => r.type === 'PTR').map(r => ({ group: 'Hostnames', value: r.data, note: 'Reverse DNS', kind: 'domain' }))) },
  { id: 'internetdb', name: 'Shodan InternetDB', host: 'internetdb.shodan.io', types: ['ip'], run: async ({ value, signal }) => {
    const d = await get(`https://internetdb.shodan.io/${encodeURIComponent(value)}`, { signal, allow: [404] });
    return !d ? [] : [
      ...d.ports.map(p => ({ group: 'Open ports', value: String(p), note: `${describePort(p).name}, seen in Shodan’s weekly scan`, issues: describePort(p).issues })),
      ...d.hostnames.map(value => ({ group: 'Hostnames', value, kind: 'domain' })),
      ...d.cpes.map(value => ({ group: 'Software', value })),
      ...d.tags.map(value => ({ group: 'Tags', value })),
      ...await rankCves(new Map(d.vulns.map(v => [v, [value]])), signal),
    ];
  } },

  profile('github', 'GitHub', 'api.github.com', u => `https://api.github.com/users/${u}`, u => `https://github.com/${u}`, d => d?.login),
  profile('gitlab', 'GitLab', 'gitlab.com', u => `https://gitlab.com/api/v4/users?username=${u}`, u => `https://gitlab.com/${u}`, d => d?.length),
  profile('npm', 'npm', 'registry.npmjs.org', u => `https://registry.npmjs.org/-/v1/search?text=maintainer:${u}&size=1`, u => `https://www.npmjs.com/~${u}`, d => d?.total),
  profile('devto', 'DEV', 'dev.to', u => `https://dev.to/api/users/by_username?url=${u}`, u => `https://dev.to/${u}`, d => d?.username),
  profile('hn', 'Hacker News', 'hacker-news.firebaseio.com', u => `https://hacker-news.firebaseio.com/v0/user/${u}.json`, u => `https://news.ycombinator.com/user?id=${u}`, d => d?.id),
  profile('bsky', 'Bluesky', 'public.api.bsky.app', u => `https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${u}.bsky.social`, u => `https://bsky.app/profile/${u}.bsky.social`, d => d?.did),
  profile('keybase', 'Keybase', 'keybase.io', u => `https://keybase.io/_/api/1.0/user/lookup.json?usernames=${u}&fields=basics`, u => `https://keybase.io/${u}`, d => d?.them?.[0]),
  profile('lichess', 'Lichess', 'lichess.org', u => `https://lichess.org/api/user/${u}`, u => `https://lichess.org/@/${u}`, d => d?.id && !d.disabled),
  profile('chess', 'Chess.com', 'api.chess.com', u => `https://api.chess.com/pub/player/${u}`, u => `https://www.chess.com/member/${u}`, d => d?.username),
  profile('codeforces', 'Codeforces', 'codeforces.com', u => `https://codeforces.com/api/user.info?handles=${u}`, u => `https://codeforces.com/profile/${u}`, d => d?.status === 'OK'),
  profile('codewars', 'Codewars', 'www.codewars.com', u => `https://www.codewars.com/api/v1/users/${u}`, u => `https://www.codewars.com/users/${u}`, d => d?.username),
  profile('huggingface', 'Hugging Face', 'huggingface.co', u => `https://huggingface.co/api/users/${u}/overview`, u => `https://huggingface.co/${u}`, d => d?._id),
  profile('mastodon', 'Mastodon (mastodon.social)', 'mastodon.social', u => `https://mastodon.social/api/v1/accounts/lookup?acct=${u}`, u => `https://mastodon.social/@${u}`, d => d?.id),
  profile('wikipedia', 'Wikipedia', 'en.wikipedia.org', u => `https://en.wikipedia.org/w/api.php?action=query&list=users&ususers=${u}&format=json&origin=*`, u => `https://en.wikipedia.org/wiki/User:${u}`, d => d?.query?.users?.[0]?.userid),
  profile('speedrun', 'Speedrun.com', 'www.speedrun.com', u => `https://www.speedrun.com/api/v1/users?lookup=${u}`, u => `https://www.speedrun.com/users/${u}`, (d, name) => d?.data?.some(a => a.names?.international?.toLowerCase() === name.toLowerCase())), // its search also matches linked accounts
  profile('crates', 'crates.io', 'crates.io', u => `https://crates.io/api/v1/users/${u}`, u => `https://crates.io/users/${u}`, d => d?.user),
  profile('codeberg', 'Codeberg', 'codeberg.org', u => `https://codeberg.org/api/v1/users/${u}`, u => `https://codeberg.org/${u}`, d => d?.login),
  profile('minecraft', 'Minecraft', 'playerdb.co', u => `https://playerdb.co/api/player/minecraft/${u}`, u => `https://namemc.com/profile/${u}`, d => d?.success),
  profile('gravatar', 'Gravatar', 'api.gravatar.com', u => `https://api.gravatar.com/v3/profiles/${u}`, u => `https://gravatar.com/${u}`, d => d?.hash),
  profile('monkeytype', 'Monkeytype', 'api.monkeytype.com', u => `https://api.monkeytype.com/users/${u}/profile`, u => `https://monkeytype.com/profile/${u}`, d => d?.data?.name),
  profile('packagist', 'Packagist', 'packagist.org', u => `https://packagist.org/packages/list.json?vendor=${u}`, u => `https://packagist.org/packages/${u}/`, d => d?.packageNames?.length),
  profile('trello', 'Trello', 'trello.com', u => `https://trello.com/1/Members/${u}?fields=username`, u => `https://trello.com/u/${u}`, d => d?.username),
  profile('vimeo', 'Vimeo', 'vimeo.com', u => `https://vimeo.com/api/v2/${u}/info.json`, u => `https://vimeo.com/${u}`, d => d?.id),
  profile('dailymotion', 'Dailymotion', 'api.dailymotion.com', u => `https://api.dailymotion.com/user/${u}`, u => `https://www.dailymotion.com/${u}`, d => d?.id),
  profile('bitbucket', 'Bitbucket', 'api.bitbucket.org', u => `https://api.bitbucket.org/2.0/workspaces/${u}`, u => `https://bitbucket.org/${u}/`, d => d?.uuid),
  profile('lemmy', 'Lemmy (lemmy.world)', 'lemmy.world', u => `https://lemmy.world/api/v3/user?username=${u}`, u => `https://lemmy.world/u/${u}`, d => d?.person_view),
  profile('openlibrary', 'Open Library', 'openlibrary.org', u => `https://openlibrary.org/people/${u}.json`, u => `https://openlibrary.org/people/${u}`, d => d?.key),
];
