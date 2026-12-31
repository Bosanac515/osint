// Sources that need the visitor's own key. Each runs only while its key is saved in this tab.
import { tabKey } from './dom.js?v=71b630d8ae';
import { parseHostList } from './lib.js?v=71b630d8ae';
import { get, relay } from './sources.js?v=71b630d8ae';

const rep = (value, note, issues = [], href) => ({ group: 'Reputation', value, note, issues, href });
const count = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

export function parseVt(info, names, value, type) {
  const s = info?.data?.attributes?.last_analysis_stats ?? {}, bad = (s.malicious ?? 0) + (s.suspicious ?? 0), all = Object.values(s).reduce((a, b) => a + Number(b), 0);
  const href = `https://www.virustotal.com/gui/${type === 'ip' ? 'ip-address' : 'domain'}/${encodeURIComponent(value)}`;
  return [...(all ? [rep(bad ? `${bad} of ${all} security vendors flag this` : 'No security vendor flags this', bad ? 'One or two flags are often mistakes' : `Checked against ${all}`, [], href)] : []),
    ...parseHostList((names?.data ?? []).map(d => d.id), value)];
}

/** Work contacts only: the name, job and number Hunter holds against a company address. */
export function parseHunter(json) {
  const rows = (json?.data?.emails ?? []).filter(m => /^[^\s@<>"]+@[^\s@<>"]+$/.test(m.value)).map(m => {
    const person = [m.first_name, m.last_name].filter(Boolean).join(' ');
    return { group: 'Work contacts', value: m.value, key: m.value, person, kind: 'email',
      note: [person, m.position, m.phone_number, m.confidence != null && `${m.confidence}% confidence`].filter(Boolean).join(', ') };
  });
  const total = json?.meta?.results;
  if (total > rows.length) rows.partial = `showing ${rows.length} of ${total.toLocaleString('en-US')}`;
  return rows;
}

export function parseAbuse(json) {
  const d = json?.data;
  if (!d) return [];
  const score = Number(d.abuseConfidenceScore) || 0;
  return [rep(`Abuse score ${score} of 100`, [`${count(Number(d.totalReports) || 0, 'report')} in 90 days`, d.usageType, d.isTor && 'Tor exit'].filter(Boolean).join(', '), score >= 25 ? ['ip-abuse'] : [], `https://www.abuseipdb.com/check/${encodeURIComponent(d.ipAddress ?? '')}`)];
}

export function parseGreynoise(d) {
  if (!d) return [rep('Not seen scanning the internet', 'GreyNoise has no record of it')];
  const value = d.riot ? 'Belongs to a common business service' : d.noise ? 'Scans the internet' : 'Not seen scanning the internet';
  return [rep(value, [d.name !== 'unknown' && d.name, d.classification && `rated ${d.classification}`, d.last_seen && `last seen ${d.last_seen}`].filter(Boolean).join(', '), d.classification === 'malicious' ? ['ip-abuse'] : [])];
}

export function parseOtx(json) {
  const info = json?.pulse_info;
  if (!info) return [];
  const names = (info.pulses ?? []).slice(0, 3).map(p => String(p.name).slice(0, 80)).join('; ');
  return [rep(info.count ? `Named in ${count(info.count, 'threat report')}` : 'No threat reports name this', info.count ? `${names}. Being named doesn’t prove it’s harmful` : 'AlienVault OTX')];
}

export function parseShodan(d) {
  return [
    ...(d.ports ?? []).map(p => ({ group: 'Open ports', value: String(p), note: 'Seen by Shodan' })),
    ...(d.data ?? []).filter(s => s.product).map(s => ({ group: 'Software', value: [s.product, s.version].filter(Boolean).join(' '), note: `Port ${s.port}` })),
    ...(d.hostnames ?? []).map(value => ({ group: 'Hostnames', value, kind: 'domain' })),
    ...(d.org ? [{ group: 'Network', value: d.org, note: d.isp ?? '' }] : []),
  ];
}

const refused = json => { if (!json?.success) throw new Error('IPQualityScore refused. Check the key or your daily limit'); return json; };
const risk = (json, issues) => ({ value: `Fraud score ${Number(json.fraud_score) || 0} of 100`, issues: json.fraud_score >= 75 || json.recent_abuse ? issues : [] });

/** IPQS also returns a name for some numbers. It is deliberately never read. */
export function parseIpqs(json, type) {
  refused(json);
  const { value, issues } = risk(json, ['fraud-score']);
  if (type === 'phone') {
    const row = (value, note) => ({ group: 'Phone number', value, note });
    return [
      { group: 'Scam reports', value, note: json.recent_abuse ? 'IPQualityScore saw recent abuse' : 'IPQualityScore’s estimate', issues },
      ...(json.line_type ? [row(String(json.line_type), 'Line type now, per IPQualityScore')] : []),
      ...(json.carrier ? [row(String(json.carrier), 'Current carrier, per IPQualityScore')] : []),
      ...(json.active === false ? [row('May be disconnected', 'IPQualityScore couldn’t see it as active')] : []),
    ];
  }
  const facts = type === 'email'
    ? [json.disposable && 'throwaway address', json.leaked && 'seen in a data leak', json.deliverability && `delivery ${json.deliverability}`]
    : [json.tor && 'Tor', json.vpn && 'VPN', json.proxy && 'proxy', json.ISP];
  return [rep(value, facts.filter(Boolean).join(', ') || 'IPQualityScore’s estimate', issues)];
}

const keyed = (id, fields) => ({ id, store: tabKey(`${id}-key`), format: /^[A-Za-z0-9_-]{16,128}$/, ...fields });

const vt = keyed('virustotal', { store: tabKey('virustotal-key'), format: /^[0-9a-f]{64}$/,
  // A domain that always exists, so only the key or the connection can fail.
  test: async k => { if (!await relay('virustotal-domain', 'iana.org', undefined, k)) throw new Error('Couldn’t check the key'); return 'The key works.'; } });

const shodan = keyed('shodan', {
  test: async (k, signal) => { const d = await get(`https://api.shodan.io/api-info?key=${k}`, { signal }); return `The key works. Plan: ${d.plan}, ${d.query_credits} search credits.`; } });

const hunter = keyed('hunter', {
  test: async k => { const d = (await relay('hunter-account', '', undefined, k))?.data; const c = d?.requests?.credits ?? d?.requests?.searches; return `The key works.${c ? ` ${c.used} of ${c.available} credits used.` : ''}`; } });

const abuseipdb = keyed('abuseipdb', { test: async k => { await relay('abuseipdb', '1.1.1.1', undefined, k); return 'The key works.'; } });
const greynoise = keyed('greynoise', { test: async k => { await relay('greynoise-account', '', undefined, k); return 'The key works.'; } });
const otx = keyed('otx', { test: async (k, signal) => { if (!await get('https://otx.alienvault.com/api/v1/users/me', { signal, headers: { 'x-otx-api-key': k }, allow: [403] })) throw new Error('That key was rejected'); return 'The key works.'; } });
const ipqs = keyed('ipqs', { test: async k => { refused(await relay('ipqs-account', '', undefined, k)); return 'The key works.'; } });
const urlscan = keyed('urlscan', { test: async k => { await relay('urlscan-account', '', undefined, k).catch(e => { throw /error 400/.test(e.message) ? new Error('That key was rejected') : e; }); return 'The key works.'; } });

/** Services a key can be saved for, in the order the panel shows them. */
export const SERVICES = [vt, shodan, hunter, abuseipdb, greynoise, otx, ipqs, urlscan];

const source = (service, name, host, types, run) => ({ id: service.id, name, host, types, needs: service.store, run: ctx => run({ ...ctx, k: service.store.get() }) });
const VIA = ', through this site’s relay';

export const KEYED = [
  source(vt, 'VirusTotal', 'www.virustotal.com' + VIA, ['domain', 'ip'], async ({ value, type, signal, k }) => {
    const [info, names] = await Promise.all(type === 'ip' ? [relay('virustotal-ip', value, signal, k)] : ['virustotal-domain', 'virustotal-names'].map(s => relay(s, value, signal, k)));
    return parseVt(info, names, value, type);
  }),
  source(shodan, 'Shodan', 'api.shodan.io', ['ip'], async ({ value, signal, k }) => {
    try { return parseShodan(await get(`https://api.shodan.io/shodan/host/${encodeURIComponent(value)}?key=${k}`, { signal, allow: [404] }) ?? {}); } catch (e) {
      if (signal.aborted) throw e;
      throw new Error('Shodan refused. Free keys may not include host lookups');
    }
  }),
  source(hunter, 'Hunter', 'api.hunter.io' + VIA, ['domain'], async ({ value, signal, k }) => parseHunter(await relay('hunter-domain', value, signal, k))),
  source(abuseipdb, 'AbuseIPDB', 'api.abuseipdb.com' + VIA, ['ip'], async ({ value, signal, k }) => parseAbuse(await relay('abuseipdb', value, signal, k))),
  source(greynoise, 'GreyNoise', 'api.greynoise.io' + VIA, ['ip'], async ({ value, signal, k }) => parseGreynoise(await relay('greynoise', value, signal, k))),
  source(otx, 'AlienVault OTX', 'otx.alienvault.com', ['domain', 'ip'], async ({ value, type, signal, k }) => {
    const kind = type === 'domain' ? 'domain' : value.includes(':') ? 'IPv6' : 'IPv4';
    return parseOtx(await get(`https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(value)}/general`, { signal, headers: { 'x-otx-api-key': k }, allow: [404] }));
  }),
  source(ipqs, 'IPQualityScore', 'www.ipqualityscore.com' + VIA, ['phone', 'email', 'ip'], async ({ value, nanp, type, signal, k }) => {
    if (type === 'phone' && !nanp) return [];
    return parseIpqs(await relay(`ipqs-${type}`, type === 'phone' ? nanp : value, signal, k), type);
  }),
];
