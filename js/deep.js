// The deep check: slower lookups that run only when asked for. Same shape as sources.js, so app.js treats each step as a source.
// Nothing here connects to the target. Cloudflare may pass DNS questions on to the target's name servers.
import { dns, exposure, resolve } from './sources.js?v=47b73d7fda';
import { dkimBits, isPrivateIp, lookalikes, spfLookups } from './lib.js?v=47b73d7fda';
import { issuesFromName } from './issues.js?v=47b73d7fda';

const MAX_HOSTS = 400;
const SELECTORS = ['selector1', 'selector2', 'google', 'default', 'dkim', 'mail', 'k1', 'k2', 'k3', 's1', 's2', 'mandrill', 'smtp', 'zoho', 'protonmail', 'fm1', 'pm', 'mxvault'];
// Providers where a deleted service leaves a name that anyone may be able to claim, and where the missing name itself is the sign.
const CLAIMABLE = /\.(azurewebsites\.net|cloudapp\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net|azureedge\.net|azurefd\.net|azure-api\.net|azurecontainer\.io|elasticbeanstalk\.com|s3[\w.-]*\.amazonaws\.com|herokuapp\.com|herokudns\.com|ghost\.io|surge\.sh|bitbucket\.io|readme\.io|pantheonsite\.io)$/;

// These names mean a CDN answers for the host, even when the address belongs to a general cloud.
const CDNS = [[/\.cloudfront\.net$/, 'Amazon CloudFront'], [/\.(akamai|akamaiedge|akamaized|edgekey|edgesuite)\.net$/, 'Akamai'], [/\.fastly(lb)?\.net$/, 'Fastly'], [/\.(azureedge\.net|azurefd\.net|t-msedge\.net)$/, 'Azure CDN'], [/\.cdn\.cloudflare\.net$/, 'Cloudflare'], [/\.(b-cdn\.net|cdn77\.org|incapdns\.net|sucuridns\.com|edgecastcdn\.net)$/, 'a CDN']];

async function pool(items, size, work) {
  const queue = [...items];
  await Promise.all(Array.from({ length: size }, async () => { while (queue.length) await work(queue.shift()); }));
}
const texts = async (name, signal) => (await dns(name, 'TXT', signal)).filter(r => r.type === 'TXT').map(r => r.data);

async function settings({ value, signal }) {
  const out = [];
  const put = (v, note, ...issues) => out.push({ group: 'Mail', value: v, note, issues });
  const [caa, sts, rpt, spf] = await Promise.all([dns(value, 'CAA', signal), texts('_mta-sts.' + value, signal), texts('_smtp._tls.' + value, signal), spfLookups(value, name => texts(name, signal))]);
  const issuers = [...new Set(caa.map(r => r.data.match(/issue(?:wild)?\s+"([^";]+)/i)?.[1]?.trim()).filter(Boolean))];
  out.push(caa.length ? { group: 'Registration', value: issuers.join(', ') || 'Set, with no issuer allowed', note: 'Allowed to issue certificates (CAA)' } : { group: 'Registration', value: 'No CAA record', note: 'Any authority can issue certificates', issues: ['caa-missing'] });
  put(sts.some(t => /^v=STSv1/i.test(t)) ? 'MTA-STS: on' : 'MTA-STS: off', 'Forces encryption for incoming mail');
  if (rpt.some(t => /^v=TLSRPT/i.test(t))) put('TLS reporting: on', 'Gets reports about failed mail encryption');
  if (spf > 10) put(`SPF lookups: ${spf > 20 ? 'more than 20' : spf}`, 'The limit is 10', 'spf-many');
  await pool(SELECTORS, 6, async s => {
    const key = (await texts(`${s}._domainkey.${value}`, signal)).find(t => /(^|;)\s*p=[A-Za-z0-9+/]{40}/.test(t));
    if (!key) return;
    const bits = dkimBits(key);
    put(`DKIM key: ${s}`, bits ? `About ${bits} bits` : 'Email signing key', ...(bits === 1024 ? ['dkim-weak'] : []));
  });
  return out;
}

/** Checks every known name, using a made-up one so wildcard DNS doesn't pass as real findings. */
async function live({ value, hosts, state, signal, tell }) {
  const list = hosts.slice(0, MAX_HOSTS), out = [], same = r => [...r.ips].sort().join() + r.cnames.join();
  let done = 0, wild = '';
  try { const r = await resolve(`no-such-host-${crypto.randomUUID().slice(0, 8)}.${value}`, signal); wild = r.ips.length ? same(r) : ''; } catch { /* treated as no wildcard */ }
  state.ips = new Map();
  state.cdn = new Map();
  await pool(list, 8, async host => {
    const f = { group: 'Subdomains', value: host, kind: 'domain', issues: [] };
    try {
      const r = await resolve(host, signal), target = r.cnames.at(-1);
      f.ips = r.ips;
      f.cname = target;
      f.dead = !r.ips.length || (wild !== '' && same(r) === wild && host !== value);
      if (r.missing && target) { f.live = `Points to ${target}, which doesn’t exist`; f.issues.push(CLAIMABLE.test(target) ? 'takeover' : 'dangling'); f.dead = false; }
      else if (!r.ips.length) f.live = 'Doesn’t resolve';
      else if (f.dead) f.live = 'Same answer as a made-up name, so it may not exist';
      else {
        f.live = `Live at ${r.ips.slice(0, 2).join(', ')}`;
        f.issues.push(...issuesFromName(host, value));
        if (r.ips.every(isPrivateIp)) { f.live = `Points to private address ${r.ips[0]}`; f.issues = ['internal-ip']; }
        const cdn = CDNS.find(([pattern]) => r.cnames.some(c => pattern.test(c)))?.[1];
        if (cdn) for (const ip of r.ips) state.cdn.set(ip, cdn);
        for (const ip of r.ips.filter(ip => !isPrivateIp(ip))) state.ips.set(ip, [...(state.ips.get(ip) ?? []), host]);
      }
    } catch (e) { if (signal.aborted) throw e; f.live = 'Couldn’t check'; }
    out.push(f);
    if (++done % 20 === 0) tell(`${done} of ${list.length}`);
  });
  state.wildcard = wild !== '';
  state.unchecked = hosts.length - list.length;
  return out;
}

async function lookalike({ value, signal, tell }) {
  const names = lookalikes(value), out = [];
  const servers = async name => (await dns(name, 'NS', signal)).filter(r => r.type === 'NS').map(r => r.data.toLowerCase()).sort().join();
  const own = await servers(value);
  let done = 0;
  await pool(names, 8, async name => {
    const ns = await servers(name).catch(() => '');
    if (ns) {
      const mx = (await dns(name, 'MX', signal).catch(() => [])).filter(r => r.type === 'MX' && !/^0 \.?$/.test(r.data));
      const theirs = own && ns === own;
      out.push({ group: 'Lookalike domains', value: name, kind: 'domain', note: theirs ? 'Same name servers as the target, so probably theirs' : mx.length ? 'Registered and set up for email' : 'Registered', issues: mx.length && !theirs ? ['lookalike-mail'] : [] });
    }
    if (++done % 20 === 0) tell(`${done} of ${names.length}`);
  });
  return out.sort((a, b) => b.issues.length - a.issues.length || a.value.localeCompare(b.value));
}

export const DEEP = [
  { id: 'deep-settings', name: 'Mail and DNS settings', host: 'cloudflare-dns.com', run: settings },
  { id: 'deep-live', name: 'Live hosts', host: 'cloudflare-dns.com', run: live, checksOnly: true },
  { id: 'deep-services', name: 'Open services', host: 'internetdb.shodan.io', after: 'deep-live', run: ({ state, signal, tell }) => exposure(state.ips ?? new Map(), signal, tell, state.cdn) },
  { id: 'deep-lookalikes', name: 'Lookalike domains', host: 'cloudflare-dns.com', after: 'deep-services', run: lookalike },
];
