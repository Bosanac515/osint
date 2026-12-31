// A small Cloudflare Worker at osint.bosatek.com/relay, for sources that refuse browsers. Used for phone number lookups, "More sources", and keys a visitor saves for services that block browsers.
// It isn't an open proxy: it accepts one of the sources below and a value of the right shape, and builds the address itself.
// It writes no logs. What you send and any key travel in the request body, so they stay out of address logs too.
const HOME = 'https://osint.bosatek.com';
const HOSTNAME = String.raw`(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})`;
const DOMAIN = new RegExp(`^(?=.{4,253}$)${HOSTNAME}$`);
const EMAIL = new RegExp(`^(?=.{6,254}$)[a-z0-9._+-]{1,64}@${HOSTNAME}$`, 'i');
const IP = /^(?:(?:\d{1,3}\.){3}\d{1,3}|(?=[^:]*:)[0-9a-f:]{2,39})$/i;
const PREFIX = /^[2-9]\d\d[2-9]\d\d$/;
const PHONE = /^[2-9]\d\d[2-9]\d{6}$/;
const NOTHING = /^$/;
const KEY = /^[A-Za-z0-9_-]{16,128}$/; // no slashes or line breaks, so a key can't change the address or add headers
const MAX_BYTES = 3e6;

const vt = (takes, path) => ({ takes, header: 'x-apikey', url: v => `https://www.virustotal.com/api/v3/${path(v)}` });
const hunter = (takes, path) => ({ takes, header: 'x-api-key', url: v => `https://api.hunter.io/v2/${path(v)}` });
const ipqs = (takes, path) => ({ takes, keyInPath: true, url: (v, key) => `https://www.ipqualityscore.com/api/json/${path(key, v)}` });

// `takes` is what the value must look like. A source with `header` or `keyInPath` needs a key; `optional` only forwards one.
const SOURCES = {
  urlscan: { takes: DOMAIN, optional: 'api-key', url: d => `https://urlscan.io/api/v1/search/?size=100&q=${encodeURIComponent(`page.apexDomain:${d}`)}` },
  'urlscan-account': { takes: NOTHING, header: 'api-key', url: () => 'https://urlscan.io/user/quotas/' },
  prefix: { takes: PREFIX, cache: true, url: d => `https://localcallingguide.com/xmlprefix.php?npa=${d.slice(0, 3)}&nxx=${d.slice(3)}` }, // the first six digits of a phone number
  microsoft: { takes: DOMAIN, url: d => `https://login.microsoftonline.com/getuserrealm.srf?json=1&login=${encodeURIComponent(`user@${d}`)}` },
  'virustotal-domain': vt(DOMAIN, d => `domains/${d}`),
  'virustotal-names': vt(DOMAIN, d => `domains/${d}/subdomains?limit=40`),
  'virustotal-ip': vt(IP, a => `ip_addresses/${encodeURIComponent(a)}`),
  'hunter-domain': hunter(DOMAIN, d => `domain-search?domain=${d}&limit=10`), // 10 is the free plan's ceiling
  'hunter-account': hunter(NOTHING, () => 'account'),
  abuseipdb: { takes: IP, header: 'key', url: a => `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(a)}&maxAgeInDays=90` },
  greynoise: { takes: IP, header: 'key', url: a => `https://api.greynoise.io/v3/community/${encodeURIComponent(a)}` },
  'greynoise-account': { takes: NOTHING, header: 'key', url: () => 'https://api.greynoise.io/ping' }, // the lookup above answers even with a wrong key
  'ipqs-phone': ipqs(PHONE, (k, v) => `phone/${k}/1${v}`),
  'ipqs-email': ipqs(EMAIL, (k, v) => `email/${k}/${encodeURIComponent(v)}`),
  'ipqs-ip': ipqs(IP, (k, v) => `ip/${k}/${encodeURIComponent(v)}`),
  'ipqs-account': ipqs(NOTHING, k => `account/${k}`),
};

const reply = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'", 'referrer-policy': 'no-referrer' },
});

export default {
  async fetch(request, env) {
    if (request.method !== 'POST') return reply(405, { error: 'POST only' });
    if (request.headers.get('origin') !== HOME) return reply(403, { error: 'Only for osint.bosatek.com' });
    if (Number(request.headers.get('content-length') ?? 1e9) > 1000) return reply(413, { error: 'Too large' });
    if (!(await env.LIMIT.limit({ key: request.headers.get('cf-connecting-ip') ?? 'unknown' })).success) return reply(429, { error: 'Slow down' });

    let ask;
    try { ask = await request.json(); } catch { return reply(400, { error: 'Not JSON' }); }
    const { source, domain: value, key } = ask ?? {}; // the field is called "domain" for pages loaded before there were other kinds
    const to = typeof source === 'string' && Object.hasOwn(SOURCES, source) ? SOURCES[source] : null;
    if (!to || typeof value !== 'string' || !to.takes.test(value)) return reply(400, { error: 'Unknown source or value' });
    const keyed = typeof key === 'string' && KEY.test(key);
    if ((to.header || to.keyInPath) && !keyed) return reply(401, { error: 'Key needed' });
    const header = to.header ?? (keyed ? to.optional : undefined);

    try {
      const res = await fetch(to.url(value, key), { redirect: 'manual', signal: AbortSignal.timeout(15000), ...(to.cache && { cf: { cacheTtlByStatus: { '200-299': 86400, '300-599': 0 }, cacheEverything: true } }), headers: { accept: 'application/json', 'user-agent': `BosaTek-OSINT (+${HOME})`, ...(header && { [header]: key }) } });
      if (!res.ok) { await res.body?.cancel(); return reply([400, 401, 403, 404, 429].includes(res.status) ? res.status : 502, { error: 'The source refused' }); }
      const text = await res.text();
      if (text.length > MAX_BYTES) return reply(502, { error: 'Answer too large' });
      if (source === 'prefix') return reply(200, { xml: text }); // read as text by the page, never as markup
      JSON.parse(text); // never pass on anything but JSON
      return reply(200, text);
    } catch { return reply(502, { error: 'The source didn’t answer' }); }
  },
};
