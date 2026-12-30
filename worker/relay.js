// A small Cloudflare Worker at osint.bosatek.com/relay, for sources that refuse browsers. Used only when a visitor turns on "More sources".
// It isn't an open proxy: it accepts a domain name and one of the sources below, and builds the address itself.
// It writes no logs. The domain and key travel in the request body, so they stay out of address logs too.
const HOME = 'https://osint.bosatek.com';
const DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const MAX_BYTES = 3e6;

const SOURCES = {
  urlscan: d => `https://urlscan.io/api/v1/search/?size=100&q=${encodeURIComponent(`page.apexDomain:${d}`)}`,
  microsoft: d => `https://login.microsoftonline.com/getuserrealm.srf?json=1&login=${encodeURIComponent(`user@${d}`)}`,
  'virustotal-domain': d => `https://www.virustotal.com/api/v3/domains/${d}`,
  'virustotal-names': d => `https://www.virustotal.com/api/v3/domains/${d}/subdomains?limit=40`,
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
    const { source, domain, key } = ask ?? {};
    if (typeof source !== 'string' || !Object.hasOwn(SOURCES, source) || typeof domain !== 'string' || !DOMAIN.test(domain)) return reply(400, { error: 'Unknown source or domain' });
    const needsKey = source.startsWith('virustotal');
    if (needsKey && !/^[0-9a-f]{64}$/.test(key)) return reply(401, { error: 'Key needed' });

    try {
      const res = await fetch(SOURCES[source](domain), { redirect: 'manual', signal: AbortSignal.timeout(15000), headers: { accept: 'application/json', 'user-agent': `BosaTek-OSINT (+${HOME})`, ...(needsKey && { 'x-apikey': key }) } });
      if (!res.ok) { await res.body?.cancel(); return reply([401, 404, 429].includes(res.status) ? res.status : 502, { error: 'The source refused' }); }
      const text = await res.text();
      if (text.length > MAX_BYTES) return reply(502, { error: 'Answer too large' });
      JSON.parse(text); // never pass on anything but JSON
      return reply(200, text);
    } catch { return reply(502, { error: 'The source didn’t answer' }); }
  },
};
