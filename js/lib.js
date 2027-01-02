// Pure logic: no DOM, no network. Everything here runs under `npm test`.

import { phoneOf } from './phone.js?v=040e330f28';
const HOST = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const CORPORATE = /\b(inc|llc|ltd|limited|corp|corporation|co|company|gmbh|plc|llp|lp|ag|sa|bv|group|holdings|bank|university|college|foundation|partners|systems|technologies)\b\.?/i;
// shortcut: covers common two-part suffixes only, swap in the Public Suffix List if a country is missing
const TWO_PART = /\.(?:(?:co|org|ac|gov|net|ltd|plc|nhs|sch)\.uk|(?:com|net|org|edu|gov)\.(?:au|br|cn|hk|mx|my|ph|sg|tr|tw|ua|ar|co|pe|vn|ng|pk|sa|eg)|(?:co|or|ne|ac|go)\.(?:jp|kr|th|id)|(?:co|org|net|govt|ac)\.(?:nz|za|il)|(?:co|net|org|gov|ac)\.in|com\.ba)$/;

export const TYPES = ['company', 'domain', 'email', 'username', 'ip', 'person', 'phone'];

export function hostOf(text) {
  try {
    const host = new URL(text.includes('://') ? text : 'http://' + text).hostname.toLowerCase().replace(/\.$/, '');
    return HOST.test(host) ? host : null;
  } catch { return null; }
}

export function ipOf(text) {
  const t = text.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) return t.split('.').every(n => +n < 256 && String(+n) === n) ? t : null;
  if (!/^[0-9a-f:.]+$/i.test(t) || !t.includes(':')) return null;
  try { return new URL(`http://[${t}]`).hostname.slice(1, -1); } catch { return null; }
}

export function isPrivateIp(ip) {
  if (ip.includes(':')) return /^(::1?$|f[cd]|fe[89ab])/.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
    || (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128);
}

/** The part someone registers: www.shop.acme.co.uk -> acme.co.uk */
export const rootOf = host => host.split('.').slice(TWO_PART.test('.' + host) ? -3 : -2).join('.');

export function detect(input) {
  const s = input.trim();
  if (!s) return null;
  if (ipOf(s)) return 'ip';
  if (phoneOf(s)) return 'phone';
  if (/^[^\s@]+@[^\s@]+$/.test(s) && hostOf(s.split('@')[1])) return 'email';
  if (/^@[\w.-]+$/.test(s)) return 'username';
  if (!/\s/.test(s) && s.includes('.') && hostOf(s)) return 'domain';
  if (CORPORATE.test(s)) return 'company';
  if (/^[^,]+\s[^,]+,\s*\S/.test(s)) return 'person';
  if (/^[a-z0-9_-]*[\d_][a-z0-9_-]*$/.test(s)) return 'username';
  return 'company';
}

/** Validates input as the given type. Returns {type, value, ...} or {error}. */
export function parse(input, type = detect(input)) {
  const s = input.trim().replace(/\s+/g, ' ').slice(0, 200);
  if (!s) return { error: 'Type something to look up first.' };
  if (type === 'ip') {
    const ip = ipOf(s);
    if (!ip) return { error: 'That isn’t a complete IP address. Try something like 8.8.8.8.' };
    if (isPrivateIp(ip)) return { error: 'That’s a private or reserved address, so public sources have nothing on it.' };
    return { type, value: ip };
  }
  if (type === 'phone') {
    const phone = phoneOf(s);
    return phone ? { type, ...phone } : { error: 'That isn’t a complete phone number. Use 10 digits, or + and the country code.' };
  }
  if (type === 'domain') {
    const host = hostOf(s.includes('@') && !s.includes('/') ? s.split('@').pop() : s);
    return host ? { type, value: rootOf(host), host } : { error: 'That isn’t a domain. Try something like example.com.' };
  }
  if (type === 'email') {
    const at = s.lastIndexOf('@');
    const host = at > 0 && !/\s/.test(s) && hostOf(s.slice(at + 1));
    return host ? { type, value: s.slice(0, at) + '@' + host, local: s.slice(0, at), domain: host } : { error: 'That isn’t an email address. Try something like name@example.com.' };
  }
  if (type === 'username') {
    const name = s.replace(/^@/, '');
    return /^(?!\.+$)[\w.-]{1,64}$/.test(name) ? { type, value: name } : { error: 'Usernames can only have letters, numbers, dots, dashes and underscores.' };
  }
  if (type === 'person') {
    const [name, ...company] = s.split(',');
    return { type, value: name.trim(), company: company.join(',').trim() };
  }
  return { type: 'company', value: s };
}

/** Fills {key} slots in a URL template. Values are always encoded; a missing value drops the link. */
export function fill(template, vars) {
  let ok = true;
  const url = template.replace(/\{(\w+)\}/g, (_, key) => (vars[key] ? encodeURIComponent(vars[key]) : (ok = false, '')));
  return ok ? url : null;
}

export const safeUrl = url => {
  try { return new URL(url).protocol === 'https:' ? url : null; } catch { return null; }
};

// --- Reading what the sources send back -------------------------------------------------

const inScope = (host, root) => HOST.test(host) && (host === root || host.endsWith('.' + root));
const day = iso => (iso || '').slice(0, 10);

export function parseCrt(rows, root, now = Date.now()) {
  const hosts = new Map(), wildcards = new Set();
  for (const row of rows) {
    for (const raw of String(row.name_value).toLowerCase().split('\n')) {
      const host = raw.trim().replace(/^\*\./, '');
      if (raw.trim() !== host && Date.parse(row.not_after + 'Z') >= now) wildcards.add(host);
      if (inScope(host, root) && !(hosts.get(host) > row.not_after)) hosts.set(host, row.not_after);
    }
  }
  return [...hosts].map(([value, until]) => ({
    group: 'Subdomains', value, kind: 'domain',
    note: Date.parse(until + 'Z') < now && !wildcards.has(value.replace(/^[^.]+\./, '')) ? `Last certificate seen expired ${day(until)}` : '',
  }));
}

export const parseCertspotter = (rows, root) => [...new Set(rows.flatMap(r => r.dns_names ?? []).map(n => n.toLowerCase().replace(/^\*\./, '')))]
  .filter(h => inScope(h, root)).map(value => ({ group: 'Subdomains', value, kind: 'domain' }));

export function parseHostSearch(text, root) {
  if (/^API count exceeded/i.test(text)) throw new Error('Free daily limit reached for your connection');
  return text.split('\n').map(line => line.trim().split(',')).filter(([h]) => inScope((h ?? '').toLowerCase(), root))
    .map(([h, ip]) => ({ group: 'Subdomains', value: h.toLowerCase(), kind: 'domain', ip: ipOf(ip ?? '') ?? undefined }));
}

export const parseHostList = (list, root) => list.map(h => String(h).toLowerCase()).filter(h => inScope(h, root))
  .map(value => ({ group: 'Subdomains', value, kind: 'domain' }));

export function parseRdap(json, now = Date.now()) {
  const name = role => {
    const entity = json.entities?.find(e => e.roles?.includes(role));
    const card = entity?.vcardArray?.[1] ?? [];
    return card.find(f => f[0] === 'org')?.[3] || card.find(f => f[0] === 'fn')?.[3];
  };
  const when = action => day(json.events?.find(e => e.eventAction === action)?.eventDate);
  const row = (note, value) => value && String(value).trim() && { group: 'Registration', value: String(value), note };
  const expires = row('Expires', when('expiration'));
  if (expires && Date.parse(expires.value) - now < 60 * 864e5) expires.issues = ['expiring'];
  return [
    row('Registrant', name('registrant')), row('Registrar', name('registrar')),
    row('Registered', when('registration')), expires, row('Last changed', when('last changed')),
    row('Name servers', json.nameservers?.map(n => n.ldhName?.toLowerCase()).join(', ')),
    row('DNSSEC', json.secureDNS ? (json.secureDNS.delegationSigned ? 'Signed' : 'Not signed') : ''),
  ].filter(Boolean);
}

// Public DNS records give away which services a company uses.
const SERVICES = [
  [/google-site-verification|_spf\.google\.com|aspmx.*google|googlemail/i, 'Google'], [/^ms=|protection\.outlook\.com/i, 'Microsoft 365'],
  [/pphosted|proofpoint/i, 'Proofpoint'], [/mimecast/i, 'Mimecast'], [/barracuda/i, 'Barracuda'], [/iphmx|cisco-ci/i, 'Cisco'],
  [/messagelabs/i, 'Broadcom Email Security'], [/sendgrid/i, 'SendGrid'], [/amazonses/i, 'Amazon SES'], [/mailgun/i, 'Mailgun'],
  [/mcsv\.net|mandrill/i, 'Mailchimp'], [/salesforce|pardot/i, 'Salesforce'], [/zendesk/i, 'Zendesk'], [/hubspot/i, 'HubSpot'], [/mktomail/i, 'Marketo'],
  [/atlassian/i, 'Atlassian'], [/docusign/i, 'DocuSign'], [/adobe-/i, 'Adobe'], [/facebook-domain/i, 'Meta'], [/apple-domain/i, 'Apple'],
  [/stripe-verification/i, 'Stripe'], [/slack-domain/i, 'Slack'], [/zoom/i, 'Zoom'], [/dropbox/i, 'Dropbox'], [/webex/i, 'Webex'],
  [/onetrust/i, 'OneTrust'], [/miro-/i, 'Miro'], [/notion/i, 'Notion'], [/openai-/i, 'OpenAI'], [/anthropic-/i, 'Anthropic'], [/1password/i, '1Password'],
  [/jamf/i, 'Jamf'], [/knowbe4/i, 'KnowBe4'], [/citrix/i, 'Citrix'], [/teamviewer/i, 'TeamViewer'], [/postman/i, 'Postman'], [/mongodb/i, 'MongoDB'],
  [/canva-/i, 'Canva'], [/figma/i, 'Figma'], [/twilio/i, 'Twilio'], [/okta/i, 'Okta'], [/zoho/i, 'Zoho'], [/protonmail/i, 'Proton'], [/servicenow/i, 'ServiceNow'], [/workday/i, 'Workday'],
];

export function servicesFrom(records) {
  const found = new Map();
  for (const { type, data } of records) for (const [pattern, name] of SERVICES) {
    if (pattern.test(data) && !found.has(name)) found.set(name, type === 'MX' ? 'Handles their incoming mail' : /^v=spf1/i.test(data) ? 'Allowed to send mail for them' : 'Left a verification record in DNS');
  }
  return [...found].map(([value, note]) => ({ group: 'Services in use', value, note }));
}

const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 257: 'CAA' };
export const dnsRecords = json => (json.Answer ?? []).map(a => ({
  type: DNS_TYPES[a.type] ?? String(a.type),
  data: a.type === 16 ? String(a.data).replace(/^"|"$/g, '').replace(/"\s*"/g, '') : String(a.data).replace(/\.$/, ''),
}));

export function mailPolicy(txt, dmarc) {
  const spf = txt.find(t => /^v=spf1/i.test(t));
  const policy = dmarc.find(t => /^v=DMARC1/i.test(t));
  const p = policy?.match(/;\s*p=(\w+)/i)?.[1]?.toLowerCase();
  const verdict = { none: 'Watch-only: spoofed mail still gets delivered', quarantine: 'Spoofed mail goes to spam', reject: 'Spoofed mail is refused' };
  return [
    { group: 'Mail', value: policy ? `DMARC: ${p ?? 'no policy set'}` : 'No DMARC record', note: policy ? verdict[p] ?? '' : 'Nothing tells receivers to block spoofed mail', issues: !policy ? ['dmarc-missing'] : p === 'none' ? ['dmarc-none'] : [] },
    { group: 'Mail', value: spf ? `SPF: ${spf.match(/[-~?+]all\b/)?.[0] ?? 'no “all” rule'}` : 'No SPF record', note: spf ?? 'Any server can claim to send for this domain', issues: !spf ? ['spf-missing'] : /\+all\b/i.test(spf) ? ['spf-open'] : [] },
  ];
}

export function parseSec(json) {
  const r = json.filings?.recent ?? {};
  const cik = String(+json.cik);
  const link = i => `https://www.sec.gov/Archives/edgar/data/${cik}/${r.accessionNumber[i].replaceAll('-', '')}/${encodeURIComponent(r.primaryDocument[i])}`;
  const out = [{ group: 'SEC filings', value: json.name, note: [json.tickers?.join(', '), json.sicDescription, json.stateOfIncorporation].filter(Boolean).join('; '), href: `https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK=${cik}` }];
  for (const f of json.formerNames ?? []) out.push({ group: 'SEC filings', value: f.name, note: `Former name, until ${day(f.to)}` });
  const label = { '10-K': 'Annual report', '20-F': 'Annual report', 'DEF 14A': 'Proxy statement: leadership and board', '10-Q': 'Quarterly report' };
  const seen = new Set();
  (r.form ?? []).forEach((form, i) => {
    if (form === '8-K' && r.items?.[i]?.split(',').includes('1.05')) out.push({ group: 'SEC filings', value: `Cybersecurity incident reported ${r.filingDate[i]}`, note: '8-K, item 1.05', href: link(i), issues: ['incident'] });
    else if (label[form] && !seen.has(form)) { seen.add(form); out.push({ group: 'SEC filings', value: `${label[form]}, ${r.filingDate[i]}`, note: form, href: link(i) }); }
  });
  return out;
}

export const parseGleif = json => (json.data ?? []).map(({ id, attributes: { entity: e } }) => ({
  group: 'Legal entities', value: e.legalName.name,
  note: [[e.headquartersAddress?.city, e.headquartersAddress?.country].filter(Boolean).join(', '), e.jurisdiction && `registered in ${e.jurisdiction}`, e.status !== 'ACTIVE' && e.status?.toLowerCase()].filter(Boolean).join('; '),
  href: `https://search.gleif.org/#/record/${encodeURIComponent(id)}`,
}));

/** How many DNS lookups an SPF record costs. Receivers may reject the record past 10. Stops counting at 21. */
export async function spfLookups(domain, txt) {
  let count = 0;
  const seen = new Set();
  async function visit(name) {
    if (seen.has(name) || count > 20) return;
    seen.add(name);
    const record = (await txt(name)).find(t => /^v=spf1/i.test(t)) ?? '';
    for (const part of record.toLowerCase().split(/\s+/)) {
      const [, next] = part.match(/^[+?~-]?(?:include:|redirect=)([a-z0-9._-]+)$/) ?? [];
      if (next || /^[+?~-]?(a|mx|ptr|exists)([:/]|$)/.test(part)) count++;
      if (next) await visit(next);
    }
  }
  await visit(domain);
  return count;
}

/** Rough RSA key size from the length of the published key. */
export function dkimBits(record) {
  if (/k=ed25519/i.test(record)) return null;
  const length = (record.match(/p=([A-Za-z0-9+/=\s]+)/)?.[1] ?? '').replace(/\s/g, '').length;
  return length < 100 ? null : length < 250 ? 1024 : length < 450 ? 2048 : 4096;
}

/** Names someone might register to pass as this domain. */
export function lookalikes(root) {
  const [label, ...rest] = root.split('.'), end = rest.join('.');
  const swaps = { o: '0', l: '1', i: '1', e: '3', s: '5', m: 'rn', w: 'vv', g: 'q', u: 'v' };
  const out = new Set();
  const add = l => { if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l) && l !== label) out.add(`${l}.${end}`); };
  for (let i = 0; i < label.length; i++) {
    const [before, c, after] = [label.slice(0, i), label[i], label.slice(i + 1)];
    if (swaps[c]) add(before + swaps[c] + after);
    if (label.length > 4) { add(before + after); add(before + c + c + after); if (after) add(before + after[0] + c + after.slice(1)); }
  }
  for (const w of ['login', 'mail', 'support', 'secure', 'portal', 'hr', 'it', 'help']) { add(`${label}-${w}`); add(`${w}-${label}`); add(label + w); }
  for (const tld of ['com', 'net', 'org', 'co', 'io', 'us', 'info', 'biz', 'online', 'app', 'cloud']) if (tld !== end) out.add(`${label}.${tld}`);
  return [...out].slice(0, 160);
}

// --- Sources that come through the relay ---

export function parseUrlscan(json, root) {
  const latest = new Map();
  for (const r of json.results ?? []) {
    const host = String(r.page?.domain ?? '').toLowerCase();
    if (inScope(host, root) && !latest.has(host)) latest.set(host, r); // newest first
  }
  const rows = [...latest];
  return [...rows.map(([value]) => ({ group: 'Subdomains', value, kind: 'domain' })),
    ...rows.slice(0, 12).map(([host, r]) => ({ group: 'Past page scans', value: String(r.page.title || host).slice(0, 120), note: [host, r.page.server && `runs ${String(r.page.server).slice(0, 60)}`, `scanned ${day(r.task?.time)}`].filter(Boolean).join('; '), href: `https://urlscan.io/result/${encodeURIComponent(r._id)}/` }))];
}

export function parseRealm(json) {
  const login = json.NameSpaceType === 'Federated' && hostOf(String(json.AuthURL ?? ''));
  return login ? [{ group: 'Services in use', value: login, note: 'Handles their Microsoft 365 sign-ins', kind: 'domain' }]
    : json.NameSpaceType === 'Managed' ? [{ group: 'Services in use', value: 'Microsoft 365 sign-in', note: `Microsoft checks the passwords itself${json.FederationBrandName ? `. Listed as ${String(json.FederationBrandName).slice(0, 80)}` : ''}` }] : [];
}

// --- Bulk check -------------------------------------------------------------------------

// shortcut: 25 at a time, raise it if the free sources keep up
export const BULK_MAX = 25;
/** Domains and public IPs from a pasted list. Anything else is reported back, never guessed at. */
export function bulkTargets(text) {
  const targets = new Map(), skipped = [];
  for (const input of text.split(/[\s,;]+/).filter(Boolean)) {
    const type = detect(input), subject = (type === 'domain' || type === 'ip') && parse(input, type);
    if (!subject || subject.error) skipped.push(input.slice(0, 60));
    else targets.set(`${subject.type} ${subject.value}`, { subject, input });
  }
  return { targets: [...targets.values()].slice(0, BULK_MAX), skipped, dropped: Math.max(0, targets.size - BULK_MAX) };
}

// --- Email format finder ----------------------------------------------------------------

const FORMATS = {
  'first.last': (f, l) => `${f}.${l}`, 'flast': (f, l) => f[0] + l, 'firstlast': (f, l) => f + l, 'first': f => f, 'first_last': (f, l) => `${f}_${l}`,
  'first-last': (f, l) => `${f}-${l}`, 'f.last': (f, l) => `${f[0]}.${l}`, 'firstl': (f, l) => f + l[0], 'first.l': (f, l) => `${f}.${l[0]}`,
  'last': (f, l) => l, 'lastf': (f, l) => l + f[0], 'last.first': (f, l) => `${l}.${f}`, 'lastfirst': (f, l) => l + f,
};
const nameParts = name => {
  const parts = name.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z\s-]/g, '').trim().split(/\s+/).map(p => p.replaceAll('-', ''));
  return parts.length > 1 && parts[0] && parts.at(-1) ? [parts[0], parts.at(-1)] : null;
};

/** Takes lines like "Jane Doe, jdoe@acme.com" and works out the pattern they share. */
export function emailFormat(text) {
  const examples = text.split('\n').map(line => {
    const email = line.match(/[^\s,;<>"]+@[^\s,;<>"]+/)?.[0]?.toLowerCase();
    const name = email && nameParts(line.replace(new RegExp(email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'), ''));
    return name && { name, local: email.split('@')[0], domain: email.split('@')[1] };
  }).filter(Boolean);
  if (!examples.length) return null;
  const [best] = Object.entries(FORMATS).map(([format, make]) => ({ format, hits: examples.filter(e => make(...e.name) === e.local).length })).sort((a, b) => b.hits - a.hits);
  return best.hits ? { ...best, total: examples.length, domain: examples[0].domain } : { format: null, hits: 0, total: examples.length };
}
export const applyFormat = (format, name, domain) => {
  const parts = nameParts(name);
  return parts && `${FORMATS[format](...parts)}@${domain}`;
};

// --- AI review: what goes out, and what is allowed back in ------------------------------

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Swaps the target's names for stand-ins before anything leaves the browser, and back again on the way in. */
export function makeRedactor(names) {
  const unique = new Map(names.filter(n => n && n.length > 2).map(n => [n.toLowerCase(), n]));
  const pairs = [...unique.values()].map((name, i) => [name, name.includes('.') ? `target${i || ''}.example` : `TARGET${i || ''}`]);
  // One pass, longest first, so one swap can't corrupt another. Short names only match as whole words ("ing" in "staging").
  const swapper = (from, to) => {
    const table = new Map(pairs.map(p => [p[from].toLowerCase(), p[to]]));
    const parts = [...table.keys()].sort((x, y) => y.length - x.length).map(k => (k.length > 4 ? escapeRe(k) : `(?<![a-z0-9])${escapeRe(k)}(?![a-z0-9])`));
    const pattern = new RegExp(parts.join('|'), 'gi');
    return text => (parts.length ? text.replace(pattern, m => table.get(m.toLowerCase())) : text);
  };
  return { hide: swapper(0, 1), show: swapper(1, 0) };
}

/** Hosts, addresses, CVEs and figures the AI mentions that weren't in what it was given. */
export function ungrounded(text, source) {
  const facts = t => t.toLowerCase().match(/cve-\d{4}-\d+|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b|\b\d[\d,.]*\d\b|\b\d\b/g) ?? [];
  const known = new Set(facts(source).map(f => f.replaceAll(',', '')));
  // Numbers must match whole ("42" isn't in "CVE-2021-44228"); a parent domain of a known host is fine.
  return [...new Set(facts(text).filter(f => !known.has(f.replaceAll(',', '')) && !(/[a-z]{2}$/.test(f) && source.toLowerCase().includes(f))))];
}

export const AI_LIMIT = 80;

export function aiRequest(subject, findings, tools, redact) {
  const rows = findings.slice(0, AI_LIMIT).map(f => ({ id: f.id, group: f.group, value: redact.hide(f.value).slice(0, 160), note: redact.hide(f.note ?? '').slice(0, 160), seen_by: f.sources.join(', ') }));
  return JSON.stringify({ target_type: subject.type, findings: rows, tools: tools.map(t => ({ id: t.id, name: t.name, use: t.about })) }, null, 1);
}

const tidy = (s, max) => s.replace(/[\u2010\u2011]/g, '-').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, max).trim();

/** A draft summary and next steps, as plain text with the real names put back. */
export function readAiDraft(text, redact) {
  const reply = JSON.parse(text);
  const steps = (Array.isArray(reply.next_steps) ? reply.next_steps : []).slice(0, 8).map(s => tidy(redact.show(String(s)), 300)).filter(Boolean);
  return { summary: tidy(redact.show(String(reply.summary ?? '')), 1500), steps };
}

/** The model's reply is untrusted: keep only known ids, known verdicts and short plain text. */
export function readAiReply(text, findingIds, toolIds, redact) {
  const reply = JSON.parse(text);
  const clean = s => tidy(redact.show(String(s ?? '')), 240);
  const list = v => (Array.isArray(v) ? v : []);
  const seen = new Set();
  return {
    flags: list(reply.flags).filter(f => findingIds.has(f?.id) && ['probably_not_theirs', 'worth_a_look'].includes(f.verdict) && !seen.has(f.id) && seen.add(f.id))
      .map(f => ({ id: f.id, verdict: f.verdict, reason: clean(f.reason) })),
    next: list(reply.next).filter(n => toolIds.has(n?.tool)).slice(0, 5).map(n => ({ tool: n.tool, why: clean(n.why) })),
  };
}

// --- Case file --------------------------------------------------------------------------

const code = s => { const t = String(s).replace(/\s+/g, ' ').replaceAll('`', 'ˋ'); return '`' + t + '`'; };
const plain = s => String(s).replace(/\s+/g, ' ').replace(/[\\`*_{}[\]<>#|!]/g, '\\$&');

export function caseMarkdown(c, date = new Date().toISOString().slice(0, 10)) {
  const lines = [`# ${plain(c.title || 'Untitled case')}`, '', `Exported ${date}`, ''];
  if (c.notes?.trim()) lines.push('## Notes', '', ...c.notes.trim().split('\n').map(plain), '');
  const targets = new Map();
  for (const p of c.pins) targets.set(p.target, [...(targets.get(p.target) ?? []), p]);
  for (const [target, pins] of targets) {
    lines.push(`## ${plain(target)}`, '');
    for (const p of pins) lines.push(`- **${plain(p.group)}:** ${code(p.value)}${p.note ? ` (${plain(p.note)})` : ''}. Source: ${plain(p.sources.join(', '))}, ${p.date}${p.comment ? `\n  - ${plain(p.comment)}` : ''}`);
    lines.push('');
  }
  return lines.join('\n');
}
