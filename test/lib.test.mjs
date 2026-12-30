import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import * as L from '../js/lib.js';
import { LINKS } from '../js/links.js';
import { SOURCES } from '../js/sources.js';
import { DEEP } from '../js/deep.js';
import { ISSUES, describePort, issuesFromName, observations } from '../js/issues.js';
import { allObservations, buildReport, defaultSteps, defaultSummary, draftRequest, hostList, toCsv, toJson, toMarkdown } from '../js/report.js';
import { toDocx } from '../js/docx.js';
import { files, stamped } from '../scripts/stamp.mjs';

const read = f => readFileSync(new URL('../' + f, import.meta.url), 'utf8');

test('guesses what was typed', () => {
  for (const [input, type] of [['8.8.8.8', 'ip'], ['2001:4860:4860::8888', 'ip'], ['a@b.co', 'email'], ['@bosanac', 'username'], ['kali_fan99', 'username'], ['iana.org', 'domain'],
    ['https://www.acme.co.uk/path?x=1', 'domain'], ['Acme, Inc.', 'company'], ['Cloudflare', 'company'], ['Old Dominion', 'company'], ['Jane Doe, Acme', 'person'], ['  ', null]]) assert.equal(L.detect(input), type, input);
});

test('cleans up each type and refuses bad input', () => {
  assert.equal(L.parse('https://www.Shop.Acme.co.uk/x').value, 'acme.co.uk');
  assert.equal(L.parse('jane@Mail.Acme.com').domain, 'mail.acme.com');
  assert.deepEqual(L.parse('Jane Doe, Acme Corp', 'person'), { type: 'person', value: 'Jane Doe', company: 'Acme Corp' });
  for (const ip of ['10.0.0.1', '192.168.1.1', '172.20.0.1', '127.0.0.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::1']) assert.ok(L.parse(ip, 'ip').error, ip);
  for (const [bad, type] of [['999.1.1.1', 'ip'], ['not a domain', 'domain'], ['x@', 'email'], ['a/b', 'username'], ['', undefined]]) assert.ok(L.parse(bad, type).error, bad);
  assert.ok(L.parse('acme.com/../../evil?x=<script>', 'domain').value === 'acme.com');
});

test('link templates always encode, and only https links are rendered', () => {
  assert.equal(L.fill('https://x.test/?q={q}', { q: 'a&b="c"#d' }), 'https://x.test/?q=a%26b%3D%22c%22%23d');
  assert.equal(L.fill('https://x.test/?q={c}', { q: 'a' }), null);
  for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'http://x.test', '//x.test', '']) assert.equal(L.safeUrl(bad), null, bad);
  for (const l of LINKS) assert.ok(L.safeUrl(L.fill(l.url, { q: 'x"><svg onload=1>', c: 'y' })), l.name);
  for (const type of L.TYPES) { const ids = LINKS.filter(l => l.types.includes(type)).map(l => l.id); assert.equal(new Set(ids).size, ids.length, type); assert.ok(ids.length > 4, type); }
});

test('certificate logs: strips wildcards, drops other domains, notes expiry', () => {
  const rows = [{ name_value: '*.acme.com\nVPN.acme.com', not_after: '2020-01-01T00:00:00' }, { name_value: 'vpn.acme.com', not_after: '2099-01-01T00:00:00' }, { name_value: 'acme.com.evil.net\nnotacme.com\n<img src=x>.acme.com\njane@acme.com', not_after: '2099-01-01T00:00:00' }];
  const out = L.parseCrt(rows, 'acme.com');
  assert.deepEqual(out.map(f => f.value), ['acme.com', 'vpn.acme.com']);
  assert.equal(out[0].note, 'Last certificate seen expired 2020-01-01');
  assert.equal(L.parseCrt([{ name_value: '*.acme.com', not_after: '2099-01-01T00:00:00' }, { name_value: 'old.acme.com', not_after: '2020-01-01T00:00:00' }], 'acme.com')[1].note, '');
  assert.equal(out[1].note, '');
});

test('host list sources', () => {
  assert.deepEqual(L.parseHostSearch('a.acme.com,1.2.3.4\nerror invalid host', 'acme.com').map(f => [f.value, f.ip]), [['a.acme.com', '1.2.3.4']]);
  assert.throws(() => L.parseHostSearch('API count exceeded - Increase Quota', 'acme.com'), /daily limit/);
  assert.deepEqual(L.parseCertspotter([{ dns_names: ['*.acme.com', 'b.acme.com', 'other.com'] }], 'acme.com').map(f => f.value), ['acme.com', 'b.acme.com']);
});

test('registration, DNS and mail policy', () => {
  const r = L.parseRdap({ entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Cloudflare, Inc.']]] }], events: [{ eventAction: 'registration', eventDate: '2022-08-07T17:22:20Z' }], nameservers: [{ ldhName: 'A.NS.TEST' }], secureDNS: { delegationSigned: true } });
  assert.deepEqual(r.map(f => f.value), ['Cloudflare, Inc.', '2022-08-07', 'a.ns.test', 'Signed']);
  assert.deepEqual(L.dnsRecords({ Answer: [{ type: 16, data: '"v=spf1 include:_spf.goo" "gle.com ~all"' }, { type: 15, data: '1 aspmx.l.google.com.' }] }).map(d => d.data), ['v=spf1 include:_spf.google.com ~all', '1 aspmx.l.google.com']);
  assert.match(L.mailPolicy(['v=spf1 -all'], ['v=DMARC1; p=none; sp=reject'])[0].note, /still gets delivered/);
  assert.equal(L.mailPolicy([], [])[0].value, 'No DMARC record');
  assert.deepEqual(L.servicesFrom([{ type: 'MX', data: '0 acme-com.mail.protection.outlook.com' }, { type: 'TXT', data: 'knowbe4-site-verification=1' }]).map(s => s.value), ['Microsoft 365', 'KnowBe4']);
});

test('SEC filings surface cyber incidents', () => {
  const out = L.parseSec({ cik: '0000000123', name: 'Acme', formerNames: [{ name: 'Old Acme', to: '2020-01-01T00:00' }], filings: { recent: { form: ['8-K', '8-K', '10-K', '10-K'], items: ['1.05,9.01', '2.02', '', ''], filingDate: ['2026-05-01', '2026-04-01', '2026-02-01', '2025-02-01'], accessionNumber: ['0-1-1', '0-1-2', '0-1-3', '0-1-4'], primaryDocument: ['a.htm', 'b.htm', 'c.htm', 'd.htm'] } } });
  assert.deepEqual(out.map(f => f.value), ['Acme', 'Old Acme', 'Cybersecurity incident reported 2026-05-01', 'Annual report, 2026-02-01']);
  assert.ok(out.at(-1).href.endsWith('/123/013/c.htm'));
});

test('email format finder', () => {
  const f = L.emailFormat('Jane Doe, jdoe@acme.com\nJosé Álvarez-Ruiz <jalvarezruiz@acme.com>\nBob Lee bob.lee@acme.com\nnoise');
  assert.deepEqual([f.format, f.hits, f.total], ['flast', 2, 3]);
  assert.equal(L.applyFormat(f.format, 'Sam Q. Rivera', f.domain), 'srivera@acme.com');
  assert.equal(L.applyFormat('flast', 'Cher', 'acme.com'), null);
  assert.equal(L.emailFormat('nothing here'), null);
  assert.equal(L.emailFormat('Jane Doe, zebra@acme.com').format, null);
});

test('AI: the target name is swapped out before sending and back on return', () => {
  const r = L.makeRedactor(['acme.com', 'acme', 'Acme Corp', 'Acme Corp']);
  const text = L.aiRequest({ type: 'domain' }, [{ id: 'f1', group: 'Subdomains', value: 'vpn.ACME.com', note: 'Acme Corp login', sources: ['x'] }], [], r);
  assert.ok(!/acme/i.test(text), text);
  assert.equal(r.show(r.hide('vpn.acme.com for acme')), 'vpn.acme.com for acme');
  assert.equal(L.makeRedactor([]).hide('acme'), 'acme');
  const ing = L.makeRedactor(['ing.com', 'ing']);
  assert.equal(ing.hide('staging.ing.com, ING'), 'staging.target.example, TARGET1');
});

test('AI: a hostile reply cannot name unknown findings, tools or verdicts', () => {
  const r = L.makeRedactor([]);
  const out = L.readAiReply(JSON.stringify({ flags: [{ id: 'f1', verdict: 'worth_a_look', reason: 'ok\u202e ' + 'x'.repeat(900) }, { id: 'f1', verdict: 'worth_a_look', reason: 'dupe' }, { id: 'f9', verdict: 'worth_a_look', reason: '' }, { id: 'f2', verdict: 'delete', reason: '' }, null], next: [{ tool: 'evil', why: 'https://evil.test' }, { tool: 'shodan', why: 'ports' }] }), new Set(['f1', 'f2']), new Set(['shodan']), r);
  assert.equal(out.flags.length, 1);
  assert.ok(out.flags[0].reason.length <= 240 && !out.flags[0].reason.includes('\u202e'));
  assert.deepEqual(out.next, [{ tool: 'shodan', why: 'ports' }]);
  assert.deepEqual(L.readAiReply('{"flags":"x"}', new Set(), new Set(), r), { flags: [], next: [] });
  assert.throws(() => L.readAiReply('not json', new Set(), new Set(), r), SyntaxError);
});

test('case export neutralises markup from scraped values', () => {
  const md = L.caseMarkdown({ title: '<b>Q1</b>', notes: '[x](javascript:1)', pins: [{ target: 'acme.com', group: 'Mail', value: '`<script>`\n# hi', note: '![x](https://evil.test)', sources: ['DNS'], date: '2026-12-30', comment: 'ok' }] }, '2026-12-30');
  assert.ok(!/^# hi/m.test(md) && !md.includes('![x]') && !md.includes('\n[x](') && !md.includes('# <b>'), md);
});

test('page policy: allows every source host, and nothing weak', () => {
  const csp = read('index.html').match(/Content-Security-Policy" content="([^"]+)"/)[1];
  assert.ok(!/unsafe|\*|http:|data:|blob:/.test(csp));
  const allowed = new Set(csp.match(/connect-src ([^;]+)/)[1].split(' '));
  const used = new Set([...(read('js/sources.js') + read('js/ai.js') + read('js/deep.js')).matchAll(/(?:get\(`|=> `|'|WD = '|`)(https:\/\/[a-z0-9.-]+)(?=[/'`])/g)].map(m => m[1]));
  const pages = new Set(['https://github.com', 'https://haveibeenpwned.com', 'https://nvd.nist.gov', 'https://www.shodan.io', 'https://gitlab.com', 'https://www.npmjs.com', 'https://dev.to', 'https://news.ycombinator.com', 'https://bsky.app', 'https://keybase.io']);
  for (const host of used) assert.ok(allowed.has(host) || pages.has(host), `${host} is missing from connect-src`);
  for (const host of allowed) assert.ok(host === "'self'" || used.has(host), `${host} is allowed but unused`);
  for (const s of [...SOURCES, ...DEEP]) if (s.host.includes('.')) assert.ok(allowed.has('https://' + s.host), s.host);
});

test('no HTML injection sinks, no inline code, no keys in the repo', () => {
  const js = readdirSync(new URL('../js', import.meta.url)).map(f => read('js/' + f)).join('\n');
  assert.ok(!/\.(innerHTML|outerHTML)|insertAdjacentHTML|document\.write|\beval\(|new Function/.test(js));
  assert.ok(!/<[^>]+\son\w+=|<script(?![^>]*src=)|<style| style="/.test(read('index.html')));
  assert.ok(!/gsk_[A-Za-z0-9]{20,}/.test(js + read('index.html') + read('README.md')));
});

test('tool list is clean', () => {
  const tools = JSON.parse(read('data/tools.json'));
  assert.ok(tools.length > 500);
  for (const t of tools) { assert.ok(L.safeUrl(t.url) && t.name && t.about && t.category, t.name); assert.ok(!/[<>]script/i.test(t.about)); }
  assert.equal(new Set(tools.map(t => t.url)).size, tools.length);
});

const run = (extra = {}) => ({
  subject: { type: 'domain', value: 'acme.com' }, deep: true, dismissed: new Set(), sources: [{ name: 'Certificate logs', text: '3 found' }],
  findings: [
    { group: 'Subdomains', value: 'staging.acme.com', live: 'Live at 203.0.113.7', ips: ['203.0.113.7'], issues: ['nonprod'], sources: ['Certificate logs'] },
    { group: 'Subdomains', value: 'gone.acme.com', live: 'Doesn’t resolve', ips: [], dead: true, issues: [], sources: ['Certificate logs'] },
    { group: 'Exposed services', value: '203.0.113.7 port 3389', note: 'Remote Desktop on staging.acme.com', issues: ['risky-port'], sources: ['Open services'] },
    { group: 'Mail', value: '=HYPERLINK("https://evil.test")', note: '<b>&"\u0000\u202e]]>', issues: [], sources: ['x'] },
    { group: 'Mail', value: 'No DMARC record', issues: ['dmarc-missing'], aside: true, sources: ['x'] },
  ], ...extra,
});
const report = runs => buildReport({ runs, client: 'Acme', author: '', summary: defaultSummary(runs, 'today'), steps: defaultSteps(runs), pins: [{ value: 'a|b', group: 'Mail', note: '', comment: 'ok' }], notes: 'check vpn', date: 'today' });

test('observations: most urgent first, and set-aside or left-out ones disappear', () => {
  assert.deepEqual(observations(run().findings).map(o => o.id), ['risky-port', 'nonprod']);
  assert.deepEqual(observations(run().findings, new Set(['risky-port'])).map(o => o.id), ['nonprod']);
  assert.equal(allObservations([run(), run()])[0].evidence.length, 2);
  for (const [id, i] of Object.entries(ISSUES)) assert.ok(['High', 'Medium', 'Low', 'Note'].includes(i.p) && i.title && i.why, id);
  const used = new Set((read('js/lib.js') + read('js/sources.js') + read('js/deep.js') + read('js/issues.js').split('const RISKY')[1]).match(/'[a-z0-9-]+'/g).map(s => s.slice(1, -1)));
  for (const id of Object.keys(ISSUES)) assert.ok(used.has(id), `${id} is never raised`);
});

test('host names: spots test and remote access hosts without false alarms', () => {
  assert.deepEqual(issuesFromName('vpn2.staging.acme.com', 'acme.com'), ['nonprod', 'remote']);
  for (const h of ['latest.acme.com', 'developers.acme.com', 'goldmine.acme.com', 'acme.com']) assert.deepEqual(issuesFromName(h, 'acme.com'), [], h);
  assert.deepEqual(issuesFromName('dev.com', 'dev.com'), []);
  assert.deepEqual([describePort(3389).issues, describePort(22).issues, describePort(4444).name], [['risky-port'], [], 'Unknown service']);
});

test('mail checks: SPF lookups, DKIM size, expiry', async () => {
  const txt = { 'a.com': ['v=spf1 include:b.com a mx ip4:1.2.3.4 -all'], 'b.com': ['v=spf1 include:a.com include:c.com ~all'], 'c.com': [] };
  assert.equal(await L.spfLookups('a.com', async n => txt[n] ?? []), 5);
  assert.deepEqual([L.dkimBits('v=DKIM1; p=' + 'A'.repeat(216)), L.dkimBits('p=' + 'A'.repeat(392)), L.dkimBits('k=ed25519; p=abc'), L.dkimBits('p=')], [1024, 2048, null, null]);
  const rdap = d => L.parseRdap({ events: [{ eventAction: 'expiration', eventDate: d }] }, Date.parse('2026-12-30'))[0].issues;
  assert.deepEqual([rdap('2027-01-15'), rdap('2028-01-15')], [['expiring'], undefined]);
  assert.deepEqual(L.mailPolicy(['v=spf1 +all'], []).map(f => f.issues), [['dmarc-missing'], ['spf-open']]);
});

test('lookalikes are valid, unique and never the domain itself', () => {
  const names = L.lookalikes('acme-labs.co.uk');
  assert.ok(names.includes('acme-1abs.co.uk') && names.includes('acme-labs.com') && !names.includes('acme-labs.co.uk'));
  assert.ok(names.every(n => /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(n)) && new Set(names).size === names.length && names.length <= 160);
  assert.ok(L.lookalikes('ab.io').length < 60);
});

test('AI drafts: hidden names, plain text, and invented facts get flagged', () => {
  const r = L.makeRedactor(['acme.com', 'acme']), sent = draftRequest([run()], r);
  assert.ok(!/acme/i.test(sent));
  const d = L.readAiDraft(JSON.stringify({ summary: 'See staging.target.example\u202e.', next_steps: ['Check 203.0.113.7', '', 7] }), r);
  assert.deepEqual(d, { summary: 'See staging.acme.com .', steps: ['Check 203.0.113.7', '7'] });
  assert.deepEqual(L.ungrounded('staging.acme.com on 203.0.113.7 has CVE-2024-1 and 12 hosts at evil.test', r.show(sent)), ['cve-2024-1', '12', 'evil.test']);
  assert.deepEqual(L.ungrounded('42 servers, 1,234 accounts, see acme.com', 'CVE-2021-44228 1234 vpn.acme.com'), ['42']);
  const fancy = L.readAiDraft(JSON.stringify({ summary: 'Matches CVE\u20112021\u201144228', next_steps: [] }), r).summary;
  assert.deepEqual(L.ungrounded(fancy, 'CVE-2021-44228'), []);
  assert.throws(() => L.readAiDraft('nope', r), SyntaxError);
});

test('report: says what was found, and leaves out what you set aside', () => {
  const md = toMarkdown(report([run()]));
  assert.match(md, /2 host names were found, and 1 of them is live/);
  assert.ok(md.includes('Admin or database services are open') && !md.includes('DMARC') && md.includes('a\\|b') && !md.includes('<b>'));
  assert.equal(hostList([run()]), 'staging.acme.com\n');
  assert.equal(JSON.parse(toJson([run()], 'x')).targets[0].observations[0].id, 'risky-port');
  assert.doesNotThrow(() => report([]));
});

test('spreadsheet cells cannot run as formulas', () => {
  const csv = toCsv([run()]);
  assert.ok(csv.includes('"\'=HYPERLINK(""https://evil.test"")"'));
  assert.ok(!/(^|,)"[=+@-]/m.test(csv));
});

test('Word file: valid zip, and hostile text stays text', () => {
  const bytes = Buffer.concat(toDocx(report([run()])).map(p => Buffer.from(p)));
  assert.equal(bytes.readUInt32LE(0), 0x04034b50);
  assert.equal(bytes.readUInt16LE(bytes.length - 12), 7);
  const xml = bytes.toString('utf8');
  assert.ok(xml.includes('&lt;b&gt;&amp;') && !xml.includes('<b>') && !/word\/document\.xml[^]*\u0000\]\]/.test(xml));
});

test('known-exploited list is present', () => {
  const kev = JSON.parse(read('data/kev.json'));
  assert.ok(Object.keys(kev.cves).length > 1000 && /^\d{4}-\d\d-\d\d$/.test(kev.updated) && kev.cves['CVE-2021-44228']);
});

test('scripts carry the current version (if this fails, run `npm run stamp`)', () => {
  for (const f of files) assert.ok(read(f) === stamped(f), f);
  assert.match(read('index.html'), /app\.js\?v=[0-9a-f]{10}"[^]*style\.css\?v=|style\.css\?v=[^]*app\.js\?v=[0-9a-f]{10}"/);
});
