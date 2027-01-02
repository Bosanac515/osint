import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import * as L from '../js/lib.js';
import { LINKS } from '../js/links.js';
import { SOURCES } from '../js/sources.js';
import { DEEP } from '../js/deep.js';
import { ISSUES, describePort, issuesFromName, observations } from '../js/issues.js';
import { allObservations, buildReport, defaultSteps, defaultSummary, draftRequest, hostList, toCsv, toHtml, toJson, toMarkdown } from '../js/report.js';
import { toDocx } from '../js/docx.js';
import { parseScope, scopeOf, scopeOfSubject } from '../js/scope.js';
import { changes, readOldReport } from '../js/compare.js';
import { exposure, RELAYED } from '../js/sources.js';
import * as K from '../js/services.js';
import relay from '../worker/relay.js';
import { parseDnc, parseFcc, parsePrefix, phoneFacts, phoneOf } from '../js/phone.js';
import { parseOrcid } from '../js/people.js';
import { addDay } from '../scripts/update-dnc.mjs';
import { SAMPLE } from '../scripts/check-links.mjs';
import { files, stamped } from '../scripts/stamp.mjs';
import { lostSearch, movedAway, repoOf, sold, staleNote } from '../scripts/check-links.mjs';
import { headerRequest, readHeaderReply, readHeaders } from '../js/headers.js';
import { readPhoto } from '../js/exif.js';
import { mapData } from '../js/map.js';
import { PUZZLES, right, SAMPLE_HEADERS } from '../js/challenge.js';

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
  for (const l of LINKS) assert.ok(L.safeUrl(L.fill(l.url, { q: 'x"><svg onload=1>', c: 'y', n: 'z' })), l.name);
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
  const used = new Set([...(read('js/sources.js') + read('js/ai.js') + read('js/deep.js') + read('js/services.js')).matchAll(/(?:get\(`|=> `|'|WD = '|`)(https:\/\/[a-z0-9.-]+)(?=[/'`])/g)].map(m => m[1]));
  const pages = new Set(['https://github.com', 'https://haveibeenpwned.com', 'https://nvd.nist.gov', 'https://www.shodan.io', 'https://gitlab.com', 'https://www.npmjs.com', 'https://dev.to', 'https://news.ycombinator.com', 'https://bsky.app', 'https://keybase.io', 'https://www.virustotal.com', 'https://www.abuseipdb.com', 'https://www.chess.com', 'https://namemc.com', 'https://gravatar.com', 'https://monkeytype.com', 'https://www.dailymotion.com', 'https://bitbucket.org']);
  for (const host of used) assert.ok(allowed.has(host) || pages.has(host), `${host} is missing from connect-src`);
  for (const host of allowed) assert.ok(host === "'self'" || used.has(host), `${host} is allowed but unused`);
  for (const s of [...SOURCES, ...DEEP, ...K.KEYED]) if (s.host.includes('.') && !s.host.includes('relay')) assert.ok(allowed.has('https://' + s.host), s.host);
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
  const used = new Set((read('js/lib.js') + read('js/sources.js') + read('js/deep.js') + read('js/phone.js') + read('js/services.js') + read('js/issues.js').split('const RISKY')[1]).match(/'[a-z0-9-]+'/g).map(s => s.slice(1, -1)));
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

const D = { type: 'domain', value: 'acme.com' };
const host = (value, ips) => ({ group: 'Subdomains', value, ips });

test('scope: reads every common way of writing it, and says what it could not read', () => {
  const s = parseScope('acme.com\n*.acme.com # all subdomains\nhttps://shop.test/path\n203.0.113.0/24, 198.51.100.10-20\n10.0.0.1 - 10.0.0.5\n2001:db8::/32', 'mail.acme.com');
  assert.deepEqual([s.allow.length, s.deny.length, s.bad], [7, 1, []]);
  assert.deepEqual(parseScope('1.2.3.4/33\n*\n*.*.com\nnot a host\n5.5.5.9-5.5.5.1\n300.1.1.1\nacme').bad.length, 7);
});

test('scope: strict about names, exclusions win, and mismatches need confirming', () => {
  const at = (text, f, deny = '') => scopeOf(f, parseScope(text, deny), D);
  assert.equal(at('acme.com', host('acme.com')), 'in');
  assert.equal(at('acme.com', host('vpn.acme.com')), 'out');
  assert.equal(at('*.acme.com', host('vpn.acme.com')), 'in');
  assert.equal(at('*.acme.com', host('acme.com')), 'out');
  assert.equal(at('*.acme.com', host('evilacme.com')), 'out');
  assert.equal(at('*.acme.com', host('acme.com.evil.test')), 'out');
  assert.equal(at('*.acme.com', host('mail.acme.com'), 'mail.acme.com'), 'out');
  assert.equal(at('*.acme.com', host('vpn.acme.com', ['9.9.9.9']), '9.9.9.0/24'), 'out');
  assert.equal(at('*.acme.com\n203.0.113.0/24', host('vpn.acme.com', ['203.0.113.7'])), 'in');
  assert.equal(at('*.acme.com\n203.0.113.0/24', host('vpn.acme.com', ['8.8.8.8'])), 'check');
  assert.equal(at('*.acme.com\n203.0.113.0/24', host('other.test', ['203.0.113.7'])), 'check');
  assert.equal(at('203.0.113.0/24', host('vpn.acme.com')), 'check');
  assert.equal(at('203.0.113.0/24', host('vpn.acme.com', ['203.0.113.7'])), 'in');
  assert.equal(at('203.0.113.0/24', host('vpn.acme.com', ['203.0.114.0'])), 'out');
  assert.equal(at('2001:db8::/32', host('x.acme.com', ['2001:db8:0:1::5'])), 'in');
  assert.equal(at('2001:db8::/32', host('x.acme.com', ['2001:db9::1'])), 'out');
  assert.equal(at('0.0.0.0/0', host('x.acme.com', ['2001:db8::1'])), 'out');
  const service = { group: 'Exposed services', value: '203.0.113.7 port 22', ips: ['203.0.113.7'], hosts: ['a.acme.com', 'b.test'] };
  assert.equal(at('*.acme.com', service), 'check');
  assert.equal(at('', host('acme.com')), null);
  assert.equal(at('acme.com', { group: 'Mail', value: 'No DMARC record' }), null);
  assert.equal(scopeOfSubject({ type: 'ip', value: '8.8.8.8' }, parseScope('acme.com')), 'out');
});

test('scope: out-of-scope findings never reach observations, host lists or AI drafts', () => {
  const r = run({ scoped: true });
  r.findings[0].scope = 'out'; r.findings[2].scope = 'check';
  assert.deepEqual(observations(r.findings).map(o => o.id), ['risky-port']);
  assert.ok(!hostList([r]).includes('staging'));
  assert.ok(!draftRequest([{ ...r, findings: r.findings.filter(f => f.scope) }], L.makeRedactor([])).includes('nonprod'));
  const md = toMarkdown(report([r]));
  assert.ok(md.includes('## Outside the agreed scope') && md.includes('## Confirm with the client before testing') && md.split('staging.acme.com: ').length === 1, md);
});

test('comparing: finds real changes and ignores sources that did not run both times', () => {
  const src = (...ok) => ok.map(name => ({ name, text: '3 found' }));
  const f = (group, value, sources, extra) => ({ group, value, note: '', sources, ...extra });
  const old = readOldReport(JSON.stringify({ generated: '2026-12-01T00:00:00Z', targets: [{ target: 'acme.com', type: 'domain', sources: [...src('A', 'B'), { name: 'Down', text: 'Took too long to answer' }], findings: [
    f('Subdomains', 'old.acme.com', ['A']), f('Subdomains', 'viab.acme.com', ['B']), f('Subdomains', 'vpn.acme.com', ['A'], { live: 'Live at 1.1.1.1', ips: ['1.1.1.1'] }), f('Mail', 'DMARC: none', ['A']), f('Registration', '2027-01-01', ['A'], { note: 'Expires' })] }] }));
  const c = changes(old.targets[0], { sources: [...src('A', 'Down'), { name: 'B', text: 'Answered with error 500' }], findings: [
    f('Subdomains', 'new.acme.com', ['A']), f('Subdomains', 'fromdown.acme.com', ['Down']), f('Subdomains', 'vpn.acme.com', ['A'], { live: 'Doesn’t resolve', ips: [], dead: true }), f('Mail', 'DMARC: reject', ['A']), f('Registration', '2028-01-01', ['A'], { note: 'Expires' }), f('Tags', 'x', ['A'])] });
  assert.deepEqual([c.added.map(x => x.value), c.gone.map(x => x.value), c.unsure], [['new.acme.com'], ['old.acme.com'], 2]);
  assert.deepEqual(c.changed.map(x => [x.what, x.from, x.to]), [['DMARC', 'none', 'reject'], ['Expires', '2027-01-01', '2028-01-01'], ['vpn.acme.com', 'live', 'not live']]);
  const again = JSON.parse(toJson([run()], '2026-12-01T00:00:00Z'));
  assert.deepEqual(changes(readOldReport(JSON.stringify(again)).targets[0], run()).added, []);
  for (const bad of ['x', '{}', '{"targets":[]}', '{"generated":"2026-01-01","targets":[{"target":1}]}', '{"generated":"x","targets":[{"target":"a","findings":[],"sources":[]}]}', 'null']) assert.throws(() => readOldReport(bad), /isn’t a report/, bad);
});

test('sources behind the relay', () => {
  const u = L.parseUrlscan({ results: [{ _id: 'a/../b', page: { domain: 'VPN.acme.com', title: '<b>Login</b>', server: 'nginx' }, task: { time: '2026-12-01T00:00:00Z' } }, { page: { domain: 'vpn.acme.com' } }, { page: { domain: 'evil.test' } }, {}] }, 'acme.com');
  assert.deepEqual(u.map(f => [f.group, f.value]), [['Subdomains', 'vpn.acme.com'], ['Past page scans', '<b>Login</b>']]);
  assert.ok(u[1].href.endsWith('/a%2F..%2Fb/'));
  assert.equal(L.parseRealm({ NameSpaceType: 'Federated', AuthURL: 'https://adfs.acme.com/adfs/ls/?x=1' })[0].value, 'adfs.acme.com');
  assert.deepEqual([L.parseRealm({ NameSpaceType: 'Unknown' }), L.parseRealm({}).length], [[], 0]);
  const v = K.parseVt({ data: { attributes: { last_analysis_stats: { malicious: 2, suspicious: 0, harmless: 60, undetected: 30 } } } }, { data: [{ id: 'a.acme.com' }, { id: 'x.test' }] }, 'acme.com', 'domain');
  assert.deepEqual(v.map(f => f.value), ['2 of 92 security vendors flag this', 'a.acme.com']);
  assert.deepEqual(K.parseVt(null, null, 'acme.com', 'domain'), []);
  for (const s of RELAYED) assert.match(s.host, /relay/);
});

test('relay: fixed destinations only, same site only, and no key or detail leaks', async () => {
  const real = globalThis.fetch, seen = [];
  let answer = () => new Response('{"ok":1}');
  globalThis.fetch = async (url, init) => { seen.push([String(url), init]); return answer(); };
  const env = { LIMIT: { limit: async () => ({ success: true }) } };
  const call = async (body, { origin = 'https://osint.bosatek.com', method = 'POST', e = env, length } = {}) => {
    const text = typeof body === 'string' ? body : JSON.stringify(body);
    return relay.fetch(new Request('https://osint.bosatek.com/relay', { method, headers: { ...(origin && { origin }), 'content-length': String(length ?? text.length) }, body: method === 'POST' ? text : undefined }), e);
  };
  try {
    const good = { source: 'urlscan', domain: 'acme.com' }, key = 'a'.repeat(64);
    assert.equal((await call(good)).status, 200);
    assert.equal(seen[0][0], 'https://urlscan.io/api/v1/search/?size=100&q=page.apexDomain%3Aacme.com');
    assert.equal(seen[0][1].redirect, 'manual');
    seen.length = 0;
    for (const [body, opts, status] of [[good, { method: 'GET' }, 405], [good, { origin: 'https://evil.test' }, 403], [good, { origin: null }, 403], [good, { length: 5000 }, 413], ['nope', {}, 400], ['null', {}, 400],
      [{ source: 'constructor', domain: 'acme.com' }, {}, 400], [{ source: '__proto__', domain: 'acme.com' }, {}, 400], [{ source: 'https://evil.test', domain: 'acme.com' }, {}, 400],
      ...['127.0.0.1', 'localhost', 'acme.com/../x', 'acme.com?x', 'a b.com', 'acme.com@evil.test', 'acme.com OR domain:x.com', '', ['acme.com']].map(domain => [{ source: 'virustotal-domain', domain, key }, {}, 400]),
      [{ source: 'virustotal-domain', domain: 'acme.com', key: 'x\r\nhost: y' }, {}, 401], [good, { e: { LIMIT: { limit: async () => ({ success: false }) } } }, 429]]) assert.equal((await call(body, opts)).status, status, JSON.stringify([body, opts]));
    assert.equal(seen.length, 0, 'nothing was fetched for a refused request');
    await call({ source: 'virustotal-domain', domain: 'acme.com', key });
    assert.equal(seen[0][1].headers['x-apikey'], key);
    assert.ok(!seen[0][0].includes(key));
    await call({ ...good, key });
    assert.equal(seen[1][1].headers['x-apikey'], undefined);
    for (const [make, status] of [[() => new Response('<html>', { status: 200 }), 502], [() => new Response('secret', { status: 500 }), 502], [() => new Response(null, { status: 302, headers: { location: 'http://10.0.0.1' } }), 502], [() => new Response('{}', { status: 429 }), 429], [() => { throw new Error('acme.com failed'); }, 502]]) {
      answer = make;
      const res = await call(good), text = await res.text();
      assert.equal(res.status, status); assert.ok(!/secret|acme|html>/.test(text), text);
    }
    assert.ok(!/console\.|waitUntil|\.put\(/.test(read('worker/relay.js')), 'relay must not log or store');
  } finally { globalThis.fetch = real; }
});

test('CDN: ports there are ignored and the hosts are labelled', async () => {
  const real = globalThis.fetch;
  const seenPorts = { ports: [22, 3389], tags: [], vulns: [], hostnames: [], cpes: [] };
  globalThis.fetch = async url => new Response(JSON.stringify(String(url).includes('internetdb') ? seenPorts : { data: { asns: [{ asn: 1, holder: /192\.0\.2\.1$/.test(url) ? 'CLOUDFLARENET - Cloudflare, Inc.' : 'AMAZON-02 - Amazon.com, Inc.' }], resource: 'x' } }));
  try {
    const out = await exposure(new Map([['192.0.2.1', ['www.acme.com']], ['192.0.2.2', ['cdn.acme.com']], ['192.0.2.3', ['vpn.acme.com']]]), undefined, () => {}, new Map([['192.0.2.2', 'Amazon CloudFront']]));
    assert.deepEqual(out.filter(f => f.group === 'Exposed services').map(f => f.value), ['192.0.2.3 port 22', '192.0.2.3 port 3389']);
    assert.deepEqual(out.filter(f => f.annotate).map(f => [f.value, f.behind, f.issues.length]), [['www.acme.com', 'Cloudflare', 0], ['cdn.acme.com', 'Amazon CloudFront', 0], ['vpn.acme.com', undefined, 1]]);
  } finally { globalThis.fetch = real; }
});

test('partial and failed sources are named, dated and never treated as proof something is gone', () => {
  const at = '2026-12-30T21:04:09.000Z';
  const one = run({ sources: [{ name: 'Certificate logs', host: 'crt.sh', text: '3 found, from a backup, may be incomplete', at, incomplete: true }] });
  assert.match(defaultSummary([one], 'today'), /Results from Certificate logs are missing or partial/);
  const md = toMarkdown(report([one]));
  assert.ok(md.includes('Answered 2026-12-30 21:04 UTC') && md.includes('| Finding | Detail | Source |'), md);
  const old = readOldReport(JSON.stringify({ generated: at, targets: [{ target: 'acme.com', type: 'domain', sources: [{ name: 'Certificate logs', text: '4 found' }], findings: [{ group: 'Subdomains', value: 'was.acme.com', sources: ['Certificate logs'] }] }] }));
  assert.deepEqual(changes(old.targets[0], one).gone, []);
});

test('link check: sold domains and abandoned tools', () => {
  assert.ok(sold('https://tool.test/', 'https://www.hugedomains.com/domain_profile.cfm?d=tool', ''));
  assert.ok(sold('https://tool.test/', 'https://tool.test/', '<title>tool.test is a domain for sale</title>'));
  assert.ok(!sold('https://tool.test/', 'https://tool.test/', '<title>Find domains for sale near you</title><p>buy this domain</p>'));
  assert.ok(!sold('https://sedo.com/search', 'https://sedo.com/search', ''));
  assert.ok(sold('https://tool.test/', 'https://tool.test/', '<script>window.location.href="/lander"</script>'));
  assert.ok(!sold('https://tool.test/', 'https://tool.test/', '<a href="https://sedoparking.com/">how parking scams work</a>'));
  assert.ok(movedAway('https://old.test/a', 'https://new.example/') && !movedAway('https://tool.test/', 'https://www.tool.test/x') && !movedAway('https://tool.test/', undefined));
  const lost = final => lostSearch('https://t.test/s/find?q=Ada%20Lovelace', final, 'Ada Lovelace');
  assert.ok(lost('https://t.test/') && lost('https://t.test/auth/login'));
  assert.ok(!lost('https://t.test/login?next=%2Fs%3Fq%3DAda%2520Lovelace')); // encoded twice
  assert.ok(!lost('https://t.test/s/find?q=Ada+Lovelace&x=100%'));
  assert.ok(!lost('https://t.test/profile/ada')); // a smart redirect to the result
  assert.ok(!lostSearch('https://t.test/s/#/q=Ada', 'https://t.test/s/', 'Ada'));
  assert.equal(repoOf('https://github.com/a/b.c/'), 'a/b.c');
  assert.equal(repoOf('https://github.com/a/b/wiki'), undefined);
  const now = Date.parse('2026-12-30');
  assert.equal(staleNote({ archived: true, pushed_at: '2026-12-01' }, now), 'Archived by its author');
  assert.equal(staleNote({ pushed_at: '2019-05-01T00:00:00Z' }, now), 'Code unchanged since 2019');
  assert.equal(staleNote({ pushed_at: '2025-05-01T00:00:00Z' }, now), undefined);
});


// Fails a month early, so the weekly run emails a reminder to renew the date.
test('security.txt has a contact and has not expired', () => {
  const txt = readFileSync(new URL('../.well-known/security.txt', import.meta.url), 'utf8');
  assert.match(txt, /^Contact: mailto:\S+@\S+$/m);
  assert.ok(Date.parse(txt.match(/^Expires: (.+)$/m)[1]) - Date.now() > 30 * 864e5, 'Renew Expires in .well-known/security.txt');
});

test('phone numbers: read, described and checked against reports, with made-up data', () => {
  for (const typed of ['(212) 555-0142', '+1 212.555.0142', '12125550142']) assert.deepEqual(phoneOf(typed), { value: '212-555-0142', nanp: '2125550142' }, typed);
  assert.deepEqual(phoneOf('+44 20 7946 0958'), { value: '+442079460958', nanp: null });
  for (const not of ['8.8.8.8', '2026-12-31', '112-555-0142', 'acme.com', '555']) assert.equal(phoneOf(not), null, not);
  assert.equal(L.detect('212-555-0142'), 'phone');
  assert.equal(L.parse('12', 'phone').error.includes('complete phone number'), true);
  assert.deepEqual(phoneFacts(phoneOf('900-555-0142'))[0].issues, ['phone-premium']);
  assert.deepEqual(phoneFacts(phoneOf('876-200-1234'))[0].issues, ['phone-onering']);
  assert.equal(phoneFacts(phoneOf('+44 20 7946 0958'))[0].value, 'United Kingdom');

  const block = (x, name, type) => `<prefixdata><x>${x}</x><rc>Ames</rc><region>IA</region><company-name>${name}</company-name><company-type>${type}</company-type></prefixdata>`;
  const xml = block('A', 'AT&amp;T MOBILITY', 'W') + block('4', 'TWILIO INTERNATIONAL', 'C');
  assert.deepEqual(parsePrefix(xml, '2125554142').map(f => f.value), ['Internet phone (VoIP)', 'TWILIO INTERNATIONAL', 'Ames, IA']);
  assert.deepEqual(parsePrefix(xml, '2125550142').map(f => f.value).slice(0, 2), ['Mobile', 'AT&T MOBILITY']);
  assert.deepEqual(parsePrefix('<root></root>', '2125550142')[0].issues, ['phone-unassigned']);

  assert.deepEqual(parseFcc([])[0].issues, []);
  const fcc = parseFcc([{ ticket_created: '2026-02-01T00:00:00', type_of_call_or_messge: 'Prerecorded Voice' }, { ticket_created: '2025-01-05T00:00:00' }])[0];
  assert.deepEqual([fcc.value, fcc.note], ['2 FCC complaints', '2025-01-05 to 2026-02-01; Prerecorded Voice (1)']);

  const numbers = new Map();
  const csv = 'Company_Phone_Number,Created_Date,Violation_Date,Consumer_City,Consumer_State,Consumer_Area_Code,Subject,Recorded_Message_Or_Robocall\r\n2125550142,2026-12-01 00:00:00,x,"Town, The",IA,515,"Debt, ""relief""",Y\r\n2125550142,2026-12-02 00:00:00,x,y,IA,515,Other,N\r\n,2026-12-02 00:00:00,x,y,IA,515,Other,N\r\n';
  assert.equal(addDay(csv, numbers), 2);
  assert.deepEqual(numbers.get('2125550142'), [2, 1, '2026-12-02', 'Debt, "relief"']);
  assert.throws(() => addDay('<html>', numbers), /changed shape/);
  assert.equal(parseDnc(numbers.get('2125550142'), { from: 'a', to: 'b' })[0].value, '2 FTC reports');
  assert.deepEqual(parseDnc(undefined, { from: 'a', to: 'b' })[0].issues, []);
});

test('people: company matches come first and namesakes stay separate', () => {
  const one = (id, org) => ({ 'orcid-id': id, 'given-names': 'Sam', 'family-names': 'Doe', 'institution-name': [org] });
  const rows = parseOrcid({ 'expanded-result': [one('0000-0000-0000-0001', 'Other College'), one('0000-0000-0000-0002', 'Acme Labs'), one('not-an-id', 'Acme')] }, 'Acme');
  assert.deepEqual(rows.map(r => r.key), ['https://orcid.org/0000-0000-0000-0002', 'https://orcid.org/0000-0000-0000-0001']);
  assert.match(rows[0].note, /^Mentions Acme\./);
});

test('relay: a phone lookup takes six digits and nothing else', async () => {
  const real = globalThis.fetch, seen = [];
  globalThis.fetch = async url => (seen.push(String(url)), new Response('<root></root>'));
  const env = { LIMIT: { limit: async () => ({ success: true }) } };
  const ask = domain => { const body = JSON.stringify({ source: 'prefix', domain }); return relay.fetch(new Request('https://osint.bosatek.com/relay', { method: 'POST', headers: { origin: 'https://osint.bosatek.com', 'content-length': String(body.length) }, body }), env); };
  try {
    assert.deepEqual(await (await ask('212555')).json(), { xml: '<root></root>' });
    for (const bad of ['2125550', '112555', '21255a', 'acme.com', '212555&x=1']) assert.equal((await ask(bad)).status, 400, bad);
    assert.deepEqual(seen, ['https://localcallingguide.com/xmlprefix.php?npa=212&nxx=555']);
  } finally { globalThis.fetch = real; }
});

test('link check: has a sample for every type, so every prefilled link can be tried', () => {
  for (const l of LINKS) assert.ok(L.fill(l.url, { q: SAMPLE[l.types[0]], c: 'x', n: SAMPLE[l.types[0]] }), l.name);
});

test('keyed services: parsers keep what matters and never a phone owner', () => {
  const h = K.parseHunter({ meta: { results: 40 }, data: { emails: [{ value: 'jane@acme.com', first_name: 'Jane', last_name: 'Doe', position: 'CFO', phone_number: null, confidence: 90 }, { value: '<img>' }] } });
  assert.deepEqual([h.length, h[0].note, h[0].person, h.partial], [1, 'Jane Doe, CFO, 90% confidence', 'Jane Doe', 'showing 1 of 40']);
  const p = K.parseIpqs({ success: true, name: 'Owner Name', fraud_score: 90, line_type: 'VOIP', carrier: 'X', active: false }, 'phone');
  assert.ok(!JSON.stringify(p).includes('Owner'));
  assert.deepEqual(p[0].issues, ['fraud-score']);
  assert.throws(() => K.parseIpqs({ success: false }, 'ip'), /refused/);
  assert.deepEqual(K.parseAbuse({ data: { ipAddress: '1.1.1.1', abuseConfidenceScore: 80, totalReports: 2 } })[0].issues, ['ip-abuse']);
  assert.equal(K.parseGreynoise(null)[0].value, 'Not seen scanning the internet');
  assert.deepEqual(K.parseOtx({ pulse_info: { count: 0 } })[0].value, 'No threat reports name this');
  assert.deepEqual(K.parseShodan({}), []);
  for (const s of K.SERVICES) assert.ok(!s.format.test('a/../b?c=1&d=2'), s.id);
});

test('relay: keyed services check the value and the key before fetching', async () => {
  const real = globalThis.fetch, seen = [];
  globalThis.fetch = async (url, init) => { seen.push([String(url), init.headers]); return new Response('{}'); };
  const call = async (source, domain, key) => {
    const body = JSON.stringify({ source, domain, key });
    return (await relay.fetch(new Request('https://osint.bosatek.com/relay', { method: 'POST', headers: { origin: 'https://osint.bosatek.com', 'content-length': String(body.length) }, body }), { LIMIT: { limit: async () => ({ success: true }) } })).status;
  };
  const key = 'Ab1_-'.repeat(8);
  try {
    for (const [source, value, k, status] of [['hunter-domain', 'acme.com&limit=100', key, 400], ['hunter-account', 'x', key, 400], ['abuseipdb', 'acme.com', key, 400], ['greynoise', '8.8.8.8/32', key, 400], ['ipqs-phone', '+15155550123', key, 400],
      ['ipqs-email', 'a@b.com/../x', key, 400], ['ipqs-account', '', 'aaaa/../../aaaaaaaaaaaa', 401], ['hunter-domain', 'acme.com', undefined, 401]]) assert.equal(await call(source, value, k), status, source);
    assert.equal(seen.length, 0);
    await call('hunter-domain', 'acme.com', key);
    await call('abuseipdb', '1.1.1.1', key);
    await call('ipqs-phone', '2025550123', key);
    assert.deepEqual([seen[0][0], seen[0][1]['x-api-key'], seen[1][1].key], ['https://api.hunter.io/v2/domain-search?domain=acme.com&limit=10', key, key]);
    assert.equal(seen[2][0], `https://www.ipqualityscore.com/api/json/phone/${key}/12025550123`);
  } finally { globalThis.fetch = real; }
});

test('bulk list: domains and public IPs only, deduplicated and capped', () => {
  const r = L.bulkTargets('acme.com, https://www.acme.com/x\n8.8.8.8 10.0.0.1 jane@acme.com <img>');
  assert.deepEqual(r.targets.map(t => t.subject.value), ['acme.com', '8.8.8.8']);
  assert.deepEqual([r.skipped.length, r.dropped], [3, 0]);
  const many = L.bulkTargets(Array.from({ length: 30 }, (_, i) => `a${i}.com`).join('\n'));
  assert.deepEqual([many.targets.length, many.dropped], [25, 5]);
});

test('web page report escapes what strangers put in it, and long lists stay readable', () => {
  const html = toHtml([['h1', 'x'], ['ul', ['<script>alert(1)</script>']], ['table', ['a'], [['"><img src=x>']]]]);
  assert.ok(!/<script|<img/.test(html) && html.includes("default-src 'none'"));
  const runs = Array.from({ length: 6 }, (_, i) => ({ subject: { value: `a${i}.com`, type: 'domain' }, findings: [], sources: [] }));
  const blocks = buildReport({ runs, client: '', author: '', summary: '', steps: '', pins: [], notes: '', date: 'x' });
  assert.equal(blocks[0][1], 'Open-source intelligence report: 6 targets');
  assert.equal(blocks.find(b => b[1]?.[0] === 'Target')[2].length, 6);
});

test('username checks: report only what a site confirms', async () => {
  const real = globalThis.fetch, sources = SOURCES.filter(s => s.types.includes('username'));
  const run = (s, value = 'nobody') => s.run({ value, signal: new AbortController().signal });
  const answer = (body, status = 200) => { globalThis.fetch = async () => new Response(JSON.stringify(body), { status }); };
  try {
    assert.equal(sources.length, 27);
    for (const status of [404, 400]) { answer({}, status); for (const s of sources.filter(s => s.id !== 'github')) assert.deepEqual(await run(s), [], `${s.id} ${status}`); }
    const by = id => sources.find(s => s.id === id);
    answer({ query: { users: [{ name: 'Nobody', missing: '' }] } }); assert.deepEqual(await run(by('wikipedia')), []);
    answer({ data: [{ names: { international: 'somebodyelse' } }] }); assert.deepEqual(await run(by('speedrun')), []);
    answer({ data: [{ names: { international: 'Nobody' } }] }); assert.equal((await run(by('speedrun'))).length, 1);
  } finally { globalThis.fetch = real; }
  for (const bad of ['.', '..']) assert.ok(L.parse(bad, 'username').error, bad);
});

test('email headers: path, spoofing checks, and junk that can’t freeze the page', () => {
  const r = readHeaders(SAMPLE_HEADERS);
  assert.deepEqual([r.origin, r.replyTo.domain, r.auth.dmarc, r.hops.length, r.hops[1].delay], ['203.0.113.66', 'yourcompany-login.example', 'fail', 2, 2]);
  assert.deepEqual(r.warnings.map(w => w.level), ['High', 'Medium', 'Note']);
  assert.ok(!headerRequest(r).includes('you@') && !headerRequest(r).includes('inbox.yourcompany.example')); // the recipient stays here
  assert.match(readHeaders('From: "ceo@acme.com" <x@evil.test>\nSubject: =?utf-8?B?SGVsbG8=?=').warnings.map(w => w.text).join(), /real address is at evil\.test/);
  assert.equal(readHeaders('From: a@b.test\nSubject: =?utf-8?B?SGVsbG8=?=').subject, 'Hello');
  assert.ok(readHeaders('just some text').error);
  const start = Date.now();
  readHeaders(`From: ${'a'.repeat(190000)}`);
  assert.ok(Date.now() - start < 1000);
  assert.deepEqual(readHeaderReply('{"verdict":"trust me","reasons":"x","next":["a"]}'), { verdict: 'suspicious', reasons: [], next: ['a'] });
});

test('photo details: reads the camera and the location, and survives damaged files', () => {
  const bytes = new Uint8Array(readFileSync(new URL('../data/challenge.jpg', import.meta.url)));
  const photo = readPhoto(bytes);
  assert.deepEqual([photo.kind, photo.gps], ['JPEG', { lat: 48.8584, lon: 2.2945 }]);
  assert.ok(photo.rows.some(([k, v]) => k === 'Camera model' && v === 'Lookout 9'));
  assert.ok(readPhoto(new TextEncoder().encode('not a photo')).error);
  for (let cut = 2; cut < 600; cut += 7) assert.doesNotThrow(() => readPhoto(bytes.subarray(0, cut)));
});

test('connection map: joins names to addresses and networks, and leaves out what you set aside', () => {
  const findings = [
    { group: 'Subdomains', value: 'a.acme.com', ips: ['203.0.113.5'], issues: ['nonprod'] },
    { group: 'Subdomains', value: 'gone.acme.com', aside: true }, { group: 'Subdomains', value: 'other.test', scope: 'out' },
    { group: 'Network', value: 'Example Net', nets: ['203.0.113.5'] },
  ];
  const map = mapData({ value: 'acme.com' }, findings);
  assert.deepEqual(map.nodes.map(n => n.label), ['acme.com', 'a.acme.com', '203.0.113.5', 'Example Net']);
  assert.deepEqual(map.edges.map(e => e.slice(0, 2)), [[0, 1], [1, 2], [2, 3]]);
  const many = mapData({ value: 'acme.com' }, Array.from({ length: 100 }, (_, i) => ({ group: 'Subdomains', value: `h${i}.acme.com` })));
  assert.ok(many.nodes.length < 30 && many.nodes.at(-1).label === '76 more not shown');
});

test('challenges: every puzzle can be solved, and the page has what the tools need', () => {
  for (const p of PUZZLES) assert.ok(right(p, p.answers[0].toUpperCase() + ' '), p.id);
  assert.ok(!right(PUZZLES[0], 'yourcompany.example'));
  const page = read('index.html');
  for (const id of ['open-headers', 'open-photo', 'open-challenge', 'run-map', 'headers-in', 'headers-out', 'headers-go', 'headers-clear', 'photo-file', 'photo-out', 'map-out', 'map-note', 'map-save', 'challenge-list', 'challenge-score', 'challenge-reset']) assert.ok(page.includes(`id="${id}"`), id);
});
