import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import * as L from '../js/lib.js';
import { LINKS } from '../js/links.js';
import { SOURCES } from '../js/sources.js';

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
  assert.equal(out[0].note, 'Last certificate expired 2020-01-01');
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
  const used = new Set([...(read('js/sources.js') + read('js/ai.js')).matchAll(/(?:get\(`|=> `|'|WD = '|`)(https:\/\/[a-z0-9.-]+)(?=[/'`])/g)].map(m => m[1]));
  const pages = new Set(['https://github.com', 'https://haveibeenpwned.com', 'https://nvd.nist.gov', 'https://gitlab.com', 'https://www.npmjs.com', 'https://dev.to', 'https://news.ycombinator.com', 'https://bsky.app', 'https://keybase.io']);
  for (const host of used) assert.ok(allowed.has(host) || pages.has(host), `${host} is missing from connect-src`);
  for (const host of allowed) assert.ok(host === "'self'" || used.has(host), `${host} is allowed but unused`);
  for (const s of SOURCES) if (s.host.includes('.')) assert.ok(allowed.has('https://' + s.host), s.host);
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
