import { AI_LIMIT, BULK_MAX, TYPES, aiRequest, applyFormat, bulkTargets, caseMarkdown, detect, emailFormat, fill, makeRedactor, parse, readAiReply, ungrounded } from './lib.js?v=71d9d97a17';
import { $, button, copy, download, fileName, h, link, plural } from './dom.js?v=71d9d97a17';
import { RELAYED, SOURCES } from './sources.js?v=71d9d97a17';
import { changes, readOldReport } from './compare.js?v=71d9d97a17';
import { detail } from './report.js?v=71d9d97a17';
import { parseScope, scopeOf, scopeOfSubject } from './scope.js?v=71d9d97a17';
import { DEEP } from './deep.js?v=71d9d97a17';
import { observations } from './issues.js?v=71d9d97a17';
import { openWriteup } from './writeup.js?v=71d9d97a17';
import { LINKS } from './links.js?v=71d9d97a17';
import { checkKey, key, review } from './ai.js?v=71d9d97a17';
import { KEYED } from './services.js?v=71d9d97a17';
import { nameOfService, savedKeys, setupKeys } from './keys.js?v=71d9d97a17';
import { chart } from './chart.js?v=71d9d97a17';
import { setupMobile } from './mobile.js?v=71d9d97a17';
import { setupTools } from './tools.js?v=71d9d97a17';

/** First press asks, second press does it. */
function confirmFirst(btn, question, action) {
  const label = btn.textContent;
  let armed = 0;
  btn.onclick = () => {
    if (armed) { clearTimeout(armed); armed = 0; btn.textContent = label; return action(); }
    btn.textContent = question;
    armed = setTimeout(() => { armed = 0; btn.textContent = label; }, 4000);
  };
}
const store = {
  read(name, fallback) { try { return JSON.parse(localStorage.getItem(name)) ?? fallback; } catch { return fallback; } },
  write(name, value) { try { localStorage.setItem(name, JSON.stringify(value)); return true; } catch { return false; } },
};

// --- Search box ---------------------------------------------------------------------------

const q = $('q');
let chosen = null; // set when the visitor overrides the guess
const LABELS = { company: 'Company', domain: 'Domain', email: 'Email', username: 'Username', ip: 'IP address', person: 'Person', phone: 'Phone' };
$('types').append(...TYPES.map(t => h('label', {}, h('input', { type: 'radio', name: 'type', value: t, onchange: () => { chosen = t; } }), LABELS[t])));
const showType = t => { for (const r of document.querySelectorAll('#types input')) r.checked = r.value === t; };

q.oninput = () => { chosen = null; showType(detect(q.value)); $('problem').textContent = ''; };
$('quiet').checked = store.read('links-only', false) === true;
$('quiet').onchange = e => store.write('links-only', e.target.checked);
$('more').checked = store.read('more-sources', false) === true;
$('more').onchange = e => store.write('more-sources', e.target.checked);
function keysChanged() {
  $('keys-count').textContent = savedKeys() || '';
  drawAi();
  if (run) drawHint(run);
}
const openKeys = setupKeys(() => keysChanged());
$('open-keys').onclick = openKeys;
function drawHint(me) {
  const unused = me.quiet ? [] : KEYED.filter(s => s.types.includes(me.subject.type) && !s.needs.get());
  $('key-hint').hidden = !unused.length;
  $('key-hint').replaceChildren(...(unused.length ? [`A key adds more here: ${unused.map(s => nameOfService(s.id)).join(', ')}. `, button('Add keys', openKeys)] : []));
}
$('search').onsubmit = e => { e.preventDefault(); lookUp(q.value, chosen ?? undefined); };
for (const b of document.querySelectorAll('.examples button')) b.onclick = () => lookUp(b.textContent);
addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !document.querySelector('dialog[open]')) { e.preventDefault(); scrollTo({ top: 0 }); q.focus(); q.select(); }
});

function goHome() {
  run = null;
  q.value = ''; chosen = null; showType(null);
  $('results').hidden = true;
  document.body.classList.remove('searched');
  chart('BosaTek');
}
$('home').onclick = e => { e.preventDefault(); goHome(); scrollTo({ top: 0 }); q.focus(); };
addEventListener('popstate', goHome);

// --- One lookup ---------------------------------------------------------------------------

const ORDER = ['Company', 'Related companies', 'SEC filings', 'Legal entities', 'Registration', 'Mail', 'Services in use', 'Known breaches', 'Possible vulnerabilities', 'Exposed services', 'Addresses', 'Subdomains',
  'Scam reports', 'Phone number', 'People with this name', 'Work contacts', 'Lookalike domains', 'Reputation', 'Past page scans', 'Network', 'Location', 'Open ports', 'Software', 'Tags', 'Hostnames', 'Accounts with this name', 'GitHub organizations', 'Other matches for this name'];
const runs = new Map(); // every lookup from this tab, kept in memory so you can go back and report on several at once
let run = null;
let scope = parseScope();

function lookUp(input, type, extra = {}) {
  const subject = parse(input, type);
  q.value = input;
  $('problem').textContent = subject.error ?? '';
  if (subject.error) { q.focus(); return; }
  chosen = type ?? null;
  const me = begin(subject, input, { qid: extra.qid, quiet: $('quiet').checked, sources: [...SOURCES, ...($('more').checked ? RELAYED : []), ...KEYED.filter(s => s.needs.get())] });
  show(me);
  if (extra.deep && !me.quiet) runDeep(me);
}

/** Starts a lookup without putting it on screen. */
function begin(subject, input, { qid, quiet, sources }) {
  const id = `${subject.type} ${subject.value} ${subject.company ?? ''}`;
  runs.get(id)?.stop.abort();
  const me = { subject, input, stop: new AbortController(), findings: new Map(), state: {}, status: new Map(), waits: {}, expanded: new Set(), mixed: {}, dismissed: new Set(), qid, quiet, n: 0 };
  runs.set(id, me);
  for (const s of quiet ? [] : sources.filter(s => s.types.includes(subject.type))) me.waits[s.id] = Promise.resolve(me.waits[s.after]).then(() => ask(me, s));
  return me;
}

/** Puts a lookup on screen, new or from earlier in this tab. */
function show(me) {
  run = me;
  q.value = me.input;
  showType(me.subject.type);
  // The search never goes in the address bar or page title, so it stays out of browser history and server logs.
  if (!document.body.classList.contains('searched')) history.pushState({}, '');
  document.body.classList.add('searched');
  chart(me.subject.value.toLowerCase());
  $('results').hidden = false;
  $('subject').textContent = nameOf(me);
  $('findings').replaceChildren(h('section', { id: 'stands' }));
  drawLinks(me.subject);
  drawHint(me);
  if (['domain', 'company', 'email'].includes(me.subject.type)) $('findings').append(formatFinder());
  if (me.subject.type === 'username') $('findings').append(tookieCard(me.subject.value));
  redrawAll();
  drawReview(me);
  drawProgress(me);
  scrollTo({ top: 0 });
  $('results').focus({ preventScroll: true });
}
const nameOf = me => (me.subject.company ? `${me.subject.value}, ${me.subject.company}` : me.subject.value);

function runDeep(me) {
  me.deep = true;
  const basics = Promise.all(Object.values(me.waits));
  for (const s of DEEP) me.waits[s.id] = (s.id === 'deep-settings' ? Promise.resolve() : basics.then(() => me.waits[s.after])).then(() => ask(me, s));
  if (me === run) drawProgress(me);
}

async function ask(me, source) {
  if (me.stop.signal.aborted) return;
  const status = (text, className) => { me.status.set(source.id, { source, text, className, at: new Date().toISOString() }); if (me === run) drawProgress(me); };
  status('asking', 'asking');
  try {
    const hosts = [...new Set([me.subject.value, ...inGroup(me, 'Subdomains').filter(f => !f.aside).map(f => f.value)])];
    const found = await source.run({ ...me.subject, qid: me.qid, state: me.state, signal: me.stop.signal, hosts, tell: text => status(text, 'asking') });
    if (me.stop.signal.aborted) return;
    const groups = new Set(found.map(f => (add(me, f, source), f.group)));
    judge(me);
    if (me === run) for (const g of groups) drawGroup(me, g);
    const kept = found.filter(f => !f.annotate).length;
    const answer = source.checksOnly ? `${plural(kept, 'name')} checked` : kept ? `${kept.toLocaleString('en-US')} found` : 'nothing';
    status(found.partial ? `${answer}, ${found.partial}` : answer, found.partial ? 'partial' : '');
  } catch (e) {
    if (me.stop.signal.aborted) return;
    status(e instanceof TypeError ? 'Sent back something unexpected' : e.message, 'failed');
  }
}

function add(me, f, source) {
  const id = `${f.group}\n${f.value}${f.key ? `\n${f.key}` : ''}`.toLowerCase(); // `key` keeps namesakes apart
  const known = me.findings.get(id);
  if (f.annotate) { if (known) { known.behind = f.behind; known.issues = [...new Set([...known.issues, ...f.issues])]; } return; }
  if (!known) { me.findings.set(id, { ...f, issues: f.issues ?? [], id: `f${++me.n}`, sources: [source.name] }); return; }
  known.note ||= f.note; known.href ??= f.href; known.kind ??= f.kind;
  // Certificate logs can lag, so a host that answers DNS doesn't keep an "expired" note.
  if (source.checksOnly) { if (f.ips?.length && !f.dead) known.note = ''; Object.assign(known, { live: f.live, dead: f.dead, ips: f.ips, cname: f.cname, issues: f.issues }); return; }
  if (!known.sources.includes(source.name)) known.sources.push(source.name);
  known.issues = [...new Set([...known.issues, ...(f.issues ?? [])])];
}
const inGroup = (me, group) => [...me.findings.values()].filter(f => f.group === group);

function drawProgress(me) {
  const all = [...me.status.values()];
  const waiting = all.filter(s => s.className === 'asking').length, failed = all.filter(s => s.className === 'failed').length;
  const total = Object.keys(me.waits).length;
  $('progress').textContent = me.quiet ? 'Links only. Nothing was sent anywhere.'
    : !total ? 'No automatic lookups for this. Work down the steps yourself.'
      : all.length < total || waiting ? `${all.length - waiting} of ${total} sources answered` : failed ? `Done, but ${plural(failed, 'source')} didn’t work` : 'Done';
  const settled = all.length === total && !waiting;
  $('ledger').hidden = !all.length;
  $('ledger').replaceChildren(...all.map(s => h('li', { className: s.className, title: s.source.host }, s.source.name, h('span', {}, s.text),
    s.className === 'failed' && button('Retry', () => ask(me, s.source), 'link', `Retry ${s.source.name}`))));

  const site = me.subject.type === 'company' && inGroup(me, 'Company').find(f => f.kind === 'domain')?.value;
  $('run-deep').hidden = me.quiet || !(site || (me.subject.type === 'domain' && !me.deep));
  $('run-deep').textContent = site ? `Deep check ${site}` : 'Run deep check';
  $('run-deep').onclick = () => (site ? lookUp(site, 'domain', { deep: true }) : runDeep(me));
  $('run-ai').hidden = $('run-writeup').hidden = $('run-map').hidden = !me.findings.size;
  const others = [...runs.values()].filter(r => r !== me && r.findings.size);
  $('session').replaceChildren(...(others.length ? ['Earlier in this tab: ', ...others.map(r => button(nameOf(r), () => show(r)))] : []));

  document.querySelector('.empty')?.remove();
  if (settled && !me.findings.size && total) $('findings').prepend(h('p', { className: 'empty' }, failed ? 'Nothing came back yet. Retry the sources above, or use the tools listed here.' : 'These sources have nothing on this. Check the spelling, or try it as a different type.'));
  drawScope(me);
  drawChanges(me, settled);
  drawStands(me, settled);
}

/** The plain-language answer, first on the page: what matters, why, and what to do about it. */
function drawStands(me, settled) {
  const seen = observations(me.findings.values(), me.dismissed), box = $('stands');
  if (!box) return;
  const shields = inGroup(me, 'Network').filter(f => f.shared && f.hosts?.length);
  box.hidden = !seen.length && !shields.length && !(settled && me.subject.type === 'domain' && me.findings.size);
  if (box.hidden) return;
  const focused = document.activeElement?.closest?.('#stands details')?.dataset.id;
  box.replaceChildren(...[h('h3', {}, 'What stands out'),
    h('p', {}, seen.length ? 'From public records only. Nothing here has been tested, so confirm it before you act.' : 'Nothing stands out in the basic lookup.', settled && me.subject.type === 'domain' && !me.deep && !me.quiet && ' Run a deep check to look at live hosts, open services and lookalike domains.'),
    ...shields.map(f => h('p', { className: 'notice' }, h('b', {}, `${plural(f.hosts.length, 'host')} behind ${f.value}. `), `The real ${f.hosts.length === 1 ? 'server is' : 'servers are'} hidden, so ports and software seen there belong to ${f.value} and were left out to avoid false positives.`)),
    ...seen.map(o => {
      const el = h('details', { open: me.expanded.has(o.id), ontoggle: e => me.expanded[e.target.open ? 'add' : 'delete'](o.id) },
        h('summary', {}, h('span', { className: `p ${o.p.toLowerCase()}` }, o.p), h('b', {}, o.title), o.evidence.length > 1 && h('small', {}, `${o.evidence.length} places`)),
        h('p', {}, o.why), h('ul', {}, o.evidence.slice(0, 8).map(f => h('li', {}, h('span', { className: 'host' }, f.value), ` ${detail(f)}`)), o.evidence.length > 8 && h('li', {}, `And ${o.evidence.length - 8} more below`)),
        o.check && h('p', {}, h('b', {}, 'To confirm: '), o.check), o.fix && h('p', {}, h('b', {}, 'Suggested fix: '), o.fix),
        button('Leave out', () => { me.dismissed.add(o.id); drawStands(me, settled); }, 'link', `Leave out: ${o.title}`));
      el.dataset.id = o.id;
      return el;
    }),
    me.dismissed.size && button(`Bring back ${me.dismissed.size} left out`, () => { me.dismissed.clear(); drawStands(me, settled); })].filter(Boolean));
  if (focused) [...box.querySelectorAll('details')].find(d => d.dataset.id === focused)?.querySelector('summary').focus();
}

// --- Findings -----------------------------------------------------------------------------

const SHOWN = 40;

function drawGroup(me, group) {
  const all = inGroup(me, group);
  const kept = all.filter(f => !f.aside), aside = all.filter(f => f.aside);
  if (group === 'Subdomains') kept.sort((a, b) => a.value.localeCompare(b.value));
  kept.sort((a, b) => (a.scope === 'out') - (b.scope === 'out') || !!b.ai - !!a.ai || !!b.issues.length - !!a.issues.length); // rows that matter stay above the "Show all" cut
  const rows = me.expanded.has(group) ? kept : kept.slice(0, SHOWN);
  // One shared source is named once in the heading; mixed sources are named on each row.
  const from = new Set(all.map(f => f.sources.join(', ')));
  me.mixed[group] = from.size > 1;
  const copyBtn = button('Copy list', () => copy(kept.map(f => f.value).join('\n'), copyBtn), 'link', `Copy ${group.toLowerCase()}`);
  const section = h('section', { className: 'group' },
    h('header', {}, h('h3', {}, group, ' ', h('span', {}, `${kept.length.toLocaleString('en-US')}${from.size === 1 ? ` from ${[...from][0]}` : ''}`)), group === 'Subdomains' && deadButton(me, kept), copyBtn),
    group === 'Subdomains' && liveCount(me, all) && h('p', {}, liveCount(me, all)),
    h('ul', {}, rows.map(f => row(me, f))),
    kept.length > rows.length && button(`Show all ${kept.length.toLocaleString('en-US')}`, () => { me.expanded.add(group); drawGroup(me, group); }, 'more'),
    aside.length && h('details', { open: me.expanded.has('aside ' + group), ontoggle: e => me.expanded[e.target.open ? 'add' : 'delete']('aside ' + group) }, h('summary', {}, `Set aside (${aside.length})`), h('ul', {}, aside.map(f => row(me, f)))));
  section.dataset.group = group;
  const box = $('findings');
  const old = [...box.children].find(el => el.dataset.group === group);
  if (old) { old.replaceWith(section); return; }
  const rank = ORDER.indexOf(group);
  box.insertBefore(section, [...box.children].find(el => el.classList.contains('last') || (el.dataset.group && ORDER.indexOf(el.dataset.group) > rank)) ?? null);
}

function row(me, f) {
  const pinned = isPinned(me, f);
  const name = f.href ? link(f.value, f.href) : f.value;
  const redraw = action => { const li = h('li', {}); el.replaceWith(li); const fresh = row(me, f); li.replaceWith(fresh); [...fresh.querySelectorAll('.actions button')].find(b => b.dataset.act === action)?.focus(); };
  const act = (id, text, fn) => { const b = button(text, fn, 'link', `${text}: ${f.value}`); b.dataset.act = id; return b; };
  const el = h('li', { className: `finding${pinned ? ' pinned' : ''}` },
    h('div', { className: f.kind === 'domain' || f.kind === 'ip' ? 'host' : '' }, name),
    h('div', { className: 'note' }, f.scope === 'out' && h('span', { className: 'outside' }, 'Out of scope. '), detail(f), me.mixed[f.group] && h('span', { className: 'from' }, `From ${f.sources.join(', ')}`)),
    h('div', { className: 'actions' },
      f.qid && act('use', 'Use this one', () => lookUp(me.subject.value, 'company', { qid: f.qid })),
      f.kind && f.value !== me.subject.value && act('look', 'Look up', () => lookUp(f.value, f.kind)),
      act('pin', pinned ? 'Unpin' : 'Pin', () => { togglePin(me, f); redraw('pin'); }),
      act('aside', f.aside ? 'Bring back' : 'Set aside', () => { f.aside = !f.aside; f.ai = null; drawGroup(me, f.group); drawProgress(me); })),
    f.ai && h('div', { className: 'pencil' }, `AI: ${f.ai.verdict === 'worth_a_look' ? 'worth a look' : 'probably not theirs'}. ${f.ai.reason} `,
      button('Dismiss note', () => { f.ai = null; redraw('pin'); }, 'link', `Dismiss AI note on ${f.value}`)));
  return el;
}

function deadButton(me, hosts) {
  const dead = hosts.filter(f => f.dead);
  return dead.length > 0 && button(`Set aside ${dead.length} that don’t hold up`, () => { for (const f of dead) f.aside = true; drawGroup(me, 'Subdomains'); drawProgress(me); });
}
function liveCount(me, hosts) {
  const checked = hosts.filter(f => f.live);
  return checked.length && `${checked.filter(f => f.ips?.length && !f.dead).length} of ${plural(checked.length, 'name')} are live.${me.state.wildcard ? ' This domain answers for any name, so each one was compared with a made-up name.' : ''}${me.state.unchecked > 0 ? ` ${me.state.unchecked} more weren’t checked.` : ''}`;
}

function formatFinder() {
  const out = h('p', { id: 'format-out', role: 'status' });
  const list = h('ul', { id: 'format-list' });
  const examples = h('textarea', { id: 'format-in', rows: 3, placeholder: 'Jane Doe, jdoe@example.com', spellcheck: false });
  const people = h('textarea', { id: 'format-name', rows: 4, maxLength: 8000, placeholder: 'Sam Rivera\nAlex Kim', spellcheck: false });
  let made = [];
  const copyBtn = button('Copy addresses', () => copy(made.map(m => m.address).join('\n'), copyBtn));
  const update = () => {
    const found = emailFormat(examples.value);
    made = !found?.format ? [] : people.value.split('\n').slice(0, 200).map(name => ({ name: name.trim(), address: applyFormat(found.format, name, found.domain) })).filter(m => m.address);
    out.textContent = !found ? '' : !found.format ? 'No common pattern fits those examples.' : `${found.hits} of ${plural(found.total, 'example')} fit ${found.format}@${found.domain}.${made.length ? ` ${plural(made.length, 'guess').replace('guesss', 'guesses')}, none confirmed:` : ''}`;
    list.replaceChildren(...made.map(m => h('li', {}, `${m.name}: ${m.address}`)));
    copyBtn.hidden = !made.length;
  };
  const fill = button('Fill from contacts found above', () => {
    const rows = inGroup(run, 'Work contacts').filter(f => !f.aside && f.person).map(f => `${f.person}, ${f.value}`);
    examples.value = rows.join('\n');
    update();
    if (!rows.length) out.textContent = 'No named contacts yet. Add a Hunter key, or paste a few yourself.';
  });
  examples.oninput = people.oninput = update;
  copyBtn.hidden = true;
  return h('section', { className: 'group last' }, h('header', {}, h('h3', {}, 'Email format finder')),
    h('p', {}, 'Paste a few names with their public addresses, one per line, then a list of names to build addresses for. This part never leaves your browser.'),
    h('div', { className: 'format' }, h('label', { htmlFor: 'format-in' }, 'Known addresses'), examples, fill, h('label', { htmlFor: 'format-name' }, 'Names to try, one per line'), people, out, list, copyBtn));
}

/** Commands to copy: Tookie is a program, so it runs on the visitor's own computer. `name` has passed parse(), so it is safe in a shell. */
function tookieCard(name) {
  const commands = ['git clone https://github.com/alfredredbird/tookie-osint.git', 'cd tookie-osint', 'python3 -m venv venv',
    'source venv/bin/activate   # Windows PowerShell: venv\\Scripts\\Activate.ps1', 'pip3 install -r requirements.txt', `python3 brib.py --user=${name}`].join('\n');
  const copyBtn = button('Copy commands', () => copy(commands, copyBtn));
  return h('section', { className: 'group last' }, h('header', {}, h('h3', {}, 'Check hundreds more with Tookie')),
    h('p', {}, 'Tookie is a free program by Alfredredbird that runs on your own computer. This site doesn’t run it or see its results. It needs Git and Python, and on Windows type python and pip. Read third-party code before you run it, and open each match to check it.'),
    h('pre', {}, commands), copyBtn);
}

// --- Prefilled links and the directory ------------------------------------------------------

function toolRow(t, url) {
  return h('li', { className: `tool${t.touches ? ' touches' : ''}` }, link(t.name, url), h('p', {}, t.about),
    h('div', { className: 'tags' }, t.touches && h('span', { className: 'touch' }, 'May contact the target'), t.cost !== 'free' && h('span', {}, t.cost === 'paid' ? 'Paid' : 'Free tier'), t.login && h('span', {}, 'Login'), t.install && h('span', {}, 'Install'), t.stale && h('span', { className: 'touch' }, t.stale)));
}
const linksFor = s => LINKS.filter(l => l.types.includes(s.type)).map(l => ({ ...l, href: fill(l.url, { q: s.value, c: s.company, n: s.nanp && s.value }) })).filter(l => l.href);

function drawLinks(subject) {
  const groups = new Map();
  for (const l of linksFor(subject)) groups.set(l.step, [...(groups.get(l.step) ?? []), l]);
  $('links').replaceChildren(...[...groups].flatMap(([step, items]) => [h('h4', {}, step), h('ul', {}, items.map(l => toolRow(l, l.href)))]));
}
$('hide-touch').onchange = e => $('links').classList.toggle('hide-touch', e.target.checked);

let tools = [], page = 1;
function drawDirectory() {
  const words = $('dir-q').value.toLowerCase().split(/\s+/).filter(Boolean), cat = $('dir-cat').value;
  const hits = tools.filter(t => (!cat || t.category === cat) && (!$('dir-passive').checked || !t.touches) && (!$('dir-free').checked || t.cost === 'free') && (!$('dir-open').checked || !t.login)
    && words.every(w => `${t.name} ${t.about} ${t.category} ${t.input}`.toLowerCase().includes(w)));
  $('dir-count').textContent = hits.length ? plural(hits.length, 'tool') : 'No tools match. Clear a filter or try another word.';
  $('dir-list').replaceChildren(...hits.slice(0, page * 48).map(t => toolRow(t, t.url)));
  $('dir-more').hidden = hits.length <= page * 48;
}
for (const id of ['dir-q', 'dir-cat', 'dir-passive', 'dir-free', 'dir-open']) $(id).oninput = () => { page = 1; drawDirectory(); };
$('dir-more').onclick = () => { page++; drawDirectory(); };

async function loadDirectory() {
  try {
    const [list, status] = await Promise.all(['data/tools.json', 'data/status.json'].map(async f => { const r = await fetch(f); if (!r.ok) throw new Error(); return r.json(); }));
    tools = list.filter(t => !(status.dead[t.url] >= 2)).map(t => ({ ...t, stale: status.stale?.[t.url] }));
    const cats = [...new Set(tools.map(t => t.category))];
    $('dir-cat').append(...cats.map(c => h('option', { value: c }, `${c} (${tools.filter(t => t.category === c).length})`)));
    const hidden = list.length - tools.length;
    $('dir-note').textContent = `Links are checked every week${status.checked ? `, last on ${new Date(status.checked + 'T12:00').toLocaleDateString('en-US', { month: 'long', day: 'numeric' })}` : ''}. ${hidden ? `${plural(hidden, 'tool')} hidden because the page is gone.` : 'Tools whose page disappears are hidden automatically.'}`;
    $('dir-note').append(' ', link('Report a broken or shady link', 'https://github.com/Bosanac515/osint/issues/new?title=Broken+link'));
    drawDirectory();
  } catch { $('dir-count').textContent = 'The tool list didn’t load. Refresh the page to try again.'; }
}

// --- Case file ------------------------------------------------------------------------------

const saved = store.read('case', {});
const file = { title: String(saved.title ?? ''), notes: String(saved.notes ?? ''), scopeIn: String(saved.scopeIn ?? ''), scopeOut: String(saved.scopeOut ?? ''), pins: Array.isArray(saved.pins) ? saved.pins.filter(p => p && p.value && Array.isArray(p.sources)) : [] };
const pinIndex = (me, f) => file.pins.findIndex(p => p.target === me.subject.value && p.group === f.group && p.value === f.value && (p.key === undefined || p.key === f.key)); // `key` keeps namesakes apart
const isPinned = (me, f) => pinIndex(me, f) >= 0;
function saveCase() {
  store.write('case', file);
  $('case-count').textContent = file.pins.length || '';
}
function togglePin(me, f) {
  const i = pinIndex(me, f);
  if (i >= 0) file.pins.splice(i, 1);
  else file.pins.push({ target: me.subject.value, group: f.group, value: f.value, key: f.key, note: `${f.scope === 'out' ? 'Out of scope. ' : ''}${detail(f)}`, sources: f.sources, date: new Date().toISOString().slice(0, 10), comment: '' });
  saveCase();
}
function drawCase() {
  $('case-name').value = file.title;
  $('case-notes').value = file.notes;
  $('pins').replaceChildren(...file.pins.map((p, i) => h('li', {},
    h('div', { className: 'top' }, h('div', {}, h('div', { className: 'host' }, p.value), h('small', {}, `${p.target}, ${p.group.toLowerCase()}`)), button('Remove', () => { file.pins.splice(i, 1); saveCase(); drawCase(); redrawAll(); }, 'link', `Remove ${p.value}`)),
    h('input', { value: p.comment, placeholder: 'Add a comment', ariaLabel: `Comment on ${p.value}`, maxLength: 500, oninput: e => { p.comment = e.target.value; saveCase(); } }))));
  if (!file.pins.length) $('pins').append(h('li', {}, 'Nothing pinned yet. Press Pin next to any finding to keep it here.'));
}
const redrawAll = () => { if (run) for (const g of new Set([...run.findings.values()].map(f => f.group))) drawGroup(run, g); };
$('open-help').onclick = () => $('help').showModal();
$('help-try').onclick = () => { $('help').close(); lookUp('iana.org'); };
$('open-case').onclick = () => { drawCase(); $('case').showModal(); };
$('case-name').oninput = e => { file.title = e.target.value; saveCase(); };
$('case-notes').oninput = e => { file.notes = e.target.value; saveCase(); };
$('case-export').onclick = () => download(`${fileName(file.title) || 'case'}.md`, [caseMarkdown(file)], 'text/markdown');
confirmFirst($('case-clear'), 'Press again to erase', () => { Object.assign(file, { title: '', notes: '', pins: [], scopeIn: '', scopeOut: '' }); try { localStorage.removeItem('case'); } catch { /* nothing stored */ } saveCase(); drawCase(); setScope(); });

// --- AI review ------------------------------------------------------------------------------

let outgoing = null;
/** Every name that would give the target away. */
const namesOf = me => [me.subject.value, me.subject.domain, me.subject.company, ...(me.subject.type === 'domain' ? [me.subject.value.split('.')[0]] : []), ...inGroup(me, 'Company').slice(0, 2).map(f => f.value)];

function drawAi() {
  const on = !!key.get();
  $('ai-state').textContent = on ? 'on' : 'off';
  $('ai-state').classList.toggle('on', on);
  $('ai-key').hidden = on;
  $('ai-send').hidden = !on;
  $('ai-problem').textContent = $('key-problem').textContent = '';
  if (!on) return;
  const ready = run?.findings.size > 0;
  $('ai-go').disabled = !ready;
  if (!ready) { outgoing = null; $('ai-scope').textContent = 'AI review is on. Look something up, then come back here to review what was found.'; $('ai-preview').textContent = 'Nothing yet'; return; }
  const all = [...run.findings.values()].filter(f => !f.aside && f.scope !== 'out' && f.group !== 'Work contacts'); // people’s details are never sent to AI
  // Subdomains can run to thousands, so what already stands out goes first and plain names go last.
  all.sort((a, b) => !!b.issues.length - !!a.issues.length || (a.group === 'Subdomains') - (b.group === 'Subdomains'));
  const s = run.subject;
  const redact = makeRedactor($('ai-hide').checked ? namesOf(run) : []);
  const links = linksFor(s);
  outgoing = { me: run, redact, links, findings: new Set(all.slice(0, AI_LIMIT).map(f => f.id)), text: aiRequest(s, all, links, redact) };
  $('ai-scope').textContent = all.length > AI_LIMIT ? `The first ${AI_LIMIT} of ${plural(all.length, 'finding')} fit in one free request.` : `${plural(all.length, 'finding')} will be reviewed.`;
  $('ai-preview').textContent = outgoing.text;
}
const openAi = () => { drawAi(); $('ai').showModal(); };
$('open-ai').onclick = $('run-ai').onclick = openAi;
$('ai-hide').onchange = drawAi;
function drawReview(me) {
  $('next')?.remove();
  if (!me.review) return;
  const { flags, next, links } = me.review;
  $('stands').after(h('section', { id: 'next' }, h('h3', {}, 'AI review'),
    h('p', {}, flags.length ? `Left ${plural(flags.length, 'note')} on the findings below. Nothing was removed. AI can be wrong, so check before you act on one.` : 'No findings stood out.'),
    h('ul', {}, next.map(n => { const l = links.find(x => x.id === n.tool); return h('li', {}, link(`Open ${l.name}`, l.href), l.touches && ' (may contact the target)', `: ${n.why}`); }))));
}

const snapshot = me => ({ me, subject: me.subject, scoped: scope.allow.length + scope.deny.length > 0, changes: me.changes, deep: me.deep, dismissed: me.dismissed, findings: [...me.findings.values()], sources: [...me.status.values()].map(s => ({ name: s.source.name, host: s.source.host, text: s.text, at: s.at, incomplete: s.className === 'failed' || s.className === 'partial' })) });
function writeUp(select = [run]) {
  const list = [...runs.values()].filter(r => r.findings.size || select.includes(r)).map(snapshot);
  openWriteup({ runs: list, selected: list.filter(r => select.includes(r.me)), file, namesOf: r => namesOf(r.me), needKey: openAi });
}
$('run-writeup').onclick = () => writeUp();
$('key-forget').onclick = () => { key.clear(); drawAi(); };
$('key-form').onsubmit = async e => {
  e.preventDefault();
  const value = $('key').value.trim(), btn = e.submitter ?? $('key-form').querySelector('button');
  if (!/^gsk_[A-Za-z0-9]{20,200}$/.test(value)) { $('key-problem').textContent = 'That doesn’t look like a Groq key. They start with gsk_.'; return; }
  btn.disabled = true;
  try { await checkKey(value); key.set(value); $('key').value = ''; drawAi(); } catch (err) { $('key-problem').textContent = err.message; }
  btn.disabled = false;
};
$('ai-go').onclick = async () => {
  if (!outgoing) return;
  const { me, redact, links, findings, text } = outgoing;
  $('ai-go').disabled = true; $('ai-go').textContent = 'Reviewing';
  $('ai-problem').textContent = '';
  try {
    const reply = readAiReply(await review(key.get(), text), findings, new Set(links.map(l => l.id)), redact);
    // A reason that names an address or number nobody sent is the model making it up, so say so next to it.
    for (const [row, field] of [...reply.flags.map(x => [x, 'reason']), ...reply.next.map(x => [x, 'why'])]) {
      const odd = ungrounded(redact.hide(row[field]), text);
      if (odd.length) row[field] += ` (Mentions ${odd.slice(0, 2).join(', ')}, which isn’t in the data.)`;
    }
    for (const f of me.findings.values()) f.ai = reply.flags.find(x => x.id === f.id) ?? null;
    me.review = { ...reply, links };
    if (me !== run) return;
    redrawAll();
    drawReview(me);
    $('ai').close();
    $('next').scrollIntoView({ block: 'center' });
  } catch (err) { $('ai-problem').textContent = err instanceof SyntaxError ? 'Groq sent back an unreadable answer. Try again.' : err.message; }
  finally { $('ai-go').disabled = false; $('ai-go').textContent = 'Send to Groq'; }
};

// --- Bulk check -----------------------------------------------------------------------------

// Free sources only: a list would blow through key credits and the relay's limit.
let bulkRuns = [], bulkStop = null;
$('open-bulk').onclick = () => $('bulk').showModal();
$('bulk-stop').onclick = () => bulkStop?.abort();
$('bulk-report').onclick = () => { $('bulk').close(); writeUp(bulkRuns); };
$('bulk-go').onclick = async () => {
  const say = text => { $('bulk-status').textContent = text; };
  if ($('quiet').checked) return say('“Links only” is ticked, so nothing can be asked. Untick it first.');
  const { targets, skipped, dropped } = bulkTargets($('bulk-list').value);
  const notes = [skipped.length && `Skipped, not a domain or public IP: ${skipped.slice(0, 5).join(', ')}${skipped.length > 5 ? ` and ${skipped.length - 5} more` : ''}.`, dropped && `${dropped} past the first ${BULK_MAX} were left out.`].filter(Boolean).join(' ');
  if (!targets.length) return say(`Add at least one domain or IP address. ${notes}`.trim());
  const stop = bulkStop = new AbortController(), deep = $('bulk-deep').checked;
  bulkRuns = [];
  $('bulk-go').disabled = true; $('bulk-stop').hidden = false; $('bulk-report').hidden = true;
  $('bulk-done').replaceChildren();
  // One target at a time, so the free services aren't hammered.
  for (const [i, { subject, input }] of targets.entries()) {
    if (stop.signal.aborted) break;
    say(`Checking ${subject.value}, ${i + 1} of ${targets.length}. ${notes}`);
    const me = begin(subject, input, { quiet: false, sources: SOURCES });
    const halt = () => me.stop.abort();
    stop.signal.addEventListener('abort', halt);
    if (deep && subject.type === 'domain') runDeep(me);
    await Promise.all(Object.values(me.waits));
    stop.signal.removeEventListener('abort', halt);
    if (stop.signal.aborted) break;
    bulkRuns.push(me);
    const failed = [...me.status.values()].filter(s => s.className === 'failed').length;
    const high = observations(me.findings.values(), me.dismissed).filter(o => o.p === 'High').length;
    $('bulk-done').append(h('li', {}, button(subject.value, () => { $('bulk').close(); show(me); }), ` ${plural(me.findings.size, 'finding')}${high ? `, ${high} high priority` : ''}${failed ? `, ${plural(failed, 'source')} didn’t work` : ''}`));
  }
  say(`${stop.signal.aborted ? 'Stopped. ' : 'Done. '}${bulkRuns.length} of ${targets.length} checked. ${notes}`);
  $('bulk-go').disabled = false; $('bulk-stop').hidden = true; $('bulk-report').hidden = !bulkRuns.length;
};

// --- Scope guard and comparing with an old report -------------------------------------------

function judge(me) { for (const f of me.findings.values()) f.scope = scopeOf(f, scope, me.subject); }
function setScope() {
  scope = parseScope(file.scopeIn, file.scopeOut);
  const rules = scope.allow.length + scope.deny.length;
  $('scope-state').textContent = rules ? 'on' : '';
  $('scope-problem').textContent = scope.bad.length ? `Not understood, so not used: ${scope.bad.slice(0, 5).join(', ')}` : '';
  for (const me of runs.values()) judge(me);
  redrawAll();
  if (run) drawProgress(run);
}
function drawScope(me) {
  const line = $('scope-line'), n = { in: 0, check: 0, out: 0 };
  line.hidden = !(scope.allow.length + scope.deny.length);
  if (line.hidden) return;
  for (const f of me.findings.values()) if (f.scope) n[f.scope]++;
  const outside = scopeOfSubject(me.subject, scope) === 'out';
  line.className = outside ? 'warn' : '';
  line.textContent = `${outside ? `${me.subject.value} isn’t in your scope, so don’t test it. ` : ''}Scope: ${n.in} in, ${n.check} to confirm, ${n.out} out.`;
}
$('open-scope').onclick = () => { $('scope-in').value = file.scopeIn; $('scope-out').value = file.scopeOut; setScope(); $('scope').showModal(); };
for (const [id, field] of [['scope-in', 'scopeIn'], ['scope-out', 'scopeOut']]) $(id).oninput = e => { file[field] = e.target.value; saveCase(); setScope(); };

let oldReport = null;
$('compare').onclick = () => $('old-report').click();
$('old-report').onchange = async e => {
  const [chosenFile] = e.target.files;
  e.target.value = '';
  if (!chosenFile || !run) return;
  try {
    if (chosenFile.size > 2e7) throw new Error('That file is too large to be a report from this site.');
    oldReport = readOldReport(await chosenFile.text());
    const has = oldReport.targets.some(t => t.target === run.subject.value);
    $('compare-problem').textContent = has ? '' : `That report covers ${oldReport.targets.map(t => t.target).slice(0, 4).join(', ')}, not ${run.subject.value}.`;
    drawProgress(run);
  } catch (err) { $('compare-problem').textContent = err.message; }
};
function drawChanges(me, settled) {
  const was = oldReport?.targets.find(t => t.target === me.subject.value && t.type === me.subject.type);
  $('compare-line').hidden = !me.findings.size;
  $('changes')?.remove();
  if (!was || !settled) return;
  const c = me.changes = { date: oldReport.date, ...changes(was, snapshot(me)) };
  const list = (title, rows) => rows.length > 0 && h('details', { open: rows.length <= 8 }, h('summary', {}, h('b', {}, `${title} (${rows.length})`)), h('ul', {}, rows.slice(0, 200).map(t => h('li', {}, t))));
  $('stands').after(h('section', { id: 'changes' }, h('h3', {}, `What changed since ${new Date(c.date + 'T12:00').toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' })}`),
    list('New', c.added.map(f => `${f.value}, ${f.group.toLowerCase()}`)), list('Changed', c.changed.map(x => `${x.what}: ${x.from}, now ${x.to}`)), list('Gone', c.gone.map(f => `${f.value}, ${f.group.toLowerCase()}`)),
    !(c.added.length + c.gone.length + c.changed.length) && h('p', {}, 'Nothing changed in the sources that ran both times.'),
    c.unsure > 0 && h('p', {}, `${plural(c.unsure, 'item')} couldn’t be compared, because the source that knows about ${c.unsure === 1 ? 'it' : 'them'} didn’t run both times.`)));
}

// --- Start ----------------------------------------------------------------------------------

// GitHub Pages can't send frame-blocking headers, so refuse to run inside someone else's page.
if (window.top !== window.self) document.body.replaceChildren(h('p', {}, 'Open osint.bosatek.com directly to use it.'));
else { saveCase(); setScope(); keysChanged(); chart('BosaTek'); loadDirectory(); setupTools({ lookUp, needKey: openAi, currentRun: () => run }); setupMobile(); }
