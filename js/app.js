import { AI_LIMIT, TYPES, aiRequest, applyFormat, caseMarkdown, detect, emailFormat, fill, makeRedactor, parse, readAiReply, safeUrl } from './lib.js';
import { SOURCES, dns } from './sources.js';
import { LINKS } from './links.js';
import { checkKey, key, review } from './ai.js';
import { chart } from './chart.js';

const $ = id => document.getElementById(id);
/** Builds an element. Text always goes in as text, never as HTML; the page's policy blocks innerHTML outright. */
function h(tag, props = {}, ...children) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...children.flat().filter(Boolean));
  return el;
}
const button = (text, onclick, className = 'link', label) => { const b = h('button', { type: 'button', className, onclick }, text); if (label) b.ariaLabel = label; return b; };
const link = (text, url, className = '') => (safeUrl(url) ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', className }, text) : h('span', {}, text));
const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

async function copy(text, btn) {
  const before = btn.textContent;
  try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; } catch { btn.textContent = 'Copy blocked by browser'; }
  setTimeout(() => { btn.textContent = before; }, 1600);
}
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
const LABELS = { company: 'Company', domain: 'Domain', email: 'Email', username: 'Username', ip: 'IP address', person: 'Person' };
$('types').append(...TYPES.map(t => h('label', {}, h('input', { type: 'radio', name: 'type', value: t, onchange: () => { chosen = t; } }), LABELS[t])));
const showType = t => { for (const r of document.querySelectorAll('#types input')) r.checked = r.value === t; };

q.oninput = () => { chosen = null; showType(detect(q.value)); $('problem').textContent = ''; };
$('quiet').checked = store.read('links-only', false) === true;
$('quiet').onchange = e => store.write('links-only', e.target.checked);
$('search').onsubmit = e => { e.preventDefault(); lookUp(q.value, chosen ?? undefined); };
for (const b of document.querySelectorAll('.examples button')) b.onclick = () => lookUp(b.textContent);
addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !document.querySelector('dialog[open]')) { e.preventDefault(); scrollTo({ top: 0 }); q.focus(); q.select(); }
});

function goHome() {
  run?.stop.abort();
  run = null;
  q.value = ''; chosen = null; showType(null);
  $('results').hidden = true;
  document.body.classList.remove('searched');
  chart('BosaTek');
}
$('home').onclick = e => { e.preventDefault(); goHome(); scrollTo({ top: 0 }); q.focus(); };
addEventListener('popstate', goHome);

// --- One lookup ---------------------------------------------------------------------------

const ORDER = ['Company', 'Related companies', 'SEC filings', 'Legal entities', 'Registration', 'Mail', 'Services in use', 'Known breaches', 'Addresses', 'Subdomains',
  'Network', 'Location', 'Open ports', 'Software', 'Tags', 'Possible vulnerabilities', 'Hostnames', 'Accounts with this name', 'GitHub organizations', 'Other matches for this name'];
let run = null;

function lookUp(input, type, extra = {}) {
  const subject = parse(input, type);
  q.value = input;
  $('problem').textContent = subject.error ?? '';
  if (subject.error) { q.focus(); return; }
  chosen = type ?? null;
  showType(subject.type);
  run?.stop.abort();
  const me = run = { subject, stop: new AbortController(), findings: new Map(), state: {}, status: new Map(), expanded: new Set(), mixed: {}, qid: extra.qid, quiet: $('quiet').checked, n: 0 };

  // The search never goes in the address bar or page title, so it stays out of browser history and server logs.
  if (!document.body.classList.contains('searched')) history.pushState({}, '');
  document.body.classList.add('searched');
  chart(subject.value.toLowerCase());
  $('results').hidden = false;
  $('subject').textContent = subject.company ? `${subject.value}, ${subject.company}` : subject.value;
  $('findings').replaceChildren();
  drawLinks(subject);

  const sources = me.quiet ? [] : SOURCES.filter(s => s.types.includes(subject.type));
  const waits = {};
  for (const s of sources) waits[s.id] = Promise.resolve(waits[s.after]).then(() => ask(me, s));
  if (['domain', 'company', 'email'].includes(subject.type)) $('findings').append(formatFinder());
  drawProgress(me);
  scrollTo({ top: 0 });
  $('results').focus({ preventScroll: true });
}

async function ask(me, source) {
  if (me !== run) return;
  me.status.set(source.id, { source, text: 'asking', className: 'asking' });
  drawProgress(me);
  try {
    const found = await source.run({ ...me.subject, qid: me.qid, state: me.state, signal: me.stop.signal });
    if (me !== run) return;
    const groups = new Set(found.map(f => (add(me, f, source.name), f.group)));
    me.status.set(source.id, { source, text: found.length ? `${found.length.toLocaleString('en-US')} found` : 'nothing', className: '' });
    for (const g of groups) drawGroup(me, g);
  } catch (e) {
    if (me !== run) return;
    me.status.set(source.id, { source, text: e instanceof TypeError ? 'Sent back something unexpected' : e.message, className: 'failed' });
  }
  drawProgress(me);
}

function add(me, f, sourceName) {
  const id = `${f.group}\n${f.value}`.toLowerCase();
  const known = me.findings.get(id);
  if (!known) { me.findings.set(id, { ...f, id: `f${++me.n}`, sources: [sourceName] }); return; }
  if (!known.sources.includes(sourceName)) known.sources.push(sourceName);
  known.note ||= f.note; known.ip ??= f.ip; known.href ??= f.href;
}
const inGroup = (me, group) => [...me.findings.values()].filter(f => f.group === group);

function drawProgress(me) {
  const all = [...me.status.values()];
  const waiting = all.filter(s => s.className === 'asking').length, failed = all.filter(s => s.className === 'failed').length;
  $('progress').textContent = me.quiet ? 'Links only. Nothing was sent anywhere.'
    : !all.length ? 'No automatic lookups for people. Work down the steps yourself.'
      : waiting ? `${all.length - waiting} of ${all.length} sources answered` : failed ? `Done, but ${plural(failed, 'source')} didn’t work` : 'Done';
  $('ledger').hidden = !all.length;
  $('ledger').replaceChildren(...all.map(s => h('li', { className: s.className, title: s.source.host }, s.source.name, h('span', {}, s.text),
    s.className === 'failed' && button('Retry', () => ask(me, s.source), 'link', `Retry ${s.source.name}`))));
  $('run-ai').hidden = !me.findings.size;
  document.querySelector('.empty')?.remove();
  if (!waiting && !me.findings.size && all.length) $('findings').prepend(h('p', { className: 'empty' }, failed ? 'Nothing came back yet. Retry the sources above, or use the tools listed here.' : 'These sources have nothing on this. Check the spelling, or try it as a different type.'));
}

// --- Findings -----------------------------------------------------------------------------

const SHOWN = 40;

function drawGroup(me, group) {
  const all = inGroup(me, group);
  const kept = all.filter(f => !f.aside), aside = all.filter(f => f.aside);
  if (group === 'Subdomains') kept.sort((a, b) => a.value.localeCompare(b.value));
  kept.sort((a, b) => !!b.ai - !!a.ai); // rows with an AI note stay above the "Show all" cut
  const rows = me.expanded.has(group) ? kept : kept.slice(0, SHOWN);
  // One shared source is named once in the heading; mixed sources are named on each row.
  const from = new Set(all.map(f => f.sources.join(', ')));
  me.mixed[group] = from.size > 1;
  const copyBtn = button('Copy list', () => copy(kept.map(f => f.value).join('\n'), copyBtn), 'link', `Copy ${group.toLowerCase()}`);
  const section = h('section', { className: 'group' },
    h('header', {}, h('h3', {}, group, ' ', h('span', {}, `${kept.length.toLocaleString('en-US')}${from.size === 1 ? ` from ${[...from][0]}` : ''}`)), group === 'Subdomains' && resolveButton(me, kept), copyBtn),
    group === 'Subdomains' && me.resolved && h('p', {}, me.resolved),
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
    h('div', { className: 'note' }, [f.live, f.note].filter(Boolean).join('. '), me.mixed[f.group] && h('span', { className: 'from' }, `From ${f.sources.join(', ')}`)),
    h('div', { className: 'actions' },
      f.qid && act('use', 'Use this one', () => lookUp(me.subject.value, 'company', { qid: f.qid })),
      f.kind && f.value !== me.subject.value && act('look', 'Look up', () => lookUp(f.value, f.kind)),
      act('pin', pinned ? 'Unpin' : 'Pin', () => { togglePin(me, f); redraw('pin'); }),
      act('aside', f.aside ? 'Bring back' : 'Set aside', () => { f.aside = !f.aside; f.ai = null; drawGroup(me, f.group); })),
    f.ai && h('div', { className: 'pencil' }, `AI: ${f.ai.verdict === 'worth_a_look' ? 'worth a look' : 'probably not theirs'}. ${f.ai.reason} `,
      button('Dismiss note', () => { f.ai = null; redraw('pin'); }, 'link', `Dismiss AI note on ${f.value}`)));
  return el;
}

function resolveButton(me, hosts) {
  if (me.resolving) return h('span', { className: 'note' }, me.resolving);
  const dead = hosts.filter(f => f.dead);
  if (dead.length) return button(`Set aside ${dead.length} that don’t hold up`, () => { for (const f of dead) f.aside = true; drawGroup(me, 'Subdomains'); });
  return !me.resolved && button('Check which are live', () => resolveAll(me, hosts));
}

/** Compares every host with a made-up one, so wildcard DNS doesn't pass as real findings. */
async function resolveAll(me, hosts) {
  const list = hosts.slice(0, 300);
  let done = 0, live = 0, wild = '';
  const addresses = async host => (await dns(host, 'A', me.stop.signal)).filter(r => r.type === 'A').map(r => r.data).sort().join(', ');
  const show = () => { if (me === run) { me.resolving = done < list.length ? `Checked ${done} of ${list.length}` : ''; drawGroup(me, 'Subdomains'); } };
  show();
  try { wild = await addresses(`no-such-host-${crypto.randomUUID().slice(0, 8)}.${me.subject.value}`); } catch { /* treated as no wildcard */ }
  const queue = [...list];
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let f; me === run && (f = queue.shift());) {
      try {
        const ip = await addresses(f.value);
        f.dead = !ip || (wild !== '' && ip === wild && f.value !== me.subject.value);
        f.live = !ip ? 'Doesn’t resolve' : f.dead ? 'Same answer as a made-up name, so it may not exist' : `Live at ${ip}`;
        if (!f.dead) live++;
      } catch { f.live = 'Couldn’t check'; }
      if (++done % 25 === 0) show();
    }
  }));
  if (me !== run) return;
  me.resolved = `${live} of ${plural(list.length, 'name')} are live.${wild ? ' This domain answers for any name, so matches were compared with a made-up one.' : ''}${hosts.length > list.length ? ' Only the first 300 were checked.' : ''}`;
  show();
}

function formatFinder() {
  const out = h('p', { id: 'format-out', role: 'status' });
  const examples = h('textarea', { id: 'format-in', rows: 3, placeholder: 'Jane Doe, jdoe@example.com', spellcheck: false });
  const person = h('input', { id: 'format-name', placeholder: 'Sam Rivera', autocomplete: 'off' });
  const update = () => {
    const found = emailFormat(examples.value);
    const guess = found?.format && person.value.trim() && applyFormat(found.format, person.value, found.domain);
    out.textContent = !found ? '' : !found.format ? 'No common pattern fits those examples.' : `${found.hits} of ${plural(found.total, 'example')} fit ${found.format}@${found.domain}.${guess ? ` That makes it ${guess}, unconfirmed.` : ''}`;
  };
  examples.oninput = person.oninput = update;
  return h('section', { className: 'group last' }, h('header', {}, h('h3', {}, 'Email format finder')),
    h('p', {}, 'Paste a few names with their public addresses, one per line. This part never leaves your browser.'),
    h('div', { className: 'format' }, h('label', { htmlFor: 'format-in' }, 'Known addresses'), examples, h('label', { htmlFor: 'format-name' }, 'Try it on a name'), person, out));
}

// --- Prefilled links and the directory ------------------------------------------------------

function toolRow(t, url) {
  return h('li', { className: `tool${t.touches ? ' touches' : ''}` }, link(t.name, url), h('p', {}, t.about),
    h('div', { className: 'tags' }, t.touches && h('span', { className: 'touch' }, 'May contact the target'), t.cost !== 'free' && h('span', {}, t.cost === 'paid' ? 'Paid' : 'Free tier'), t.login && h('span', {}, 'Login'), t.install && h('span', {}, 'Install')));
}
const linksFor = s => LINKS.filter(l => l.types.includes(s.type)).map(l => ({ ...l, href: fill(l.url, { q: s.value, c: s.company }) })).filter(l => l.href);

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
    tools = list.filter(t => !(status.dead[t.url] >= 2));
    const cats = [...new Set(tools.map(t => t.category))];
    $('dir-cat').append(...cats.map(c => h('option', { value: c }, `${c} (${tools.filter(t => t.category === c).length})`)));
    const hidden = list.length - tools.length;
    $('dir-note').textContent = `Links are checked every week${status.checked ? `, last on ${new Date(status.checked + 'T12:00').toLocaleDateString('en-US', { month: 'long', day: 'numeric' })}` : ''}. ${hidden ? `${plural(hidden, 'tool')} hidden because the page is gone.` : 'Tools whose page disappears are hidden automatically.'}`;
    drawDirectory();
  } catch { $('dir-count').textContent = 'The tool list didn’t load. Refresh the page to try again.'; }
}

// --- Case file ------------------------------------------------------------------------------

const saved = store.read('case', {});
const file = { title: String(saved.title ?? ''), notes: String(saved.notes ?? ''), pins: Array.isArray(saved.pins) ? saved.pins.filter(p => p && p.value && Array.isArray(p.sources)) : [] };
const pinIndex = (me, f) => file.pins.findIndex(p => p.target === me.subject.value && p.group === f.group && p.value === f.value);
const isPinned = (me, f) => pinIndex(me, f) >= 0;
function saveCase() {
  store.write('case', file);
  $('case-count').textContent = file.pins.length || '';
}
function togglePin(me, f) {
  const i = pinIndex(me, f);
  if (i >= 0) file.pins.splice(i, 1);
  else file.pins.push({ target: me.subject.value, group: f.group, value: f.value, note: [f.live, f.note].filter(Boolean).join('. '), sources: f.sources, date: new Date().toISOString().slice(0, 10), comment: '' });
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
$('open-case').onclick = () => { drawCase(); $('case').showModal(); };
$('case-name').oninput = e => { file.title = e.target.value; saveCase(); };
$('case-notes').oninput = e => { file.notes = e.target.value; saveCase(); };
$('case-export').onclick = () => {
  const url = URL.createObjectURL(new Blob([caseMarkdown(file)], { type: 'text/markdown' }));
  h('a', { href: url, download: `${(file.title || 'case').replace(/[^\w -]+/g, '').trim().replace(/\s+/g, '-').toLowerCase() || 'case'}.md` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
confirmFirst($('case-clear'), 'Press again to erase', () => { Object.assign(file, { title: '', notes: '', pins: [] }); try { localStorage.removeItem('case'); } catch { /* nothing stored */ } saveCase(); drawCase(); redrawAll(); });

// --- AI review ------------------------------------------------------------------------------

let outgoing = null;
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
  const all = [...run.findings.values()].filter(f => !f.aside);
  // Subdomains can run to thousands, so everything else goes first.
  all.sort((a, b) => (a.group === 'Subdomains') - (b.group === 'Subdomains'));
  const s = run.subject, label = (s.domain ?? s.value).split('.')[0];
  const redact = makeRedactor($('ai-hide').checked ? [s.value, s.domain, s.company, ...(s.type === 'domain' ? [label] : []), ...inGroup(run, 'Company').slice(0, 2).map(f => f.value)] : []);
  const links = linksFor(s);
  outgoing = { me: run, redact, links, findings: new Set(all.slice(0, AI_LIMIT).map(f => f.id)), text: aiRequest(s, all, links, redact) };
  $('ai-scope').textContent = all.length > AI_LIMIT ? `The first ${AI_LIMIT} of ${plural(all.length, 'finding')} fit in one free request.` : `${plural(all.length, 'finding')} will be reviewed.`;
  $('ai-preview').textContent = outgoing.text;
}
const openAi = () => { drawAi(); $('ai').showModal(); };
$('open-ai').onclick = $('run-ai').onclick = openAi;
$('ai-hide').onchange = drawAi;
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
    if (me !== run) return;
    for (const f of me.findings.values()) f.ai = reply.flags.find(x => x.id === f.id) ?? null;
    redrawAll();
    $('next')?.remove();
    $('findings').prepend(h('section', { id: 'next' }, h('h3', {}, 'AI review'),
      h('p', {}, reply.flags.length ? `Left ${plural(reply.flags.length, 'note')} on the findings below. Nothing was removed. AI can be wrong, so check before you act on one.` : 'No findings stood out.'),
      reply.next.length && h('ul', {}, reply.next.map(n => { const l = links.find(x => x.id === n.tool); return h('li', {}, link(`Open ${l.name}`, l.href), l.touches && ' (may contact the target)', `: ${n.why}`); }))));
    $('ai').close();
    $('next').scrollIntoView({ block: 'center' });
  } catch (err) { $('ai-problem').textContent = err instanceof SyntaxError ? 'Groq sent back an unreadable answer. Try again.' : err.message; }
  finally { $('ai-go').disabled = false; $('ai-go').textContent = 'Send to Groq'; }
};

// --- Start ----------------------------------------------------------------------------------

// GitHub Pages can't send frame-blocking headers, so refuse to run inside someone else's page.
if (window.top !== window.self) document.body.replaceChildren(h('p', {}, 'Open osint.bosatek.com directly to use it.'));
else { saveCase(); drawAi(); chart('BosaTek'); loadDirectory(); }
