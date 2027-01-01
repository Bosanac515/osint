// The "Write it up" panel: choose targets, edit the text, see the report, take it away in any format.
import { $, button, copy, download, fileName, h } from './dom.js?v=55a8b63581';
import { draft, key } from './ai.js?v=55a8b63581';
import { makeRedactor, readAiDraft, ungrounded } from './lib.js?v=55a8b63581';
import { DOCX, toDocx } from './docx.js?v=55a8b63581';
import { buildReport, defaultSteps, defaultSummary, draftRequest, hostList, toCsv, toHtml, toJson, toMarkdown } from './report.js?v=55a8b63581';

const today = () => new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
let options = null, chosen = new Set(), blocks = [], edited = { summary: false, steps: false };

const picked = () => options.runs.filter(r => chosen.has(r));

function refresh() {
  const runs = picked(), date = today();
  if (!edited.summary) $('w-summary').value = defaultSummary(runs, date);
  if (!edited.steps) $('w-steps').value = defaultSteps(runs);
  const targets = new Set(runs.map(r => r.subject.value));
  blocks = buildReport({ runs, date, client: $('w-client').value.trim(), author: $('w-author').value.trim(), summary: $('w-summary').value, steps: $('w-steps').value,
    pins: options.file.pins.filter(p => targets.has(p.target)), notes: $('w-notes').checked ? options.file.notes : '' });
  $('w-preview').replaceChildren(...render(blocks));
  for (const b of $('w-downloads').querySelectorAll('button')) b.disabled = !runs.length;
}

const render = list => list.map(([kind, a, rows]) => {
  if (kind === 'ul') return h('ul', {}, a.map(t => h('li', {}, t)));
  if (kind === 'table') return h('table', {}, a && h('thead', {}, h('tr', {}, a.map(c => h('th', { scope: 'col' }, c)))), h('tbody', {}, rows.map(r => h('tr', {}, r.map((c, i) => h(!a && i === 0 ? 'th' : 'td', {}, c))))));
  return h(kind, {}, a);
});

function print() {
  $('paper').replaceChildren(...render(blocks));
  document.body.classList.add('printing');
  addEventListener('afterprint', () => { document.body.classList.remove('printing'); $('paper').replaceChildren(); }, { once: true });
  window.print();
}

const name = ending => `${fileName(`osint ${picked().length > 3 ? `${picked().length} targets` : picked().map(r => r.subject.value.replaceAll('.', '-')).join(' ')}`) || 'osint-report'}.${ending}`;
const FORMATS = [
  ['Word', () => download(name('docx'), toDocx(blocks), DOCX)],
  ['PDF', print],
  ['Web page', () => download(name('html'), [toHtml(blocks)], 'text/html')],
  ['Markdown', () => download(name('md'), [toMarkdown(blocks)], 'text/markdown')],
  ['Spreadsheet', () => download(name('csv'), [toCsv(picked())], 'text/csv')],
  ['Raw data', () => download(name('json'), [toJson(picked(), new Date().toISOString())], 'application/json')],
  ['Host list', () => download(name('txt'), [hostList(picked())], 'text/plain')],
];

/** `runs` are finished lookups from this tab, `current` the one on screen, `namesOf(run)` the names to hide from AI. */
export function openWriteup(next) {
  options = next;
  chosen = new Set(options.selected);
  edited = { summary: false, steps: false };
  $('w-targets').replaceChildren(...options.runs.map(r => h('label', { className: 'check' }, h('input', { type: 'checkbox', checked: chosen.has(r), onchange: e => { chosen[e.target.checked ? 'add' : 'delete'](r); refresh(); } }), h('span', {}, r.subject.value, !r.deep && r.subject.type === 'domain' && h('small', {}, 'Basic lookup only. Run a deep check first for ports, live hosts and lookalikes.')))));
  $('w-notes-row').hidden = !options.file.notes.trim();
  $('w-draft').hidden = false;
  $('w-ai').hidden = true;
  $('w-problem').textContent = '';
  refresh();
  $('writeup').showModal();
}

function showDraft() {
  if (!key.get()) { options.needKey(); return; }
  const redact = makeRedactor(picked().flatMap(options.namesOf));
  const text = draftRequest(picked(), redact);
  $('w-ai').hidden = false;
  $('w-draft').hidden = true;
  $('w-payload').textContent = text;
  $('w-send').onclick = async () => {
    $('w-send').disabled = true; $('w-send').textContent = 'Drafting'; $('w-problem').textContent = '';
    try {
      const reply = readAiDraft(await draft(key.get(), text), redact);
      edited = { summary: true, steps: true };
      $('w-summary').value = reply.summary;
      $('w-steps').value = reply.steps.join('\n');
      const strange = ungrounded(`${reply.summary} ${reply.steps.join(' ')}`, redact.show(text));
      $('w-problem').textContent = strange.length ? `Check these before you use the draft. They weren’t in the findings: ${strange.join(', ')}.` : '';
      $('w-ai').hidden = true; $('w-draft').hidden = false;
      refresh();
    } catch (e) { $('w-problem').textContent = e instanceof SyntaxError ? 'Groq sent back an unreadable answer. Try again.' : e.message; }
    finally { $('w-send').disabled = false; $('w-send').textContent = 'Send to Groq'; }
  };
}

for (const id of ['w-client', 'w-author', 'w-notes']) $(id).oninput = refresh;
for (const part of ['summary', 'steps']) $(`w-${part}`).oninput = () => { edited[part] = true; refresh(); };
$('w-draft').onclick = showDraft;
$('w-downloads').append(...FORMATS.map(([label, run], i) => button(label, run, i ? '' : 'primary')), (() => { const b = button('Copy text', () => copy(toMarkdown(blocks), b), ''); return b; })());
