// Turns lookups into a report. One list of blocks feeds every format, so Word, PDF and Markdown always say the same thing.
import { ISSUES, observations } from './issues.js?v=040e330f28';

const count = (n, one, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
const list = names => (names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0] ?? '');
const inPlay = run => run.findings.filter(f => !f.aside && f.scope !== 'out');
const hostsOf = run => inPlay(run).filter(f => f.group === 'Subdomains').sort((a, b) => a.value.localeCompare(b.value));
export const detail = f => [f.scope === 'check' && 'Confirm it’s in scope', f.live, f.behind && `Behind ${f.behind}`, f.note].filter(Boolean).join('. ');
const shielded = run => inPlay(run).filter(f => f.group === 'Network' && f.shared && f.hosts?.length);
const changeLines = c => [...c.added.map(f => `New: ${f.value} (${f.group.toLowerCase()})`), ...c.gone.map(f => `Gone: ${f.value} (${f.group.toLowerCase()})`), ...c.changed.map(x => `Changed: ${x.what}, from ${x.from} to ${x.to}`)];

/** Merges the same observation across targets. */
export function allObservations(runs) {
  const merged = new Map();
  for (const run of runs) for (const o of observations(run.findings, run.dismissed)) merged.set(o.id, { ...o, evidence: [...(merged.get(o.id)?.evidence ?? []), ...o.evidence] });
  const order = Object.keys(ISSUES), rank = ['High', 'Medium', 'Low', 'Note'];
  return [...merged.values()].sort((a, b) => rank.indexOf(a.p) - rank.indexOf(b.p) || order.indexOf(a.id) - order.indexOf(b.id));
}

// A long list of names would bury the title and the first sentence.
const named = (runs, most) => (runs.length > most ? `${runs.length} targets` : list(runs.map(r => r.subject.value)));

export function defaultSummary(runs, date) {
  if (!runs.length) return '';
  const hosts = runs.flatMap(hostsOf), checked = hosts.filter(h => h.live), live = checked.filter(h => h.ips?.length && !h.dead);
  const seen = allObservations(runs), top = seen.filter(o => o.p === 'High'), next = seen.filter(o => o.p === 'Medium');
  const missed = [...new Set(runs.flatMap(r => r.sources.filter(s => s.incomplete).map(s => s.name)))];
  return [
    `This report covers what is publicly known about ${named(runs, 5)} as of ${date}. It uses public sources only and nothing was tested.`,
    hosts.length && `${count(hosts.length, 'host name was', 'host names were')} found${checked.length ? `, and ${live.length.toLocaleString('en-US')} of them ${live.length === 1 ? 'is' : 'are'} live` : ''}.`,
    top.length ? `Look at ${count(top.length, 'high-priority observation')} first: ${list(top.map(o => o.title.toLowerCase()))}.` : 'No high-priority observations came up.',
    next.length && `Another ${next.length === 1 ? 'one is' : `${next.length} are`} medium priority.`,
    missed.length && `Results from ${list(missed)} are missing or partial, so this may be incomplete.`,
    'Confirm each point before acting on it.',
  ].filter(Boolean).join(' ');
}
export const defaultSteps = runs => allObservations(runs).filter(o => o.check).slice(0, 8).map(o => `${o.title}: ${o.check[0].toLowerCase()}${o.check.slice(1)}`).join('\n');

const EVIDENCE = 15;

export function buildReport({ runs, client, author, summary, steps, pins, notes, date }) {
  const seen = allObservations(runs);
  const out = [['h1', `Open-source intelligence report: ${named(runs, 3) || 'no target chosen'}`],
    ['table', null, [['Prepared for', client], ['Prepared by', author], ['Date', date], ['Scope', runs.some(r => r.scoped) && 'Checked against the agreed scope'], ['Testing', runs.some(r => r.deep) ? 'None. Public sources, plus DNS questions that may reach the target’s name servers' : 'None. Public sources only']].filter(r => r[1]), [1, 3]],
    ['h2', 'Summary'], ...summary.split(/\n+/).filter(t => t.trim()).map(t => ['p', t.trim()])];

  if (runs.length > 1) out.push(['h2', 'Targets at a glance'], ['table', ['Target', 'High', 'Medium', 'Low', 'Host names', 'Sources that failed'], runs.map(run => {
    const o = observations(run.findings, run.dismissed);
    return [run.subject.value, ...['High', 'Medium', 'Low'].map(p => String(o.filter(x => x.p === p).length)), String(hostsOf(run).length), String(run.sources.filter(s => s.incomplete).length)];
  }), [3, 1, 1.2, 1, 1.2, 1.4]]);
  for (const run of runs) for (const f of shielded(run)) out.push(['p', `${count(f.hosts.length, 'host')} on ${run.subject.value} ${f.hosts.length === 1 ? 'sits' : 'sit'} behind ${f.value}, which hides the real servers. Ports and software seen there belong to ${f.value} and were left out.`]);
  if (seen.length) {
    out.push(['h2', 'Observations'], ['p', 'Priority says how soon to look. It isn’t a severity rating, because none of these have been confirmed.'],
      ['table', ['Priority', 'Observation', 'Places'], seen.map(o => [o.p, o.title, String(o.evidence.length)]), [1.1, 6, 1]]);
    for (const o of seen) {
      out.push(['h3', o.title], ['p', o.why], ['ul', [...o.evidence.slice(0, EVIDENCE).map(f => (detail(f) ? `${f.value}: ${detail(f)}` : f.value)), ...(o.evidence.length > EVIDENCE ? [`And ${o.evidence.length - EVIDENCE} more, listed below`] : [])]]);
      if (o.check) out.push(['p', `To confirm: ${o.check}`]);
      if (o.fix) out.push(['p', `Suggested fix: ${o.fix}`]);
    }
  }
  for (const run of runs) if (run.changes) {
    const lines = changeLines(run.changes);
    out.push(['h2', `What changed on ${run.subject.value} since ${run.changes.date}`], lines.length ? ['ul', lines] : ['p', 'Nothing changed in the sources that ran both times.']);
    if (run.changes.unsure) out.push(['p', `${count(run.changes.unsure, 'item')} couldn’t be compared, because the source that knows about ${run.changes.unsure === 1 ? 'it' : 'them'} didn’t run both times.`]);
  }
  const confirm = runs.flatMap(r => r.findings.filter(f => !f.aside && f.scope === 'check')), outside = runs.flatMap(r => r.findings.filter(f => !f.aside && f.scope === 'out'));
  if (confirm.length) out.push(['h2', 'Confirm with the client before testing'], ['p', 'The name is in scope but the address isn’t, or the other way round.'], ['ul', confirm.map(f => `${f.value}: ${[f.live, f.note].filter(Boolean).join('. ') || f.group}`)]);
  if (outside.length) out.push(['h2', 'Outside the agreed scope'], ['p', 'These turned up in public records. They’re left out of everything else in this report and must not be tested.'], ['ul', outside.map(f => f.value)]);
  const next = steps.split('\n').map(s => s.trim()).filter(Boolean);
  if (next.length) out.push(['h2', 'Suggested next checks'], ['ul', next]);
  if (notes?.trim() || pins.length) {
    out.push(['h2', 'Analyst notes'], ...(notes ?? '').split(/\n+/).filter(t => t.trim()).map(t => ['p', t.trim()]));
    if (pins.length) out.push(['table', ['Finding', 'Detail', 'Comment'], pins.map(p => [p.value, `${p.group}${p.note ? `. ${p.note}` : ''}`, p.comment || '']), [2, 3, 2]]);
  }
  for (const run of runs) {
    const groups = new Map();
    for (const f of inPlay(run)) if (!['Subdomains', 'Other matches for this name'].includes(f.group)) groups.set(f.group, [...(groups.get(f.group) ?? []), f]);
    if (groups.size) out.push(['h2', `What was found on ${run.subject.value}`]);
    for (const [group, rows] of groups) out.push(['h3', group], ['table', ['Finding', 'Detail', 'Source'], rows.map(f => [f.value, detail(f), f.sources.join(', ')]), [2, 2.6, 1.4]]);
    const hosts = hostsOf(run);
    if (hosts.length) out.push(['h3', 'Host names'], ['table', ['Host', 'Status', 'Seen in'], hosts.map(f => [f.value, detail(f) || 'Not checked', f.sources.join(', ')]), [2, 2.4, 1.4]]);
  }
  out.push(['h2', 'Sources and limits'], ['ul', runs.flatMap(run => run.sources.map(s => `${run.subject.value}: ${s.name}${s.host ? ` (${s.host})` : ''}, ${s.text}${s.at ? `. Answered ${s.at.slice(0, 16).replace('T', ' ')} UTC` : ''}`))],
    ['p', 'Ports and software versions come from Shodan’s past scans and can be out of date. Vulnerabilities are matched on version numbers alone, so patched systems can still appear. Names on shared networks such as Cloudflare hide the servers behind them. A source with no result isn’t proof that nothing exists.']);
  return out;
}

const code = s => String(s).replace(/\s+/g, ' ').replace(/[\\`*_{}[\]<>#|!]/g, '\\$&');
export function toMarkdown(blocks) {
  return blocks.map(([kind, a, rows]) => {
    if (kind === 'ul') return a.map(t => `- ${code(t)}`).join('\n');
    if (kind === 'table') { const head = a ?? ['', '']; return [head, head.map(() => '---'), ...rows].map((r, i) => `| ${r.map(c => (i === 1 ? c : code(c))).join(' | ')} |`).join('\n'); }
    return { h1: '# ', h2: '## ', h3: '### ', p: '' }[kind] + code(a);
  }).join('\n\n') + '\n';
}

const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const row = (cells, tag) => `<tr>${cells.map(c => `<${tag}>${esc(c)}</${tag}>`).join('')}</tr>`;
/** One self-contained page. Its own policy allows nothing but the styling, since the values come from strangers. */
export function toHtml(blocks) {
  const body = blocks.map(([kind, a, rows]) => {
    if (kind === 'ul') return `<ul>${a.map(t => `<li>${esc(t)}</li>`).join('')}</ul>`;
    if (kind === 'table') return `<table>${a ? `<thead>${row(a, 'th')}</thead>` : ''}<tbody>${rows.map(r => row(r, 'td')).join('')}</tbody></table>`;
    return `<${kind}>${esc(a)}</${kind}>`;
  }).join('\n');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(blocks[0]?.[1] ?? 'OSINT report')}</title>
<style>body{max-width:60rem;margin:2rem auto;padding:0 1rem;font:1rem/1.55 system-ui,sans-serif;color:#13242c}h2{margin-top:2rem}table{width:100%;border-collapse:collapse}th,td{border:1px solid #b8c6cb;padding:.4rem .6rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#0a2230;color:#fff;overflow-wrap:normal}</style>
</head><body>
${body}
</body></html>
`;
}

/** A leading =, +, - or @ would run as a formula in Excel, and these values come from strangers. */
const cell = v => { const s = String(v ?? '').replace(/\s+/g, ' '); return `"${(/^[=+\-@]/.test(s) ? `'${s}` : s).replaceAll('"', '""')}"`; };
export const toCsv = runs => '\ufeff' + [['Target', 'Group', 'Finding', 'Detail', 'Addresses', 'Observations', 'Sources', 'Set aside', 'Scope', 'Link'],
  ...runs.flatMap(run => run.findings.map(f => [run.subject.value, f.group, f.value, detail(f), (f.ips ?? []).join(' '), (f.issues ?? []).map(i => ISSUES[i]?.title).join('; '), f.sources.join('; '), f.aside ? 'yes' : '', { in: 'in', check: 'confirm', out: 'out' }[f.scope], f.href]))]
  .map(r => r.map(cell).join(',')).join('\r\n');

export const toJson = (runs, date) => JSON.stringify({ generated: date, targets: runs.map(run => ({ type: run.subject.type, target: run.subject.value, deep_check: !!run.deep, sources: run.sources, observations: observations(run.findings, run.dismissed).map(o => ({ id: o.id, priority: o.p, title: o.title, evidence: o.evidence.map(f => f.value) })), findings: run.findings.map(({ id, ai, ...f }) => f) })) }, null, 2);

/** Hosts for scanning tools: live ones when checked, otherwise every name. */
export const hostList = runs => [...new Set(runs.flatMap(run => hostsOf(run).filter(f => f.scope !== 'check' && (!f.live || (f.ips?.length && !f.dead))).map(f => f.value)))].join('\n') + '\n';

/** What the AI gets for a draft: observations and counts, not the full findings. */
export function draftRequest(runs, redact) {
  const hide = t => redact.hide(String(t)).slice(0, 200);
  return JSON.stringify({
    targets: runs.map(r => ({ type: r.subject.type, name: hide(r.subject.value), hosts_found: hostsOf(r).length, hosts_live: hostsOf(r).filter(f => f.ips?.length && !f.dead).length, about: r.findings.filter(f => f.group === 'Company').slice(0, 5).map(f => `${hide(f.note)}: ${hide(f.value)}`) })),
    observations: allObservations(runs).map(o => ({ priority: o.p, title: o.title, places: o.evidence.length, examples: o.evidence.slice(0, 5).map(f => hide(`${f.value}: ${detail(f)}`)) })),
  }, null, 1);
}
