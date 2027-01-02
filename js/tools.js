// The extra tools: email headers, photo details, the connection map and the practice challenges.
import { $, button, copy, download, fileName, h, link, plural } from './dom.js?v=71d9d97a17';
import { headerRequest, MAX_HEADERS, readHeaderReply, readHeaders } from './headers.js?v=71d9d97a17';
import { readPhoto } from './exif.js?v=71d9d97a17';
import { drawMap, mapData } from './map.js?v=71d9d97a17';
import { PUZZLES, right, SAMPLE_HEADERS } from './challenge.js?v=71d9d97a17';
import { explainHeaders, key } from './ai.js?v=71d9d97a17';

const MAX_PHOTO = 60e6;
const table = rows => h('table', { className: 'facts' }, h('tbody', {}, rows.filter(r => r[1]).map(([name, value]) => h('tr', {}, h('th', { scope: 'row' }, name), h('td', {}, value)))));
const copyButton = (label, text) => { const b = button(label, () => copy(text(), b), ''); return b; };

// --- Email headers ------------------------------------------------------------------------

const VERDICT = { likely_phishing: 'Looks like phishing', suspicious: 'Suspicious', no_clear_signs: 'No clear signs in the headers' };
const seconds = s => (s == null ? '' : Math.abs(s) < 90 ? `${s} s` : `${Math.round(s / 60)} min`);

function headerTools({ lookUp, needKey }) {
  const out = $('headers-out');
  const look = (value, type) => button(value, () => { $('headers').close(); lookUp(value, type); }, 'link', `Look up ${value}`);

  function aiPart(report) {
    const box = h('div', {});
    const payload = headerRequest(report);
    const ask = button('Explain with AI', () => {
      if (!key.get()) return needKey();
      const problem = h('p', { role: 'alert' });
      const send = button('Send to Groq', async () => {
        send.disabled = true; send.textContent = 'Reading'; problem.textContent = '';
        try {
          const reply = readHeaderReply(await explainHeaders(key.get(), payload));
          box.replaceChildren(h('h3', {}, `AI: ${VERDICT[reply.verdict]}`), h('ul', { className: 'plain' }, reply.reasons.map(r => h('li', {}, r))),
            ...(reply.next.length ? [h('p', {}, h('b', {}, 'To check:')), h('ul', { className: 'plain' }, reply.next.map(r => h('li', {}, r)))] : []),
            h('p', {}, 'AI can be wrong. Check it against the results above.'));
        } catch (e) { problem.textContent = e instanceof SyntaxError ? 'Groq sent back an unreadable answer. Try again.' : e.message; send.disabled = false; send.textContent = 'Send to Groq'; }
      }, 'ai');
      box.replaceChildren(h('h3', {}, 'Exactly what Groq will receive'), h('p', {}, 'The recipient and message body are never included. Names in the sender and subject are.'), h('pre', { tabIndex: 0 }, payload), send, problem);
    }, 'ai');
    box.append(ask);
    return box;
  }

  function show(report) {
    if (report.error) { out.replaceChildren(h('p', { role: 'alert' }, report.error)); return; }
    const who = a => a && `${a.name ? `${a.name} ` : ''}<${a.address}>`;
    const result = r => r ?? 'not checked';
    out.replaceChildren(
      h('h3', {}, report.warnings.length ? 'What stands out' : 'Nothing stands out'),
      report.warnings.length
        ? h('ul', {}, report.warnings.map(w => h('li', { className: 'warning' }, h('span', { className: `p ${w.level.toLowerCase()}` }, w.level), h('span', {}, w.text))))
        : h('p', {}, 'The checks passed. That doesn’t prove the message is safe: a real account can be taken over.'),
      table([['From', who(report.from)], ['Reply-To', who(report.replyTo)], ['Return-Path', report.returnPath?.address], ['Subject', report.subject], ['Date', report.date],
        ['SPF', result(report.auth.spf)], ['DKIM', result(report.auth.dkim)], ['DMARC', result(report.auth.dmarc)], ['Checked by', report.auth.by]]),
      h('p', {}, 'Results are read from the top header your mail provider added. A sender can fake any line below it.'),
      ...(report.hops.length ? [h('h3', {}, 'Path, oldest first'), h('ol', { className: 'hops' }, report.hops.map(hop => h('li', {},
        h('span', { className: 'host' }, `${hop.from || 'unknown'}${hop.ip ? ` (${hop.ip})` : ''}`), ` to ${hop.by || 'unknown'}`, hop.delay != null && h('small', {}, ` after ${seconds(hop.delay)}`))))] : []),
      ...(report.domains.length || report.ips.length ? [h('h3', {}, 'Look up'), h('p', { className: 'chips' }, report.domains.map(d => look(d, 'domain')), report.ips.map(ip => look(ip, 'ip')))] : []),
      h('div', { className: 'row' }, copyButton('Copy summary', () => [`Subject: ${report.subject}`, `From: ${who(report.from) ?? 'unknown'}`, `Originating IP: ${report.origin ?? 'unknown'}`,
        `SPF ${result(report.auth.spf)}, DKIM ${result(report.auth.dkim)}, DMARC ${result(report.auth.dmarc)}`, ...report.warnings.map(w => `${w.level}: ${w.text}`)].join('\n'))),
      aiPart(report));
  }

  $('headers-in').maxLength = MAX_HEADERS;
  $('headers-go').onclick = () => show(readHeaders($('headers-in').value));
  $('headers-clear').onclick = () => { $('headers-in').value = ''; out.replaceChildren(); $('headers-in').focus(); };
  return text => { if (text) { $('headers-in').value = text; show(readHeaders(text)); } $('headers').showModal(); };
}

// --- Photo details ------------------------------------------------------------------------

function photoTools() {
  const out = $('photo-out');
  $('photo-file').onchange = async e => {
    const [file] = e.target.files;
    if (!file) return;
    if (file.size > MAX_PHOTO) { out.replaceChildren(h('p', { role: 'alert' }, 'That file is over 60 MB. Try a smaller photo.')); return; }
    let photo;
    try { photo = readPhoto(new Uint8Array(await file.arrayBuffer())); } catch { photo = { error: 'That file couldn’t be read.' }; }
    e.target.value = '';
    if (photo.error) { out.replaceChildren(h('p', { role: 'alert' }, photo.error)); return; }
    const at = photo.gps && `${photo.gps.lat}, ${photo.gps.lon}`;
    out.replaceChildren(
      h('h3', {}, file.name.slice(0, 120)),
      photo.gps ? h('p', { className: 'notice' }, h('b', {}, 'This photo says where it was taken. '), 'Remove the location before you share it.') : h('p', {}, 'No location stored in this file.'),
      table([['File type', photo.kind], ['Coordinates', at], ...photo.rows]),
      ...(photo.rows.length || at ? [] : [h('p', {}, 'No camera details either. Many apps and sites strip them when a photo is shared.')]),
      h('div', { className: 'row' },
        at && link('Open on a map (sends the coordinates to OpenStreetMap)', `https://www.openstreetmap.org/?mlat=${photo.gps.lat}&mlon=${photo.gps.lon}#map=15/${photo.gps.lat}/${photo.gps.lon}`),
        copyButton('Copy details', () => [`File: ${file.name}`, ...(at ? [`Coordinates: ${at}`] : []), ...photo.rows.map(([k, v]) => `${k}: ${v}`)].join('\n'))));
  };
  return () => $('photo').showModal();
}

// --- Connection map -----------------------------------------------------------------------

function mapTools(currentRun) {
  return () => {
    const me = currentRun();
    if (!me) return;
    const data = mapData(me.subject, [...me.findings.values()]);
    const drawn = data.nodes.length > 1;
    const svg = drawn && drawMap(data, me.subject.value);
    $('map-out').replaceChildren(drawn ? svg : h('p', {}, 'Nothing to connect yet. Wait for the sources to answer, or run a deep check.'));
    $('map-note').textContent = drawn ? `${plural(data.nodes.length, 'item')}. Pink outline means it stands out. A dashed line means matched by name only. Items you set aside or that are out of scope aren’t shown.` : '';
    $('map-save').hidden = !drawn;
    $('map-save').onclick = () => download(`${fileName(me.subject.value) || 'target'}-map.svg`, [new XMLSerializer().serializeToString(svg)], 'image/svg+xml');
    $('map').showModal();
  };
}

// --- Challenges ---------------------------------------------------------------------------

function challengeTools(openHeaders, openPhoto) {
  const read = () => { try { const saved = JSON.parse(localStorage.getItem('solved')); return new Set(Array.isArray(saved) ? saved : []); } catch { return new Set(); } };
  const solved = read();
  const save = () => { try { localStorage.setItem('solved', JSON.stringify([...solved])); } catch { /* storage blocked: progress lasts until the tab closes */ } };
  const score = () => { $('challenge-score').textContent = `${PUZZLES.filter(p => solved.has(p.id)).length} of ${PUZZLES.length} solved`; };

  function card(puzzle, i) {
    const status = h('p', { className: 'key-status', role: 'status' });
    const input = h('input', { id: `puzzle-${puzzle.id}`, autocomplete: 'off', spellcheck: false, autocapitalize: 'off', maxLength: 80 });
    const done = () => { status.className = 'key-status good'; status.textContent = 'Solved.'; };
    if (solved.has(puzzle.id)) done();
    return h('form', { className: 'service', onsubmit: e => {
      e.preventDefault();
      if (right(puzzle, input.value)) { solved.add(puzzle.id); save(); score(); done(); } else { status.className = 'key-status bad'; status.textContent = 'Not yet. Try again or take the hint.'; }
    } },
      h('h3', {}, h('label', { htmlFor: input.id }, `${i + 1}. ${puzzle.title}`)),
      h('p', {}, puzzle.ask),
      puzzle.headers && h('p', {}, button('Open the sample headers', () => { $('challenge').close(); openHeaders(SAMPLE_HEADERS); })),
      puzzle.photo && h('p', { className: 'chips' }, h('a', { href: 'data/challenge.jpg', download: 'puzzle.jpg' }, 'Download the photo'), button('Read a photo', () => { $('challenge').close(); openPhoto(); })),
      input,
      h('div', { className: 'row' }, h('button', { type: 'submit', className: 'primary' }, 'Check'), button('Hint', () => { status.className = 'key-status'; status.textContent = puzzle.hint; })),
      status);
  }
  const draw = () => { $('challenge-list').replaceChildren(...PUZZLES.map(card)); score(); };
  $('challenge-reset').onclick = () => { solved.clear(); save(); draw(); };
  return () => { draw(); $('challenge').showModal(); };
}

export function setupTools({ lookUp, needKey, currentRun }) {
  const openHeaders = headerTools({ lookUp, needKey }), openPhoto = photoTools();
  $('open-headers').onclick = () => openHeaders();
  $('open-photo').onclick = openPhoto;
  $('open-challenge').onclick = challengeTools(openHeaders, openPhoto);
  $('run-map').onclick = mapTools(currentRun);
}
