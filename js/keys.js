// The panel where visitors add their own keys. Icons are drawn for this site, not the companies' logos.
import { $, button, h, link } from './dom.js?v=71d9d97a17';
import { SERVICES } from './services.js?v=71d9d97a17';
import { checkKey, key as groqKey } from './ai.js?v=71d9d97a17';

const ICONS = {
  virustotal: 'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z M9 12l2 2 4-4',
  shodan: 'M12 12l6-6 M12 3a9 9 0 1 0 9 9 M12 7a5 5 0 1 0 5 5 M12 12h.01',
  hunter: 'M3 6h18v12H3z M3 7l9 7 9-7',
  abuseipdb: 'M5 21V4 M5 4h12l-2 4 2 4H5',
  greynoise: 'M3 12h2l2-6 3 12 3-15 3 14 2-5h3',
  otx: 'M12 12a3 3 0 1 0 0-.01 M5 5h.01 M19 5h.01 M5 19h.01 M19 19h.01 M6 6l4 4 M18 6l-4 4 M6 18l4-4 M18 18l-4-4',
  ipqs: 'M4 18a8 8 0 1 1 16 0 M12 18l4-6 M3 21h18',
  urlscan: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M16 16l5 5 M8 11h6',
  groq: 'M12 3l2 6 6 2-6 2-2 6-2-6-6-2 6-2z M19 3v4 M17 5h4',
  key: 'M8 14a4 4 0 1 0 0-.01 M11 11l9-9 M16 6l3 3 M14 8l2 2',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M16 16l5 5',
  folder: 'M3 6h6l2 3h10v11H3z',
  grid: 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z',
  mail: 'M3 6h18v12H3z M3 7l9 7 9-7',
  camera: 'M3 8h4l2-3h6l2 3h4v11H3z M12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z',
  flag: 'M5 21V4 M5 4c5-3 9 3 14 0v9c-5 3-9-3-14 0',
  target: 'M12 3v4 M12 17v4 M3 12h4 M17 12h4 M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12z',
  list: 'M9 6h11 M9 12h11 M9 18h11 M4 6h.01 M4 12h.01 M4 18h.01',
  tools: 'M14 6a4 4 0 0 0 5 5l-9 9a2.100 2.100 0 0 1-3-3z M14 6a4 4 0 0 1 5-3l-3 3 2 2 3-3',
  help: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M9.500 9.500a2.500 2.500 0 1 1 3.500 2.300c-.800.400-1 1-1 1.700 M12 17h.01',
};
export function icon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg'), path = document.createElementNS(NS, 'path');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', class: 'icon', 'aria-hidden': 'true', focusable: 'false' })) svg.setAttribute(k, v);
  path.setAttribute('d', ICONS[name]);
  path.setAttribute('pathLength', '100'); // lets the stylesheet draw it in
  svg.append(path);
  return svg;
}

const INFO = {
  virustotal: ['VirusTotal', 'Which security vendors flag a domain or IP, plus subdomains.', 'Free, not for business use', 'https://www.virustotal.com/gui/my-apikey'],
  shodan: ['Shodan', 'Open ports and software on an IP address.', 'Free key; host details may need a paid membership', 'https://account.shodan.io/'],
  hunter: ['Hunter', 'Work names, emails and some phone numbers at a company’s domain.', '50 credits a month, 10 contacts per domain', 'https://hunter.io/api-keys'],
  abuseipdb: ['AbuseIPDB', 'How often an IP address has been reported for attacks.', '1,000 checks a day', 'https://www.abuseipdb.com/account/api'],
  greynoise: ['GreyNoise', 'Whether an IP is just scanning the internet or a known service.', 'Free community key, small limit', 'https://viz.greynoise.io/account/api-key'],
  otx: ['AlienVault OTX', 'Threat reports that name a domain or IP.', 'Free', 'https://otx.alienvault.com/api'],
  ipqs: ['IPQualityScore', 'Fraud score for a phone, email or IP, and a phone’s current carrier.', '1,000 lookups a month, 35 a day', 'https://www.ipqualityscore.com/user/settings'],
  urlscan: ['urlscan.io', 'Higher limits for past page scans (turn on “More sources”).', 'Free', 'https://urlscan.io/user/profile/'],
  groq: ['Groq', 'AI review and report drafts. You see what is sent first.', 'Free, rate limited', 'https://console.groq.com/keys'],
};
const DIRECT = new Set(['shodan', 'otx', 'groq']);
const ALL = [...SERVICES, { id: 'groq', store: groqKey, format: /^gsk_[A-Za-z0-9]{20,200}$/, test: async k => { await checkKey(k); return 'The key works.'; } }];

export const savedKeys = () => ALL.filter(s => s.store.get()).length;
export const nameOfService = id => INFO[id][0];

function card(service, changed) {
  const [name, adds, free, url] = INFO[service.id];
  const id = `key-${service.id}`;
  const input = h('input', { id, type: 'password', autocomplete: 'off', spellcheck: false, placeholder: 'Paste your key' });
  const status = h('p', { className: 'key-status', role: 'status' });
  const state = h('span', { className: 'badge' });
  const save = h('button', { type: 'submit', className: 'primary' }, 'Save and test');
  const forget = button('Forget', () => { service.store.clear(); input.value = ''; status.textContent = 'Removed from this tab.'; draw(); changed(); }, 'link', `Forget ${name} key`);
  const draw = () => {
    const on = !!service.store.get();
    state.textContent = on ? 'Saved' : 'Not set';
    state.classList.toggle('on', on);
    forget.hidden = !on;
    input.placeholder = on ? 'A key is saved. Paste to replace it' : 'Paste your key';
  };
  const form = h('form', { className: 'service', onsubmit: async e => {
    e.preventDefault();
    const value = input.value.trim() || service.store.get();
    status.className = 'key-status';
    if (!value) { status.textContent = 'Paste your key first.'; return; }
    if (!service.format.test(value)) { status.classList.add('bad'); status.textContent = `That doesn’t look like a ${name} key.`; return; }
    save.disabled = true; status.textContent = 'Checking…';
    try {
      status.textContent = await service.test(value);
      status.classList.add('good');
      service.store.set(value); input.value = '';
    } catch (err) { status.classList.add('bad'); status.textContent = `${err.message.replace(/\.$/, '')}. Not saved.`; }
    save.disabled = false; draw(); changed();
  } },
    h('header', {}, icon(service.id), h('h3', {}, h('label', { htmlFor: id }, name)), state),
    h('p', {}, adds),
    h('p', { className: 'free' }, `${free}. ${DIRECT.has(service.id) ? 'Asked directly.' : 'Goes through this site’s relay.'}`),
    input,
    h('div', { className: 'row' }, save, link('Get a key', url), forget),
    status);
  draw();
  return { form, draw };
}

/** Builds the panel once. `changed` runs whenever a key is saved or removed. */
export function setupKeys(changed) {
  const cards = ALL.map(s => card(s, changed));
  $('key-list').replaceChildren(...cards.map(c => c.form));
  $('open-keys').prepend(icon('key'));
  $('keys-forget').onclick = () => { for (const s of ALL) s.store.clear(); for (const c of cards) c.draw(); changed(); };
  return () => { for (const c of cards) c.draw(); $('keys').showModal(); };
}
