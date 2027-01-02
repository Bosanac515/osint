// Reads pasted email headers. Pure logic: nothing here touches the page or the network.
import { ipOf, isPrivateIp, rootOf } from './lib.js?v=040e330f28';

export const MAX_HEADERS = 200000;
const MAX_FIELD = 4000; // one header this long is junk, and some patterns slow to a crawl on it
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
const HIDDEN = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g; // invisible and direction-changing characters
const clean = (s, max = 300) => String(s ?? '').replace(CONTROL, ' ').replace(HIDDEN, '').replace(/\s+/g, ' ').trim().slice(0, max);

/** "=?utf-8?B?...?=" back into text. Anything it can't read stays as written. */
function decode(value) {
  return value.replace(/\?=\s+=\?/g, '?==?').replace(/=\?([\w-]+)(?:\*[\w-]+)?\?([bq])\?([^?\s]*)\?=/gi, (word, charset, how, data) => {
    try {
      const raw = how.toLowerCase() === 'b' ? atob(data) : data.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      return new TextDecoder(charset).decode(Uint8Array.from(raw, c => c.charCodeAt(0)));
    } catch { return word; }
  });
}

/** Header lines with their folded continuations joined, up to the first blank line. */
function fields(raw) {
  const out = [];
  for (const line of raw.slice(0, MAX_HEADERS).replace(/^\s+/, '').split(/\r?\n/)) {
    if (!line.trim()) break;
    if (/^[ \t]/.test(line) && out.length) { out.at(-1).value += ' ' + line.trim(); continue; }
    const [, name, value] = line.match(/^([!-9;-~]+):[ \t]*(.*)$/) ?? [];
    if (name) out.push({ name: name.toLowerCase(), value });
  }
  return out.map(f => ({ name: f.name, value: f.value.slice(0, MAX_FIELD) }));
}

function address(value) {
  if (!value) return null;
  const text = decode(value);
  const found = text.match(/<([^<>\s]+@[^<>\s]+)>\s*$/)?.[1] ?? text.match(/[^\s<>",;:()]+@[^\s<>",;:()]+/)?.[0];
  if (!found) return null;
  const at = found.lastIndexOf('@'), domain = clean(found.slice(at + 1).toLowerCase().replace(/[.>\]]+$/, ''), 253);
  const name = clean(text.replace(/<[^<>]*>\s*$/, '').replace(/^\s*"|"\s*$/g, ''), 120);
  return { name: name === found ? '' : name, address: clean(found, 320), domain, raw: text };
}

const publicIp = text => { const ip = ipOf(text); return ip && !isPrivateIp(ip) ? ip : null; };

function hop(value) {
  const cut = value.lastIndexOf(';'), route = cut < 0 ? value : value.slice(0, cut);
  const sender = route.split(/\sby\s/)[0];
  const ips = [...sender.matchAll(/[[(](?:IPv6:)?([0-9a-f.:]{3,45})[\])]/gi)].map(m => ipOf(m[1])).filter(Boolean);
  const time = cut < 0 ? NaN : Date.parse(value.slice(cut + 1).replace(/\([^)]*\)/g, '').trim());
  return { from: clean(route.match(/^\s*from\s+([^\s;()]+)/i)?.[1], 253), by: clean(route.match(/(?:^|\s)by\s+([^\s;()]+)/i)?.[1], 253), ip: ips.find(publicIp) ?? ips[0] ?? '', time: Number.isNaN(time) ? null : time };
}

function authentication(value, spfLine) {
  const out = { by: '', spf: null, dkim: null, dmarc: null };
  if (value) {
    const head = value.split(';')[0];
    if (!head.includes('=')) out.by = clean(head, 120);
    for (const [, method, result] of value.matchAll(/(?<![\w.-])(spf|dkim|dmarc)\s*=\s*([a-z]+)/gi)) {
      const key = method.toLowerCase(), said = result.toLowerCase();
      if (!out[key] || said === 'pass') out[key] = said; // one good DKIM signature is enough
    }
  }
  out.spf ??= spfLine?.match(/^\s*([a-z]+)/i)?.[1]?.toLowerCase() ?? null;
  out.signed = [...(value ?? '').matchAll(/header\.(?:d|i)=@?([a-z0-9._-]+)/gi)].map(m => m[1].toLowerCase());
  return out;
}

const warn = (level, text) => ({ level, text });
const root = domain => (domain.includes('.') ? rootOf(domain) : domain);

export function readHeaders(raw) {
  const list = fields(String(raw ?? ''));
  const first = name => list.find(f => f.name === name)?.value;
  if (!first('from') && !first('received')) return { error: 'Those don’t look like email headers. Copy the whole “original” or “source” view of the message.' };

  const from = address(first('from')), replyTo = address(first('reply-to')), returnPath = address(first('return-path'));
  const subject = clean(decode(first('subject') ?? ''));
  const hops = list.filter(f => f.name === 'received').map(f => hop(f.value)).reverse().slice(0, 40);
  hops.forEach((h, i) => { h.delay = i && h.time != null && hops[i - 1].time != null ? Math.round((h.time - hops[i - 1].time) / 1000) : null; });
  const auth = authentication(first('authentication-results'), first('received-spf'));
  const origin = hops.map(h => publicIp(h.ip ?? '')).find(Boolean) ?? null;

  const warnings = [];
  const failed = r => r && !['pass', 'none', 'neutral', 'bestguesspass'].includes(r);
  if (failed(auth.dmarc)) warnings.push(warn('High', `DMARC ${auth.dmarc}: the sender’s domain doesn’t vouch for this message.`));
  if (failed(auth.spf)) warnings.push(warn('Medium', `SPF ${auth.spf}: it came from a server the domain doesn’t list.`));
  if (failed(auth.dkim)) warnings.push(warn('Medium', `DKIM ${auth.dkim}: the signature didn’t check out.`));
  if (!auth.spf && !auth.dkim && !auth.dmarc) warnings.push(warn('Medium', 'No authentication results here, so nothing shows the sender is real.'));
  if (from) {
    const shown = from.name.match(/[^\s<>"()]+@([a-z0-9.-]+\.[a-z]{2,})/i)?.[1]?.toLowerCase();
    if (shown && root(shown) !== root(from.domain)) warnings.push(warn('High', `The sender’s name shows an address at ${shown}, but the real address is at ${from.domain}.`));
    if (/(^|\.)xn--|[^\x00-\x7f]/.test(from.domain)) warnings.push(warn('High', `The sender’s domain uses unusual letters that can imitate another: ${from.domain}.`));
    if (replyTo && root(replyTo.domain) !== root(from.domain)) warnings.push(warn('Medium', `Replies go to ${replyTo.domain}, not ${from.domain}.`));
    if (returnPath && root(returnPath.domain) !== root(from.domain)) warnings.push(warn('Note', `Bounces go to ${returnPath.domain}. Mailing services do this too.`));
    if (auth.dkim === 'pass' && auth.signed.length && !auth.signed.some(d => root(d) === root(from.domain))) warnings.push(warn('Note', `The signature is from ${auth.signed[0]}, not ${from.domain}.`));
  }
  if ([from?.raw, decode(first('subject') ?? '')].some(s => s && s.search(HIDDEN) >= 0)) warnings.push(warn('Medium', 'The name or subject holds invisible or direction-changing characters.'));

  const domains = [...new Set([from?.domain, replyTo?.domain, returnPath?.domain, ...auth.signed].filter(d => d && /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(d)).map(root))];
  const ips = [...new Set(hops.map(h => publicIp(h.ip ?? '')).filter(Boolean))];
  const strip = a => a && { name: a.name, address: a.address, domain: a.domain };
  return { from: strip(from), replyTo: strip(replyTo), returnPath: strip(returnPath), subject, date: clean(first('date'), 80), hops, auth, origin, warnings, domains, ips };
}

/** What the AI gets: the sending side only. The recipient, the body and the receiving servers stay here. */
export function headerRequest(r) {
  const noUser = s => String(s ?? '').replace(/[^\s<>"@]+@/g, 'user@');
  return JSON.stringify({
    from: r.from && { name: noUser(r.from.name), domain: r.from.domain }, reply_to_domain: r.replyTo?.domain, return_path_domain: r.returnPath?.domain,
    subject: noUser(r.subject), spf: r.auth.spf, dkim: r.auth.dkim, dmarc: r.auth.dmarc, dkim_signed_by: r.auth.signed.slice(0, 5),
    sent_through: r.hops.slice(0, 5).map(h => ({ server: h.from, ip: h.ip })), findings: r.warnings.map(w => w.text),
  }, null, 1);
}

const VERDICTS = ['likely_phishing', 'suspicious', 'no_clear_signs'];
/** The model's reply is untrusted: a known verdict and short plain text, nothing else. */
export function readHeaderReply(text) {
  const reply = JSON.parse(text);
  const list = v => (Array.isArray(v) ? v : []).slice(0, 5).map(s => clean(s)).filter(Boolean);
  return { verdict: VERDICTS.includes(reply.verdict) ? reply.verdict : 'suspicious', reasons: list(reply.reasons), next: list(reply.next) };
}
