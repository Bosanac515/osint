// The scope guard: sorts what was found into in scope, needs confirming, or out. When unsure it never says "in".
import { hostOf, ipOf } from './lib.js?v=a6279f825d';

const number = ip => {
  if (!ip.includes(':')) return ip.split('.').reduce((n, part) => n * 256n + BigInt(part), 0n);
  const [head, tail] = ip.split('::'), a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  return [...a, ...Array(ip.includes('::') ? 8 - a.length - b.length : 0).fill('0'), ...b].reduce((n, part) => n * 65536n + BigInt('0x' + part), 0n);
};
const net = (ip, from, to) => ({ v6: ip.includes(':'), from, to });

function rule(line) {
  const [, base, bits] = line.match(/^(.+)\/(\d{1,3})$/) ?? [];
  const cidr = base && ipOf(base);
  if (cidr) {
    const size = cidr.includes(':') ? 128 : 32;
    if (+bits > size) return null;
    const span = 1n << BigInt(size - bits), from = (number(cidr) / span) * span;
    return net(cidr, from, from + span - 1n);
  }
  const [, first, last] = line.match(/^([0-9a-f.:]+)\s*-\s*([0-9a-f.:]+)$/i) ?? [];
  const start = first && ipOf(first), end = start && (ipOf(last) ?? (/^\d{1,3}$/.test(last) && ipOf(start.replace(/\d+$/, last))));
  if (start && end && start.includes(':') === end.includes(':') && number(start) <= number(end)) return net(start, number(start), number(end));
  const ip = ipOf(line);
  if (ip) return net(ip, number(ip), number(ip));
  const under = line.startsWith('*.'), name = hostOf(under ? line.slice(2) : line);
  return name && !/[*\s]/.test(name) ? { name, under } : null;
}

/** One rule per line: a host, *.domain for everything under it, an address, a CIDR block or a range. */
export function parseScope(allowText = '', denyText = '') {
  const bad = [];
  const read = text => text.split(/[\n,;]+/).map(l => l.replace(/#.*/, '').trim()).filter(Boolean).flatMap(l => rule(l) ?? (bad.push(l), []));
  return { allow: read(allowText), deny: read(denyText), bad };
}

const hitsHost = (rules, host) => rules.some(r => r.name && (r.under ? host.endsWith('.' + r.name) : host === r.name));
const hitsIp = (rules, ip) => { const n = number(ip); return rules.some(r => !r.name && r.v6 === ip.includes(':') && n >= r.from && n <= r.to); };

function judge(hosts, ips, { allow, deny }) {
  if (hosts.some(h => hitsHost(deny, h)) || ips.some(ip => hitsIp(deny, ip))) return 'out';
  if (!allow.length) return null;
  const byName = allow.some(r => r.name), byIp = allow.some(r => !r.name);
  const named = hosts.filter(h => hitsHost(allow, h)).length, listed = ips.filter(ip => hitsIp(allow, ip)).length;
  if (!named && !listed) return !byName && !ips.length ? 'check' : 'out'; // only addresses agreed, and this host's address isn't known yet
  // A name in scope on an address that isn't, or the other way round, is how testers end up on someone else's server.
  return (byName && named < hosts.length) || (byIp && listed < ips.length) ? 'check' : 'in';
}

/** 'in', 'check', 'out', or null for findings that aren't a system anyone could test. */
export function scopeOf(f, scope, subject) {
  const own = subject.type === 'ip' ? [subject.value] : [];
  if (['Subdomains', 'Hostnames'].includes(f.group)) return judge([f.value], f.ips ?? own, scope);
  if (f.group === 'Addresses') return judge([subject.value], [f.value], scope);
  if (['Exposed services', 'Possible vulnerabilities'].includes(f.group) && f.ips) return judge(f.hosts ?? [], f.ips, scope);
  if (['Open ports', 'Software'].includes(f.group)) return judge([], own, scope);
  return null;
}
export const scopeOfSubject = ({ type, value }, scope) => (type === 'domain' ? judge([value], [], scope) : type === 'ip' ? judge([], [value], scope) : null);
