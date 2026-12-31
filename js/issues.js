// What a finding means, in plain words. Findings carry issue ids; this turns them into observations.
// `p` is how soon to look, not a severity score: nothing here has been tested against the target.
export const ISSUES = {
  takeover: { p: 'High', title: 'A subdomain might be open to takeover', why: 'It points to a cloud service name that no longer exists. If someone else can claim that name, they control what the subdomain shows.', check: 'Ask the provider or client whether the missing service name can still be claimed. Don’t claim it without written approval.', fix: 'Delete the DNS record, or restore the service it points to.' },
  kev: { p: 'High', title: 'Software here matches vulnerabilities attackers already use', why: 'The version shown to the internet matches flaws on CISA’s list of vulnerabilities used in real attacks.', check: 'Confirm the installed version and patch level. Version banners often miss fixes that were applied without a version change.', fix: 'Update the software, or take the service off the internet.' },
  'risky-port': { p: 'High', title: 'Admin or database services are open to the internet', why: 'Remote desktop, file sharing and database services are common ways in, and rarely need to be public.', check: 'Confirm the port still answers and who can sign in.', fix: 'Put the service behind a VPN or limit it to known addresses.' },
  'spf-open': { p: 'High', title: 'The mail policy lets any server send as this domain', why: 'The SPF record ends in “+all”, which approves every server on the internet.', check: 'Read the SPF record and test with a message in scope.', fix: 'List the real senders and end the record with “-all” or “~all”.' },
  'dmarc-missing': { p: 'Medium', title: 'Nothing stops email that impersonates this domain', why: 'There’s no DMARC record, so receivers aren’t told to block messages that fake this domain.', check: 'Confirm with a spoofed test message if phishing is in scope.', fix: 'Publish a DMARC record, watch the reports, then move to “quarantine” or “reject”.' },
  'dmarc-none': { p: 'Medium', title: 'Impersonated email is reported but still delivered', why: 'DMARC is set to “none”, which only watches.', check: 'Confirm with a spoofed test message if phishing is in scope.', fix: 'Move the policy to “quarantine”, then “reject”.' },
  'spf-missing': { p: 'Medium', title: 'No list of approved mail senders', why: 'Without an SPF record, receivers can’t tell which servers may send for this domain.', check: 'Confirm that the domain is meant to send email.', fix: 'Publish an SPF record. A domain that never sends mail should use “v=spf1 -all”.' },
  'cve-likely': { p: 'Medium', title: 'Software here matches vulnerabilities likely to be attacked', why: 'The version shown to the internet matches flaws with a high chance of attack in the next 30 days, by EPSS score.', check: 'Confirm the installed version and patch level.', fix: 'Update the software, or take the service off the internet.' },
  dangling: { p: 'Medium', title: 'DNS points to names that no longer exist', why: 'Leftover records show how systems are put together, and some can be claimed by others.', check: 'Find out who owns the missing name and whether it can be registered.', fix: 'Delete the unused records.' },
  nonprod: { p: 'Medium', title: 'Test or older systems look public', why: 'Staging, development and legacy hosts tend to have weaker sign-ins and older software.', check: 'Open each one, if in scope, and see whether it asks for a sign-in.', fix: 'Limit these hosts to staff networks, or shut them down.' },
  'lookalike-mail': { p: 'Medium', title: 'Lookalike domains are set up for email', why: 'Domains that look like this one can receive mail and may be used for phishing. Some may belong to the company or be unrelated.', check: 'Ask the client which ones they own.', fix: 'Report abusive ones, block them at the mail gateway and register the closest matches.' },
  'internal-ip': { p: 'Low', title: 'Internal addresses are visible in public DNS', why: 'Public names point to private addresses, which reveals how the internal network is laid out.', check: 'Compare the names and ranges with the scope.', fix: 'Move internal names to an internal DNS zone.' },
  'spf-many': { p: 'Low', title: 'The approved sender list may fail', why: 'SPF allows 10 lookups. Past that, receivers can treat the whole record as broken.', check: 'Count the lookups with an SPF checker.', fix: 'Remove senders that are no longer used.' },
  'dkim-weak': { p: 'Low', title: 'An email signing key is short', why: 'A 1024-bit key is below today’s 2048-bit recommendation.', check: 'Read the DKIM record.', fix: 'Replace it with a 2048-bit key.' },
  expiring: { p: 'Low', title: 'The domain registration ends soon', why: 'If a registration lapses, someone else can register the domain and receive its email.', check: 'Confirm that auto-renew is on.', fix: 'Renew it and turn on auto-renew.' },
  direct: { p: 'Note', title: 'Some hosts aren’t behind the CDN', why: 'Other hosts here are shielded by a content delivery network. These answer directly, so traffic to them skips its filters.', check: 'See whether they serve the same site as the shielded ones.', fix: 'Route them through the CDN, or limit who can connect.' },
  remote: { p: 'Note', title: 'Sign-in and remote access hosts are easy to find', why: 'These are normal to have, and they’re the first places attackers try stolen passwords.', check: 'Check for multi-factor sign-in and current software, if in scope.', fix: 'Require multi-factor sign-in and keep them patched.' },
  incident: { p: 'Note', title: 'A cybersecurity incident was reported to the SEC', why: 'The company told investors about an incident in an 8-K filing.', check: 'Read the filing for the systems and dates involved.', fix: '' },
  breach: { p: 'Note', title: 'This service has been breached before', why: 'Have I Been Pwned lists a past breach of accounts on this domain’s own service.', check: 'Read what was exposed and when.', fix: 'Reset affected passwords if that hasn’t been done.' },
  'phone-onering': { p: 'High', title: 'This area code is used in call-back scams', why: 'It looks like a US number, but calling it back can cost international rates.', check: 'Don’t call back unless you know someone there.', fix: 'If you were billed, dispute it with your phone company.' },
  'phone-premium': { p: 'High', title: 'Calling this number costs money', why: '900 numbers are premium-rate lines.', check: 'Don’t call it unless you meant to pay.', fix: '' },
  'phone-reported': { p: 'Medium', title: 'People have reported calls from this number', why: 'Reports aren’t checked, and scammers fake caller ID, so the real owner may have nothing to do with it.', check: 'Don’t call back. Find the organisation’s number on its own website and call that.', fix: 'Report a bad call at reportfraud.ftc.gov or consumercomplaints.fcc.gov.' },
  'phone-unassigned': { p: 'Medium', title: 'This number may not exist', why: 'No company is listed as holding it. A call showing this number was probably faked.', check: 'Treat the caller as unknown.', fix: '' },
  'phone-voip': { p: 'Note', title: 'This looks like an internet phone number', why: 'They are cheap and quick to get, so scammers like them. Plenty of real people and businesses use them too.', check: 'Confirm who is calling another way.', fix: '' },
  'ip-abuse': { p: 'Medium', title: 'This address has been reported for attacks', why: 'Other networks reported it, or it was seen probing the internet in harmful ways.', check: 'See when and what was reported, and whether the address still belongs to the same owner.', fix: 'If it’s yours, look for a compromised system behind it.' },
  'fraud-score': { p: 'Medium', title: 'A fraud scoring service rates this as risky', why: 'It is an estimate from one company, and it can be wrong.', check: 'Confirm another way before you act on it.', fix: '' },
  'caa-missing': { p: 'Note', title: 'Any certificate authority can issue for this domain', why: 'A CAA record limits who can issue certificates. There isn’t one.', check: '', fix: 'Add a CAA record naming the authorities in use.' },
};
const RANK = ['High', 'Medium', 'Low', 'Note'];

/** Groups the findings still in play by what they mean, most urgent first. */
export function observations(findings, dismissed = new Set()) {
  const byIssue = new Map();
  for (const f of findings) if (!f.aside && f.scope !== 'out') for (const id of f.issues ?? []) byIssue.set(id, [...(byIssue.get(id) ?? []), f]);
  return [...byIssue].filter(([id]) => ISSUES[id] && !dismissed.has(id)).map(([id, evidence]) => ({ id, ...ISSUES[id], evidence }))
    .sort((a, b) => RANK.indexOf(a.p) - RANK.indexOf(b.p) || Object.keys(ISSUES).indexOf(a.id) - Object.keys(ISSUES).indexOf(b.id));
}

const RISKY = { 21: 'FTP', 23: 'Telnet', 135: 'Windows RPC', 139: 'NetBIOS', 445: 'Windows file sharing', 1433: 'SQL Server', 1521: 'Oracle', 2375: 'Docker', 3306: 'MySQL', 3389: 'Remote Desktop', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'Windows remote management', 6379: 'Redis', 9200: 'Elasticsearch', 10250: 'Kubernetes', 11211: 'Memcached', 27017: 'MongoDB' };
const COMMON = { 22: 'SSH', 25: 'Mail', 53: 'DNS', 80: 'Web', 110: 'POP mail', 143: 'IMAP mail', 443: 'Secure web', 465: 'Mail', 587: 'Mail', 993: 'IMAP mail', 995: 'POP mail', 8080: 'Web', 8443: 'Secure web' };
export const describePort = port => ({ name: RISKY[port] ?? COMMON[port] ?? 'Unknown service', issues: RISKY[port] ? ['risky-port'] : [] });

const word = list => new RegExp(`(^|[.-])(${list})\\d*([.-]|$)`);
const NONPROD = word('dev|develop|staging|stage|stg|test|testing|uat|qa|sandbox|demo|preprod|beta|old|legacy|backup|bak');
const REMOTE = word('vpn|sslvpn|remote|citrix|rdweb|rds|anyconnect|globalprotect|sso|adfs|owa|webmail|bastion|jump');
export function issuesFromName(host, root) {
  const label = host === root ? '' : host.slice(0, -root.length - 1);
  return [NONPROD.test(label) && 'nonprod', REMOTE.test(label) && 'remote'].filter(Boolean);
}
