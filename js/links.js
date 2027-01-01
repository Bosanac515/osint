// Hand-picked tools that accept a prefilled query.
// Slots: {q} what was typed, {c} the person's company, {n} a US or Canada phone number. A link is hidden when its slot is empty.
// touches: true means the tool itself may contact the target, so the visit can show up in their logs.
const g = (q, extra = '') => `https://www.google.com/search?q=${q}${extra}`;
const T = (types, step, name, about, url, flags = '') => ({
  id: name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), types: types.split(' '), step, name, about, url,
  touches: /touches/.test(flags), login: /login/.test(flags), cost: /paid/.test(flags) ? 'paid' : /freemium/.test(flags) ? 'freemium' : 'free',
});

export const LINKS = [
  // Company
  T('company', 'Records', 'EDGAR full-text search', 'Every SEC filing that mentions them', 'https://www.sec.gov/edgar/search/#/q=%22{q}%22'),
  T('company', 'Records', 'OpenCorporates', 'Company registrations worldwide', 'https://opencorporates.com/companies?q={q}', 'freemium'),
  T('company', 'Records', 'Companies House', 'UK filings, officers and owners', 'https://find-and-update.company-information.service.gov.uk/search?q={q}'),
  T('company', 'Records', 'CourtListener', 'US federal court cases', 'https://www.courtlistener.com/?q=%22{q}%22'),
  T('company', 'Records', 'ProPublica Nonprofits', 'Tax filings of US nonprofits', 'https://projects.propublica.org/nonprofits/search?q={q}'),
  T('company', 'Infrastructure', 'Hurricane Electric BGP', 'Networks registered to them', 'https://bgp.he.net/search?search%5Bsearch%5D={q}&commit=Search'),
  T('company', 'Infrastructure', 'ARIN Whois', 'North American IP ranges under their name', 'https://search.arin.net/rdap/?query={q}*'),
  T('company', 'Infrastructure', 'Certificates by organization', 'Certificates issued to the company name', 'https://crt.sh/?O={q}'),
  T('company', 'Infrastructure', 'Shodan by organization', 'Exposed hosts on their networks', 'https://www.shodan.io/search?query=org%3A%22{q}%22', 'login freemium'),
  T('company', 'People and tech', 'LinkedIn company', 'Staff, offices and job titles', 'https://www.linkedin.com/search/results/companies/?keywords={q}', 'login'),
  T('company', 'People and tech', 'Job ads', 'Openings that name the tools they run', g('%22{q}%22+(site%3Agreenhouse.io+OR+site%3Alever.co+OR+site%3Amyworkdayjobs.com)')),
  T('company', 'People and tech', 'Crunchbase', 'Funding and acquisitions', 'https://www.crunchbase.com/textsearch?q={q}', 'login freemium'),
  T('company', 'People and tech', 'Google Patents by owner', 'Patents they hold', 'https://patents.google.com/?assignee={q}'),
  T('company', 'News', 'Google News', 'Recent coverage', 'https://news.google.com/search?q=%22{q}%22'),
  T('company', 'Exposure', 'Public PDFs', 'Documents that mention them', g('%22{q}%22+filetype%3Apdf')),
  T('company', 'Exposure', 'GitHub code by name', 'Code that mentions them', 'https://github.com/search?type=code&q=%22{q}%22', 'login'),

  // Domain
  T('domain', 'Infrastructure', 'Shodan', 'Exposed services on their hosts', 'https://www.shodan.io/search?query=hostname%3A{q}', 'login freemium'),
  T('domain', 'Infrastructure', 'Censys', 'Hosts and certificates', 'https://platform.censys.io/search?q={q}', 'login freemium'),
  T('domain', 'Infrastructure', 'SecurityTrails', 'DNS history', 'https://securitytrails.com/domain/{q}/dns', 'login freemium'),
  T('domain', 'Infrastructure', 'ICANN Lookup', 'Registration record for any ending', 'https://lookup.icann.org/en/lookup?name={q}'),
  T('domain', 'Infrastructure', 'DNSViz', 'Checks the DNSSEC chain', 'https://dnsviz.net/d/{q}/dnssec/', 'touches'),
  T('domain', 'Infrastructure', 'MXToolbox', 'Mail setup and blocklists', 'https://mxtoolbox.com/SuperTool.aspx?action=mx%3A{q}', 'touches freemium'),
  T('domain', 'Website', 'urlscan.io', 'Past scans, screenshots and scripts', 'https://urlscan.io/search/#page.domain%3A{q}'),
  T('domain', 'Website', 'BuiltWith', 'What the site is built on', 'https://builtwith.com/{q}', 'freemium'),
  T('domain', 'Website', 'Wayback Machine', 'Old versions of the site', 'https://web.archive.org/web/*/{q}'),
  T('domain', 'Website', 'Wayback URL list', 'Every address the archive has seen', 'https://web.archive.org/cdx/search/cdx?url={q}&matchType=domain&collapse=urlkey&fl=original&limit=5000'),
  T('domain', 'Website', 'Mozilla Observatory', 'Grades their security headers', 'https://developer.mozilla.org/en-US/observatory/analyze?host={q}', 'touches'),
  T('domain', 'Website', 'SSL Labs', 'Grades their TLS, kept off the public board', 'https://www.ssllabs.com/ssltest/analyze.html?d={q}&hideResults=on', 'touches'),
  T('domain', 'Exposure', 'Login pages', 'Sign-in pages Google has indexed', g('site%3A{q}+(inurl%3Alogin+OR+inurl%3Asignin+OR+inurl%3Aadmin)')),
  T('domain', 'Exposure', 'Indexed documents', 'Office files and PDFs on their site', g('site%3A{q}+(filetype%3Apdf+OR+filetype%3Axlsx+OR+filetype%3Adocx+OR+filetype%3Apptx)')),
  T('domain', 'Exposure', 'GitHub code', 'Code that mentions the domain', 'https://github.com/search?type=code&q=%22{q}%22', 'login'),
  T('domain', 'Exposure', 'grep.app', 'Fast search over public repositories', 'https://grep.app/search?q={q}'),
  T('domain', 'Exposure', 'Postman', 'Public API collections', 'https://www.postman.com/search?q={q}'),
  T('domain', 'Exposure', 'GrayhatWarfare', 'Files in open cloud buckets', 'https://buckets.grayhatwarfare.com/files?keywords={q}', 'login freemium'),
  T('domain', 'Exposure', 'LeakIX', 'Known misconfigurations', 'https://leakix.net/domain/{q}', 'freemium login'),
  T('domain', 'Reputation', 'VirusTotal', 'Reputation, subdomains and related files', 'https://www.virustotal.com/gui/domain/{q}'),
  T('domain', 'Reputation', 'AlienVault OTX', 'Threat reports that name it', 'https://otx.alienvault.com/indicator/domain/{q}'),
  T('domain', 'Email', 'Hunter', 'Public addresses and their format', 'https://hunter.io/search/{q}', 'login freemium'),
  T('domain email', 'Email', 'Intelligence X', 'Leaks and archives, the home of Phonebook', 'https://intelx.io/?s={q}', 'login paid'),

  // Email
  T('email', 'Breaches', 'Have I Been Pwned', 'Which breaches include this address', 'https://haveibeenpwned.com/account/{q}'),
  T('email', 'Footprint', 'Epieos', 'Accounts tied to the address', 'https://epieos.com/?q={q}&t=email', 'freemium'),
  T('email', 'Footprint', 'GitHub commits', 'Public commits made with it', 'https://github.com/search?type=commits&q=author-email%3A{q}', 'login'),
  T('email', 'Footprint', 'OpenPGP keys', 'Public encryption keys', 'https://keys.openpgp.org/search?q={q}'),
  T('email', 'Footprint', 'Exact match on Google', 'Pages that show this address', g('%22{q}%22')),

  // Username
  T('username', 'Sweep', 'WhatsMyName', 'Checks hundreds of sites at once', 'https://whatsmyname.app/?q={q}'),
  T('username', 'Sweep', 'Instant Username', 'Fast availability check', 'https://instantusername.com/?q={q}'),
  T('username', 'Sweep', 'Exact handle on Google', 'Pages that show this handle', g('%22{q}%22')),
  T('username', 'Security community', 'HackerOne', 'Bug bounty profile', 'https://hackerone.com/{q}'),
  T('username', 'Security community', 'Docker Hub', 'Published images', 'https://hub.docker.com/u/{q}'),
  T('username', 'Security community', 'PyPI', 'Published Python packages', 'https://pypi.org/user/{q}/'),
  T('username', 'Social', 'X', 'Profile', 'https://x.com/{q}', 'login'),
  T('username', 'Social', 'Instagram', 'Profile', 'https://www.instagram.com/{q}/', 'login'),
  T('username', 'Social', 'TikTok', 'Videos', 'https://www.tiktok.com/@{q}'),
  T('username', 'Social', 'Twitch', 'Streams', 'https://www.twitch.tv/{q}'),
  T('username', 'Social', 'Steam', 'Gaming profile with this custom address', 'https://steamcommunity.com/id/{q}'),
  T('username', 'Security community', 'TryHackMe', 'Training profile', 'https://tryhackme.com/p/{q}'),
  T('username', 'Social', 'Reddit', 'Posts and comments', 'https://www.reddit.com/user/{q}'),
  T('username', 'Social', 'YouTube', 'Channel', 'https://www.youtube.com/@{q}'),
  T('username', 'Social', 'Medium', 'Articles', 'https://medium.com/@{q}'),
  T('username', 'Social', 'Mastodon', 'Profile on the largest server', 'https://mastodon.social/@{q}'),

  // IP
  T('ip', 'Exposure', 'Shodan host', 'Ports, banners and history', 'https://www.shodan.io/host/{q}', 'freemium'),
  T('ip', 'Exposure', 'Censys host', 'Services and certificates', 'https://platform.censys.io/hosts/{q}', 'login freemium'),
  T('ip', 'Reputation', 'GreyNoise', 'Whether it scans the internet', 'https://viz.greynoise.io/ip/{q}', 'freemium'),
  T('ip', 'Reputation', 'AbuseIPDB', 'Abuse reports', 'https://www.abuseipdb.com/check/{q}'),
  T('ip', 'Reputation', 'VirusTotal IP', 'Reputation and hosted domains', 'https://www.virustotal.com/gui/ip-address/{q}'),
  T('ip', 'Reputation', 'Cisco Talos', 'Mail and web reputation', 'https://talosintelligence.com/reputation_center/lookup?search={q}'),
  T('ip', 'Network', 'bgp.tools', 'Who announces the network', 'https://bgp.tools/search?q={q}'),
  T('ip', 'Network', 'ViewDNS reverse IP', 'Other sites on the address', 'https://viewdns.info/reverseip/?host={q}&t=1', 'freemium'),

  // Person: a guided path, one step at a time
  T('person', '1. Confirm who they are', 'LinkedIn people', 'Current role and employer', 'https://www.linkedin.com/search/results/people/?keywords={q}', 'login'),
  T('person', '1. Confirm who they are', 'LinkedIn through Google', 'Public profile without signing in', g('site%3Alinkedin.com%2Fin+%22{q}%22')),
  T('person', '1. Confirm who they are', 'Name with company', 'Pages that name both', g('%22{q}%22+%22{c}%22')),
  T('person', '2. Company roles', 'Employer record', 'Registration of the company you named', 'https://opencorporates.com/companies?q={c}', 'freemium'),
  T('person', '2. Company roles', 'Company officers', 'Director and officer records', 'https://opencorporates.com/officers?q={q}', 'freemium'),
  T('person', '2. Company roles', 'UK officers', 'Companies House appointments', 'https://find-and-update.company-information.service.gov.uk/search/officers?q={q}'),
  T('person', '2. Company roles', 'EDGAR mentions', 'SEC filings that name them', 'https://www.sec.gov/edgar/search/#/q=%22{q}%22'),
  T('person', '3. Published work', 'Google Scholar', 'Papers', 'https://scholar.google.com/scholar?q=%22{q}%22'),
  T('person', '3. Published work', 'ORCID', 'Researcher record', 'https://orcid.org/orcid-search/search?searchQuery={q}'),
  T('person', '3. Published work', 'GitHub people', 'Developer accounts', 'https://github.com/search?type=users&q={q}'),
  T('person', '3. Published work', 'Patents by inventor', 'Patents that name them', 'https://patents.google.com/?inventor={q}'),
  T('person', '3. Published work', 'News mentions', 'Recent coverage', 'https://news.google.com/search?q=%22{q}%22'),
  T('person', '3. Published work', 'Conference talks', 'Recorded talks', 'https://www.youtube.com/results?search_query=%22{q}%22+talk'),
  // Phone. No reverse-lookup sites here: they sell names and home addresses.
  T('phone', '1. See what others say', 'Exact number', 'Pages that print this number', g('%22{q}%22')),
  T('phone', '1. See what others say', '800notes', 'Caller comments by number', 'https://800notes.com/Phone.aspx/1-{n}'),
  T('phone', '1. See what others say', 'Scam mentions', 'The number next to the word scam', g('%22{q}%22+scam')),
  T('phone', '2. Report it', 'ReportFraud (FTC)', 'Report a scam call or text', 'https://reportfraud.ftc.gov/'),
  T('phone', '2. Report it', 'FCC complaint', 'Report unwanted or faked calls', 'https://consumercomplaints.fcc.gov/'),
];
