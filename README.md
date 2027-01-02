# BosaTek OSINT

One search for public information on a company, domain, email, username or IP address, plus a directory of free research tools. Live at [osint.bosatek.com](https://osint.bosatek.com).

It's a static site with no build step, no accounts and no dependencies. One small optional relay handles sources that refuse browsers.

## What it does

- **Lookups** run from the visitor's own browser: certificate logs, DNS, domain registries, SEC filings, Wikidata, GLEIF, Shodan InternetDB, RIPEstat and more. Results from several sources are merged.
- **What stands out** explains the findings in plain language: why it matters, how to confirm it and how to fix it.
- **Usernames** are checked on 27 sites through their public APIs, with copyable commands for running [Tookie](https://github.com/alfredredbird/tookie-osint) yourself.
- **Deep check** looks at live hosts, leftover DNS records that could be taken over, open services, possible CVEs ranked by CISA's known-exploited list and EPSS, mail signing keys and lookalike domains. It compares each host with a made-up name so wildcard DNS doesn't pass as a finding. It never connects to the target, but DNS questions can reach the target's name servers.
- **How to use** in the top menu walks a first-time visitor through it.
- **Write it up** builds a report you can edit and download as Word, PDF, Markdown, CSV, JSON or a host list. Several targets can go in one report.
- **CDN notices** say when hosts sit behind a shared network such as Cloudflare or CloudFront, and leave out the ports and software seen there.
- **Scope** takes the names and addresses you're allowed to test. Anything else is marked and kept out of observations, AI and host lists, and mismatches between a name and its address are flagged to confirm.
- **Compare with an old report** shows what's new, gone or changed. Sources that didn't run both times are ignored, so an outage doesn't look like a change.
- **Phone numbers** (US and Canada): likely line type including VoIP, the company holding the number block, city, and FCC and FTC scam reports. The FCC is asked for the number, the relay gets the first six digits, and the FTC files are checked in your browser. It never looks up who owns a number.
- **People:** ORCID, Wikidata and GitHub matches, each kept separate, with ones mentioning the company first. No home addresses or relatives.
- **Email headers:** paste them to see the path a message took, SPF, DKIM and DMARC results and disguised senders. Read in your browser; AI is a separate button, and the recipient is never sent.
- **Photo details:** camera, time and location from a JPEG, HEIC, PNG, WebP or TIFF. The file is never uploaded.
- **Connection map:** how names, addresses and networks link up, downloadable as SVG.
- **Challenges:** eight short practice puzzles, with progress saved in the browser.
- **More sources** (off by default) adds urlscan (last 30 days) and Microsoft 365 setup, through the relay.
- **API keys** (optional): visitors save their own VirusTotal, Shodan, Hunter, AbuseIPDB, GreyNoise, AlienVault OTX, IPQualityScore, urlscan and Groq keys, each with a tester. A saved key is used in every lookup it fits, unless “Links only” is on. Work contacts from Hunter are never sent to the AI, and an owner name from IPQualityScore is never shown.
- **On a phone:** a bottom bar, a slide-up menu of icon tiles and animated icons, all still if the device asks for reduced motion.
- **Links only** mode asks no outside service until you click something. Use it for client work.
- **Open elsewhere** lists tools with the query already filled in, marked when a tool may contact the target.
- **Email format finder** works out a pattern from examples you paste, then builds addresses for a list of names.
- **Bulk check** runs the free sources on up to 25 domains or IP addresses, then writes them up as one report in Word, PDF, web page, Markdown, CSV, JSON or a host list.
- **Case file** keeps pinned findings and notes in the browser and exports Markdown.
- **AI** (optional) uses the visitor's own free Groq key to flag likely false positives, judge email headers and draft the report summary. It never removes anything, and figures or hosts it makes up are pointed out.

People are never looked up automatically. Person mode is a list of links to work through by hand.

## Security

- The page policy allows scripts from this site only, blocks HTML injection with Trusted Types, and lists every host the page may contact.
- Searches never go in the address bar, page title or this site's logs. The services listed under a result do receive the query.
- API keys live in `sessionStorage` for the current tab. Shodan, AlienVault OTX and Groq are asked directly; the others refuse browsers, so the key passes through the relay.
- For AI, the exact request is shown before it's sent. In reviews and drafts the target's name is swapped for a stand-in.
- AI replies are treated as untrusted: unknown ids, tools and verdicts are dropped, and text is never rendered as HTML.

- The relay in `worker/` is a Cloudflare Worker at `/relay`. It builds each address from a fixed list, so it can't be used as an open proxy. It answers this site only, allows about 18 requests a minute per visitor (room for three full domain lookups), and writes no logs. Phone lookups use it too, for the first six digits of a number. The search and any key travel in the request body, not this site's address.

## Work on it

```
npm test                 # Node 22 or later, nothing to install
npm run stamp            # after changing js/ or style.css, so visitors get matching files
python3 -m http.server   # then open http://localhost:8000
```

To add a source, edit `js/sources.js` (or `js/deep.js` for the deep check) and add its host to `connect-src` in `index.html`. To add a prefilled link, edit `js/links.js`. The wording of each observation is in `js/issues.js`. After changing `worker/relay.js`, deploy it with `npx wrangler deploy` from `worker/`; pushing to GitHub doesn't update it. To refresh the directory, run `node scripts/build-tools.mjs arf.json` with the latest file from the OSINT Framework.

GitHub Actions runs the tests on every push and checks the directory's links and refreshes the CISA list every Monday. A tool is hidden after its page is missing or up for sale two weeks in a row, and GitHub tools that are archived or three years without an update are labelled.

## Data terms

Shodan InternetDB is free to use at work, but not inside a product you charge for. Keep this site free, or license that data first. Each keyed service has its own terms; use work contacts only for testing you're authorized to do. Breach data is from [Have I Been Pwned](https://haveibeenpwned.com) (CC BY 4.0).

VirusTotal's free keys aren't allowed for business work.

## What's allowed

Lookups here read public records and DNS. Scanning, signing in to or testing a system needs its owner's written permission. To check a site you own up close, use [Outpost](https://github.com/Bosanac515/outpost) and paste in the host list from this site.

## Credits

Code is MIT licensed. The directory is adapted from the [OSINT Framework](https://github.com/lockfale/OSINT-Framework) by Justin Nordine (MIT). Fonts are Atkinson Hyperlegible Next and Mono by the Braille Institute (SIL OFL). See `LICENSE` and `fonts/OFL.txt`.
