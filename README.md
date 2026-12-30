# BosaTek OSINT

One search for public information on a company, domain, email, username or IP address, plus a directory of free research tools. Live at [osint.bosatek.com](https://osint.bosatek.com).

It's a static site with no build step, no server, no accounts and no dependencies.

## What it does

- **Lookups** run from the visitor's own browser: certificate logs, DNS, domain registries, SEC filings, Wikidata, GLEIF, Shodan InternetDB, RIPEstat and more. Results from several sources are merged.
- **What stands out** explains the findings in plain language: why it matters, how to confirm it and how to fix it.
- **Deep check** looks at live hosts, leftover DNS records that could be taken over, open services, possible CVEs ranked by CISA's known-exploited list and EPSS, mail signing keys and lookalike domains. It compares each host with a made-up name so wildcard DNS doesn't pass as a finding, and ignores ports on shared networks such as Cloudflare. It never connects to the target, but DNS questions can reach the target's name servers.
- **Write it up** builds a report you can edit and download as Word, PDF, Markdown, CSV, JSON or a host list. Several targets can go in one report.
- **Links only** mode asks no outside service until you click something. Use it for client work.
- **Open elsewhere** lists tools with the query already filled in, marked when a tool may contact the target.
- **Email format finder** works out a pattern from examples you paste.
- **Case file** keeps pinned findings and notes in the browser and exports Markdown.
- **AI** (optional) uses the visitor's own free Groq key to flag likely false positives and draft the report summary. It never removes anything, and figures or hosts it makes up are pointed out.

People are never looked up automatically. Person mode is a list of links to work through by hand.

## Security

- The page policy allows scripts from this site only, blocks HTML injection with Trusted Types, and lists every host the page may contact.
- Searches never go in the address bar, page title or this site's logs. The services listed under a result do receive the query.
- The Groq key lives in `sessionStorage` for the current tab. The exact request is shown before it's sent, with the target's name swapped for a stand-in.
- AI replies are treated as untrusted: unknown ids, tools and verdicts are dropped, and text is never rendered as HTML.

## Work on it

```
npm test                 # Node 22 or later, nothing to install
npm run stamp            # after changing js/ or style.css, so visitors get matching files
python3 -m http.server   # then open http://localhost:8000
```

To add a source, edit `js/sources.js` (or `js/deep.js` for the deep check) and add its host to `connect-src` in `index.html`. To add a prefilled link, edit `js/links.js`. The wording of each observation is in `js/issues.js`. To refresh the directory, run `node scripts/build-tools.mjs arf.json` with the latest file from the OSINT Framework.

GitHub Actions runs the tests on every push and checks the directory's links and refreshes the CISA list every Monday. A tool is hidden after its page is missing two weeks in a row.

## Data terms

Shodan InternetDB is free to use at work, but not inside a product you charge for. Keep this site free, or license that data first. Breach data is from [Have I Been Pwned](https://haveibeenpwned.com) (CC BY 4.0).

## Credits

Code is MIT licensed. The directory is adapted from the [OSINT Framework](https://github.com/lockfale/OSINT-Framework) by Justin Nordine (MIT). Fonts are Atkinson Hyperlegible Next and Mono by the Braille Institute (SIL OFL). See `LICENSE` and `fonts/OFL.txt`.
