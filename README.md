# BosaTek OSINT

One search for public information on a company, domain, email, username or IP address, plus a directory of free research tools. Live at [osint.bosatek.com](https://osint.bosatek.com).

It's a static site with no build step, no server, no accounts and no dependencies.

## What it does

- **Live lookups** run from the visitor's own browser: certificate logs, DNS, domain registries, SEC filings, Wikidata, GLEIF, Shodan InternetDB, RIPEstat and more. Results from several sources are merged.
- **Links only** mode asks no outside service until you click something. Use it for client work.
- **Check which are live** compares each subdomain with a made-up one, so wildcard DNS doesn't pass as a finding.
- **Open elsewhere** lists tools with the query already filled in, marked when a tool may contact the target.
- **Email format finder** works out a pattern from examples you paste.
- **Case file** keeps pinned findings and notes in the browser and exports Markdown.
- **AI review** (optional) uses the visitor's own free Groq key. It adds notes and suggestions and never removes anything.

People are never looked up automatically. Person mode is a list of links to work through by hand.

## Security

- The page policy allows scripts from this site only, blocks HTML injection with Trusted Types, and lists every host the page may contact.
- Searches never go in the address bar, page title or this site's logs. The services listed under a result do receive the query.
- The Groq key lives in `sessionStorage` for the current tab. The exact request is shown before it's sent, with the target's name swapped for a stand-in.
- AI replies are treated as untrusted: unknown ids, tools and verdicts are dropped, and text is never rendered as HTML.

## Work on it

```
npm test                 # Node 22 or later, nothing to install
python3 -m http.server   # then open http://localhost:8000
```

To add a source, edit `js/sources.js` and add its host to `connect-src` in `index.html`. To add a prefilled link, edit `js/links.js`. To refresh the directory, run `node scripts/build-tools.mjs arf.json` with the latest file from the OSINT Framework.

GitHub Actions runs the tests on every push and checks the directory's links every Monday. A tool is hidden after its page is missing two weeks in a row.

## Credits

Code is MIT licensed. The directory is adapted from the [OSINT Framework](https://github.com/lockfale/OSINT-Framework) by Justin Nordine (MIT). Fonts are Atkinson Hyperlegible Next and Mono by the Braille Institute (SIL OFL). See `LICENSE` and `fonts/OFL.txt`.
