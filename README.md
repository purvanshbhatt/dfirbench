# DFIR Bench

Free incident response tools that run entirely in your browser. Nothing you paste or drop is uploaded: every page's Content-Security-Policy (`connect-src 'none'; script-src 'self'`) makes the browser refuse every network request. You can check it in DevTools.

Live site: https://dfirbench.vercel.app

## Tools

- **EVTX viewer**: opens Windows .evtx logs on any OS, names about 90 common event IDs, and flags log clearing, password spraying and brute force (and a successful logon after them), logon type 9 through seclogo (pass-the-hash pattern), suspicious command lines, new services, scheduled tasks, new accounts and group changes.
- **Email header analyzer**: SPF/DKIM/DMARC, From vs Return-Path, Reply-To and DKIM signer mismatches, every hop with delays. Paste headers or drop an .eml file.
- **IOC extractor**: URLs, domains, IPs, emails, MD5/SHA-1/SHA-256 and CVEs. Reads defanged input and exports defanged lists, an Excel-safe CSV, or a Splunk or KQL search.
- **Log timeline builder**: merges syslog, web access logs, CSV exports, ISO and epoch lines, and EVTX events into one UTC timeline with quiet gaps marked.
- **Evidence hasher**: SHA-1/256/512 with Web Crypto and a chain-of-custody record.
- **JWT decoder**: claims plus checks for alg none, missing or past expiry, jku/x5u and suspicious kid values.
- **Windows event ID reference**: 21 pages on the events that matter in an investigation, plus logon types.

## Build, test, run

```
node test.js          # parser and detection tests
node build.js         # builds dist/ (BASE=https://your.domain node build.js for another domain)
cd dist && python3 -m http.server 8000
```

`build.js` generates every page from `src/` and fails if a page breaks the SEO rules (one H1, title of 65 characters or less, description of 160 or less, canonical URL). There are no npm dependencies.

- `lib.js`: all parsing and detection logic, pure functions, tested in `test.js`
- `assets/app.js`: the tool UIs; each tool starts only if its markup is on the page
- `src/`: tool markup and the home page
- `vendor/winevtx.js`: [winevtx 0.1.3](https://github.com/doracpphp/winevtx) (MIT) bundled with the [buffer](https://github.com/feross/buffer) polyfill (MIT); licenses in `vendor/`. It makes no network calls.
- `assets/fonts/`: Archivo (SIL Open Font License)

To rebuild the vendored parser:

```
npm i winevtx@0.1.3 buffer@6.0.3 esbuild
printf 'export * from "winevtx";\nexport { Buffer } from "buffer";\n' > entry.js
echo 'export { Buffer } from "buffer";' > shim.js
npx esbuild entry.js --bundle --format=iife --global-name=WinEvtx --inject:./shim.js \
  --define:process.env.EVTX_DEBUG='"0"' --minify --outfile=vendor/winevtx.js
```

## Deploy

`vercel.json` holds the build command, output folder and security headers, so importing the repo in Vercel needs no settings. On Cloudflare Pages, use build command `node build.js` and output directory `dist`, and copy the headers from `vercel.json` into a `_headers` file.

## Known limits

- EVTX parsing runs on the main thread (about 50k events a second); very large logs pause the tab.
- Hashing reads the whole file into memory (fine to about 1 GB). There is no MD5, because Web Crypto doesn't include it.
- Detections are heuristics for triage, not a replacement for Hayabusa, Chainsaw or Sigma.
- In the timeline, times without a zone are read as UTC, and dates like 12/3/2026 are read month first.

Made by [Purvansh Bhatt](https://purvanshbhatt.github.io/). If it helped, [buy me a coffee](https://buymeacoffee.com/purvanshbhatt).
