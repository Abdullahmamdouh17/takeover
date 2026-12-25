# takeover

Subdomain takeover detection: resolves a hostname's CNAME chain and checks whether it points at a service that no longer claims it.

## What it does

- Resolves the CNAME chain over DNS-over-HTTPS, so no local resolver or `dig` is needed.
- Matches the chain's end against fingerprints for services that hand out hostnames: GitHub Pages, S3, Heroku, Azure, Netlify, Vercel, Bitbucket, Shopify, Fastly, WordPress.com, Pantheon, Read the Docs, Surge, Unbounce.
- Fetches the host and looks for that service's own "nothing is hosted here" page. A dangling CNAME that answers with `There isn't a GitHub Pages site here` is claimable by anyone who registers the name.
- Prints a verdict per host: `TAKEOVER`, `dangling, host unreachable`, `service alive, not claimable`, or `no dangling CNAME`. Exit code 1 when a takeover is found, so it drops into CI.

## Requirements

Python 3.8 or newer. No third-party packages, no API keys.

```bash
git clone https://github.com/Abdullahmamdouh17/takeover.git
cd takeover
python3 takeover.py --help
```

## Usage

```bash
# a few hostnames
python3 takeover.py blog.example.com shop.example.com

# a list from a recon run (subrecon output works)
python3 takeover.py -f hosts.txt

# JSON for a pipeline
python3 takeover.py -f hosts.txt --json
```

## Example run

Real output, 25 December 2026:

```console
$ python3 takeover.py dead-page-abc123xyz.github.io example.com www.github.com
[*] 3 hostnames checked, 1 takeover(s)
dead-page-abc123xyz.github.io            TAKEOVER                     GitHub Pages   (no CNAME)
                                         HTTP 404, body contains "There isn't a GitHub Pages site here"
example.com                              no dangling CNAME                           (no CNAME)
www.github.com                           no dangling CNAME                           github.com
```

The first line is the whole point: a `*.github.io` name nobody has claimed answers with GitHub's "Site not found" page, so any DNS record pointing there is takeable. The other two are clean.

## How it works

Each hostname is walked up its CNAME chain with `dns.google/resolve`. If the final target ends in a known provider suffix, the host is fetched over HTTPS then HTTP and the body is matched against that provider's dead-page signature. The signatures are in `FINGERPRINTS` at the top of the file, so adding a service is a two-line change.

## Limits

A provider can change its 404 page at any time, which turns a real takeover into "service alive". Verify a positive by hand before reporting it, and never register a name you do not own.

## Legal

Only test hostnames under a domain you own or are authorised to assess. Registering someone else's dangling name is hijacking, not research.

## Licence

MIT, see [LICENSE](LICENSE).
