# Web analysis: seven practical tools

Use only the disposable server shipped with this repository for these commands. Start it with `python3 lab.py serve`, inside the same VM. It binds to `127.0.0.1`, uses no real data and stops with Ctrl+C. Internet-facing websites are outside this course's exercise scope.

## curl

**Purpose:** inspect HTTP without a browser hiding protocol details. HTTP requests ask a server for a resource; responses contain a status, headers and sometimes a body.

```bash
curl --noproxy '*' -i http://127.0.0.1:8765/health
curl --noproxy '*' -I http://127.0.0.1:8765/hardened
curl --noproxy '*' -sS http://127.0.0.1:8765/health | jq .
```

`--noproxy '*'` keeps these requests out of configured HTTP proxies. `-i` includes response headers; `-I` requests headers using HEAD; `-sS` hides progress but keeps errors. Expect 200 and a JSON marker for `/health`. `/hardened` adds a restrictive Content-Security-Policy and `X-Content-Type-Options: nosniff`. Headers are context-dependent controls, not a complete security assessment.

**Practice:** compare `/` with `/hardened`, explaining each observed difference. **Troubleshoot:** connection refused usually means the server is stopped or you're in a different VM. A 404 means the server answered but that path was absent.

[Official usage](https://curl.se/docs/manpage.html) · [Kali package](https://www.kali.org/tools/curl/)

## ffuf

**Purpose:** try a small list of candidate inputs and compare responses. Here it discovers three known paths from a four-line local wordlist.

```bash
ffuf -noninteractive -s -w generated/paths.txt -u http://127.0.0.1:8765/FUZZ -mc 200 -rate 10 -t 2 -of json -o outputs/ffuf.json
jq '.results[].url' outputs/ffuf.json
```

`FUZZ` marks the substitution location. `-mc 200` keeps status 200, `-rate 10` limits requests per second, and `-t 2` limits concurrency. Expect `/health`, `/docs` and `/status`, with `/missing` excluded. A match establishes a response, not a vulnerability. Real sites can return custom 200 error pages; compare content and length before interpreting results. This tiny list intentionally avoids heavy enumeration.

**Practice:** request `/missing` directly and explain why status filtering matters. **Troubleshoot:** shell quotes must preserve the URL; check the JSON file rather than relying solely on colored terminal output.

[Kali package and help](https://www.kali.org/tools/ffuf/) · [Upstream usage](https://github.com/ffuf/ffuf)

## Katana

**Purpose:** crawl links reachable from a starting page. It complements wordlist discovery: crawling follows published links while ffuf tries candidate names. Katana was added to Kali's tool collection in 2026.3.

```bash
katana -u http://127.0.0.1:8765 -d 2 -cs '^http://127\.0\.0\.1:8765(/|$)' -silent -rl 5 -c 1 -p 1 -duc
```

`-d 2` limits depth; `-cs` restricts crawl scope to the exact local origin; `-rl 5` limits rate; `-c 1` and `-p 1` limit concurrency. `-duc` disables update checks. Expect linked `/docs`, `/health` and `/status` URLs; exact order may differ. This is ordinary HTTP crawling, without a headless browser. It will not necessarily discover unlinked content or JavaScript-only routes.

**Practice:** compare its output with ffuf and explain why their methods differ. **Troubleshoot:** use single quotes for the scope expression. Do not broaden scope to fix an empty result; first verify the server and page links.

[Kali package](https://www.kali.org/tools/katana/) · [Upstream documentation](https://github.com/projectdiscovery/katana)

## Nuclei

**Purpose:** evaluate explicit templates against responses. This course uses one original, harmless marker template. A marker match demonstrates a template workflow and is **not** evidence of a real vulnerability.

```bash
nuclei -u http://127.0.0.1:8765 -t generated/lab-marker.yaml -silent -jsonl -o outputs/nuclei.jsonl -duc -ni -rl 5 -c 1
```

`-t` selects only the bundled template; `-ni` disables Interactsh/OAST templates; `-duc` disables update checks. Do not substitute a whole template collection. Read the YAML: it asks for `/health` and matches the `KALI_LAB_CANARY` string. Expect template ID `kali-training-marker`. Custom unsigned-template warnings are possible; never treat arbitrary downloaded templates as trusted code.

**Practice:** open the YAML, identify its request and matcher, then explain why a severity label does not prove impact. First-run tool behavior may still create its configuration or retrieve template metadata; this project does not promise that every upstream binary is fully air-gapped.

[Kali package](https://www.kali.org/tools/nuclei/) · [Official documentation](https://docs.projectdiscovery.io/tools/nuclei/overview)

## SQLmap

**Purpose:** help test SQL injection under explicit authorization. The local `/items` route deliberately concatenates input into an in-memory, read-only SQLite query. `/items-safe` uses parameters. No accounts, production database or real records are involved.

```bash
sqlmap -u 'http://127.0.0.1:8765/items?id=1' -p id --batch --dbms=SQLite --technique=B --level=1 --risk=1 --threads=1 --timeout=5 --retries=0 --skip-waf --string='alfa notebook' --output-dir=outputs/sqlmap
```

`-p id` limits the parameter; `--technique=B` uses boolean-based testing; `--dbms=SQLite` narrows the database family. Expect a boolean-based injection finding. Do not add dumping, operating-system access, file-write or command-shell options. This exercise requires only detection and a fixed-code comparison. Inconsistent pages and cached sessions can affect testing; use a fresh output directory for a fresh run.

**Practice:** compare these local requests:

```bash
curl --noproxy '*' -sS --get --data-urlencode 'id=1 AND 1=1' http://127.0.0.1:8765/items
curl --noproxy '*' -sS --get --data-urlencode 'id=1 AND 1=2' http://127.0.0.1:8765/items
curl --noproxy '*' -sS --get --data-urlencode 'id=1 AND 1=1' http://127.0.0.1:8765/items-safe
```

Only the first should return `alfa notebook`. Explain how binding a value as data changes the result. A successful fixed test covers this case, not all possible application defects.

[Kali package](https://www.kali.org/tools/sqlmap/) · [Upstream usage](https://github.com/sqlmapproject/sqlmap/wiki/Usage)

## Burp Suite Community

**Purpose:** manually inspect and modify HTTP messages in a local proxy. Community is sufficient for this exercise; no paid scanner is required. GUI steps are manual and are not tested by this repository's CI.

1. Start the local server, launch Burp, and use a temporary project with default settings.
2. Under Proxy, open Burp's built-in browser. Set interception off initially so pages load.
3. Visit `http://127.0.0.1:8765/health` in that browser. Find the request in HTTP history. Send that one request to Repeater.
4. In Repeater, change the path to `/docs`, send once, and compare status/body. Keep the destination `127.0.0.1:8765`.
5. Visit `/reflect?q=hello` and `/safe?q=hello`. Try the harmless encoded text `q=%3Cb%3Ehello%3C%2Fb%3E` and inspect source: `/safe` should show escaped brackets. Rendering bold text is not proof of executable script.
6. Turn interception off and close the temporary project when finished. No HTTPS certificate installation is required for this HTTP lab.

**Practice:** record one request and its response, explain what you changed, and identify output encoding in `lab.py`. If a request pauses indefinitely, check whether interception is on. Export only synthetic lab traffic; HTTP histories from real browsing can contain credentials.

[Kali package](https://www.kali.org/tools/burpsuite/) · [PortSwigger getting started](https://portswigger.net/burp/documentation/desktop/getting-started/intercepting-http-traffic)

## Dalfox

**Purpose:** investigate potential cross-site scripting with parameter analysis and active checks. It is a newer Kali addition, but a reflected string by itself does not prove executable JavaScript or exploitable XSS. Browser context, encoding and policy matter.

This beginner edition deliberately keeps Dalfox to **manual orientation**:

```bash
dalfox version
dalfox --help
```

Identify the installed version, supported modes and request controls. Read the manual before running an active scanner. Use the Burp reflection-versus-encoding exercise above to understand the problem first. The source intentionally contains `/reflect`, and `/safe` encodes HTML and sets CSP. The full CI suite does **not** test Dalfox detection or claim it has validated XSS remediation. Do not treat `dalfox` being installed as a passed security test.

**Practice:** write a three-sentence distinction between reflection, HTML injection and XSS; explain why a scanner finding needs reproduction in the relevant browser context. This guide does not provide a browser-executed payload or authorize scanning other sites.

[Kali package](https://www.kali.org/tools/dalfox/) · [Upstream documentation](https://dalfox.hahwul.com/)
