# Eight hands-on labs

Each lab takes roughly 15–30 minutes at a beginner pace. Times are suggestions. Finish [setup](docs/SETUP.md) first, then read the linked detailed guide. `python3 lab.py init` creates synthetic inputs; `mkdir -p outputs` creates your notes directory. In a separate terminal, keep `python3 lab.py serve` running for labs 1–3 and 5. All commands run inside the same Kali VM. Stop with Ctrl+C when finished.

## Lab 1 — Understand an HTTP response

**Goal:** explain a request, status, headers and body using [curl](docs/WEB.md#curl) and [jq](docs/OFFLINE.md#jq).

```bash
curl --noproxy '*' -i http://127.0.0.1:8765/health
curl --noproxy '*' -I http://127.0.0.1:8765/
curl --noproxy '*' -I http://127.0.0.1:8765/hardened
curl --noproxy '*' -sS http://127.0.0.1:8765/health | jq .
```

**Expected:** status 200, JSON status `ok`, marker `KALI_LAB_CANARY`; `/hardened` adds CSP and nosniff. **Check:** save headers under `outputs/` and identify one difference. **Explain:** why is a missing header not by itself proof of an exploitable vulnerability? **Cleanup:** no state changed.

## Lab 2 — Discover one local service

**Goal:** compare [Nmap](docs/NETWORK.md#nmap) and [RustScan](docs/NETWORK.md#rustscan), without elevated privileges.

```bash
nmap --unprivileged -sT -Pn -n -p 8765 --max-retries 0 -oX outputs/nmap.xml 127.0.0.1
rustscan -n -a 127.0.0.1 -p 8765 -b 1 -t 1000 --scripts none
```

**Expected:** port 8765 open. Stop your lab server, repeat Nmap and observe the change; restart it for the next labs. **Check:** distinguish the open state from a guessed service label. **Explain:** why does scanning `127.0.0.1` from your host PC differ from doing so inside Kali? **Cleanup:** restart only your own lab server, without killing unknown processes.

## Lab 3 — Find and verify local web content

**Goal:** compare discovery methods in [ffuf, Katana and Nuclei](docs/WEB.md).

```bash
ffuf -noninteractive -s -w generated/paths.txt -u http://127.0.0.1:8765/FUZZ -mc 200 -rate 10 -t 2 -of json -o outputs/ffuf.json
katana -u http://127.0.0.1:8765 -d 2 -cs '^http://127\.0\.0\.1:8765(/|$)' -silent -rl 5 -c 1 -p 1 -duc
nuclei -u http://127.0.0.1:8765 -t generated/lab-marker.yaml -silent -jsonl -o outputs/nuclei.jsonl -duc -ni -rl 5 -c 1
```

**Expected:** three successful ffuf paths, linked local pages from Katana, template ID `kali-training-marker` from Nuclei. **Check:** open the template and identify the exact marker. **Explain:** wordlist guessing, crawling and response matching answer different questions. A marker match is not a vulnerability. **Cleanup:** keep only synthetic evidence; do not replace the target with a public website.

## Lab 4 — Read packet evidence three ways

**Goal:** extract facts using [TShark, tcpdump and Scapy](docs/NETWORK.md), then optionally inspect Wireshark manually.

```bash
tshark -n -r generated/traffic.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
tshark -n -r generated/traffic.pcap -Y 'dns.flags.response == 1' -T fields -e dns.a
tshark -n -r generated/traffic.pcap -Y http.request -T fields -e http.request.uri
tcpdump -nn -r generated/traffic.pcap udp port 53
```

Run the Scapy snippet in its guide. **Expected:** three packets, `lab.example.test`, `192.0.2.50`, `/docs`. **Check:** locate the same fields in two tools. **Explain:** the synthetic file has no complete TCP handshake; it proves these bytes were generated, not that a real user visited a website. **Cleanup:** no live capture, root access or personal packet data needed.

## Lab 5 — Diagnose a flaw and verify a fix

**Goal:** understand data versus executable query syntax using [SQLmap](docs/WEB.md#sqlmap). Run the documented SQLmap command, then the three curl comparisons in that guide. Read `lookup` in `lab.py`.

**Expected:** boolean-based SQL injection reported on `/items`; a true condition returns the toy notebook, a false condition does not. The parameterized `/items-safe` treats the expression as data and returns no item. **Check:** capture both the vulnerable and fixed outcomes with exact paths and inputs. **Explain:** why parameter binding is stronger than blocking a few characters. Do not request database dumps or OS access.

Optional manual extension: follow the [Burp Community exercise](docs/WEB.md#burp-suite-community), comparing raw reflection with output encoding. **Cleanup:** close the temporary Burp project and stop the server when done. Nothing persists in the in-memory toy database.

## Lab 6 — Audit a deliberately weak training password

**Goal:** understand an offline candidate test using [John](docs/OFFLINE.md#john-the-ripper).

```bash
john --format=raw-sha256 --wordlist=generated/toy-wordlist.txt --pot=outputs/toy-john.pot generated/toy-sha256.txt
john --show --format=raw-sha256 --pot=outputs/toy-john.pot generated/toy-sha256.txt
```

**Expected:** `LabOnly42!`, an intentionally disclosed training value. **Check:** find it in the three-line wordlist and compare its SHA-256 in Python if desired. **Explain:** this exercise does not predict cracking time for arbitrary passwords; an unsalted fast hash is unsuitable for password storage. **Cleanup:** the pot contains only a toy value; never add real hashes or recovered passwords to a public repository.

## Lab 7 — Build a small evidence record

**Goal:** combine the [offline guides](docs/OFFLINE.md) and avoid unsupported conclusions.

```bash
openssl dgst -sha256 generated/evidence.txt
yara generated/marker.yar generated/evidence.txt
yara generated/marker.yar generated/clean.txt
exiftool -j generated/training.png > outputs/image-metadata.json
jq -s '[.[] | select(.event=="login_failed")] | length' generated/events.jsonl
qsreplace TRAINING < generated/urls.txt
```

**Expected:** digest, one marker match, no clean-file match, synthetic image description, count 3, rewritten query values. **Check:** record input filename, command, result and limitation for each. **Explain:** none of these observations alone establishes malware, account compromise or file authorship. **Cleanup:** verify standard fixture bytes using `python3 lab.py verify`.

## Lab 8 — Write and check a report

**Goal:** communicate findings to someone without security training.

1. Copy [REPORT-TEMPLATE.md](REPORT-TEMPLATE.md) into `outputs/my-report.md` and complete it using your evidence.
2. Copy `generated/answers-template.json` to `outputs/my-answers.json` and enter the seven facts you found. Use a JSON number for the failed-login count.
3. Run `python3 lab.py check outputs/my-answers.json`.
4. Run `python3 -m unittest discover -s tests -v`, `python3 validate.py`, and, with all required tools installed, `python3 integration.py`.
5. Compare against [answers](ANSWERS.md) only after attempting the task. Recheck a fresh integration run if you change a command or tool version.

**Expected:** seven correct fixture facts and successful available checks. Missing required tools cause a nonzero exit, not a pass. **Check:** full suite means all 16 integration tools, not a selected subset. **Explain:** the answer checker checks facts only; it cannot prove you performed the labs or understand every technique. **Cleanup:** generated files and personal reports stay ignored by Git; review staged files before any commit.
