# Offline evidence: six practical tools

Run `python3 lab.py init` and `mkdir -p outputs` first. Every input below is synthetic and reproducible. None of these commands needs network access or elevated privileges. Preserve originals when analysing real evidence; these fixtures can be regenerated.

## qsreplace

**Purpose:** transform URL query values in text. It does not itself send HTTP requests. This is useful for making consistent test inputs without manually editing each parameter.

```bash
cat generated/urls.txt
qsreplace TRAINING < generated/urls.txt
```

Expect the same loopback host and path, with both `q` and `lang` values replaced by `TRAINING`. Parameter order may change. A URL is data here: piping the result into a network tool would be a separate action with separate scope implications. Do not pipe unknown URL lists into scanners.

**Practice:** compare parsed parameters before and after, rather than comparing line order. **Common error:** assuming a transformed URL proves the endpoint exists. This tool only rewrites text.

[Kali package and help](https://www.kali.org/tools/qsreplace/) · [Upstream](https://github.com/tomnomnom/qsreplace)

## John the Ripper

**Purpose:** audit candidate passwords against hashes offline. A hash is a one-way digest, not encryption. This exercise uses a known training-only password, unsalted SHA-256 and a three-entry wordlist. It does not model modern password storage or authorize testing real password dumps.

```bash
john --format=raw-sha256 --wordlist=generated/toy-wordlist.txt --pot=outputs/toy-john.pot generated/toy-sha256.txt
john --show --format=raw-sha256 --pot=outputs/toy-john.pot generated/toy-sha256.txt
```

Expect `LabOnly42!`. The pot file caches recovered candidates; use a fresh pot path when measuring a fresh run. This short list proves only that a matching candidate was supplied. It cannot establish how long an arbitrary password would take to guess. Production systems should use a suitable salted password KDF; raw fast SHA-256 is intentionally unsuitable as the teaching example.

**Practice:** identify the candidate's line in the wordlist, then explain why adding a salt changes the audit problem. **Troubleshoot:** a package without the required format differs from Kali's expected package; inspect `john --list=formats`. Do not use administrator privileges or real hashes to resolve a fixture failure.

[Kali package](https://www.kali.org/tools/john/) · [Openwall documentation](https://www.openwall.com/john/doc/)

## YARA

**Purpose:** match explicit rules against files. The bundled rule finds a harmless literal marker, not malware. A match is an observation requiring interpretation; it is not a verdict.

```bash
yara generated/marker.yar generated/evidence.txt
yara generated/marker.yar generated/clean.txt
```

The first prints `TrainingMarker` and its file path; the second prints no matches. Read `generated/marker.yar`: its strings section defines the marker and its condition checks that string. A rule can miss variants or match benign files. Exit success with no output is not the same as a positive match.

**Practice:** explain one false-positive and one false-negative possibility for literal string matching. Use a copy under `outputs/` when experimenting, preserving the generated fixtures for verification.

[Kali package](https://www.kali.org/tools/yara/) · [Official rule writing guide](https://yara.readthedocs.io/en/stable/writingyararules.html)

## ExifTool

**Purpose:** inspect file metadata. Metadata can include descriptions, software names and location information, but can also be missing, misleading or edited. The generated PNG contains only synthetic descriptive metadata.

```bash
exiftool generated/training.png
exiftool -j generated/training.png > outputs/image-metadata.json
jq '.[0].Description' outputs/image-metadata.json
```

Expect `Training-only image`. `-j` emits JSON, often as an array even for one file. These commands read the file; ExifTool can also write metadata, so inspect flags before changing them. Do not infer identity, capture location or authenticity solely from a metadata field.

**Practice:** find dimensions and description. Explain which are observed properties and which conclusions would require independent evidence. Personal photographs should not be added to this public repository.

[Kali package](https://www.kali.org/tools/libimage-exiftool-perl/) · [Official application documentation](https://exiftool.org/exiftool_pod.html)

## jq

**Purpose:** query JSON without fragile text matching. The fixture is JSON Lines: each line is an independent event. `-s` collects those objects into an array before filtering.

```bash
jq -s '[.[] | select(.event=="login_failed")] | length' generated/events.jsonl
jq -s 'group_by(.event) | map({event: .[0].event, count: length})' generated/events.jsonl
```

Expect three failed logins and one successful login. `select` keeps matching objects; `length` counts array entries. These synthetic counts do not establish brute force, compromise or a real user action. Time windows, logging completeness, account context and duplicate handling would matter in an investigation.

**Practice:** list source addresses and state whether four records alone justify blocking an account. **Common error:** parsing JSON Lines as a single array without `-s`; another is matching the text `login_failed` anywhere rather than the event field.

[Kali package](https://www.kali.org/tools/jq/) · [Official manual](https://jqlang.org/manual/)

## OpenSSL

**Purpose:** a broad cryptography toolkit; this exercise uses only SHA-256 file digests. A digest identifies bytes with a negligible accidental collision probability, but does not prove who created them or whether they are benign.

```bash
openssl dgst -sha256 generated/evidence.txt
python3 lab.py verify
```

The first prints the SHA-256 value; the second compares every generated fixture with this version of its generator, including its manifest. For a controlled experiment, copy evidence to `outputs/changed.txt`, hash it, add a line, and hash it again. Do not edit the fixture when you want the standard labs to pass.

**Practice:** record a digest in your report and explain the difference between integrity and authenticity. The manifest is not digitally signed and is not an independent chain-of-custody system. Re-running `init` regenerates the standard fixtures rather than preserving experimental modifications.

[Kali package](https://www.kali.org/tools/openssl/) · [Official dgst documentation](https://docs.openssl.org/master/man1/openssl-dgst/)
