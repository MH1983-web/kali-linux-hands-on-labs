# Kali Linux Hands-on Labs

[![Kali lab validation](https://github.com/MH1983-web/kali-linux-hands-on-labs/actions/workflows/validate.yml/badge.svg)](https://github.com/MH1983-web/kali-linux-hands-on-labs/actions/workflows/validate.yml)

**Learn current Kali tools, practice on your own local lab, and verify what you found.**

A free, beginner-friendly learning repository by Mohammad Muedul Haque. It combines detailed guides for **18 tools**, **8 guided labs**, generated practice evidence, an answer checker, and real-tool integration tests on the official **Kali Rolling** container. No paid accounts or AI API keys are required.

**Current-source review: 14 December 2026.** Kali's official release history currently lists **2026.3**, published 26 October 2026. Kali Rolling package versions can change between releases. See [current tools and sources](docs/CURRENT.md) and the package-version evidence produced by CI; this repository does not claim every tool is new or universally best.

## Start here — no security experience needed

1. Read [setup and basic Linux concepts](docs/SETUP.md).
2. Download this repository with **Code → Download ZIP**, extract it in your Kali VM, and open a terminal in the extracted folder. Or clone it:

   ```bash
   git clone https://github.com/MH1983-web/kali-linux-hands-on-labs.git
   cd kali-linux-hands-on-labs
   ```

3. Generate the fictional practice files and check them:

   ```bash
   python3 lab.py init
   python3 lab.py verify
   python3 lab.py doctor
   ```

4. Start the practice website. Keep this terminal open:

   ```bash
   python3 lab.py serve
   ```

5. In a browser **inside the same Kali VM**, visit `http://127.0.0.1:8765/`. Open a second terminal in this repository and start [Lab 1](LABS.md#lab-1--understand-an-http-response).
6. Stop the server with **Ctrl+C** in its terminal when finished.

`127.0.0.1` means “this machine.” It does not mean your router or another VM. The server has no public-listening option, contains only fictional data, and does not load real databases or client files. Use it only as a temporary training process, not a hosted website.

## Choose a learning path

| Your goal | Guides | Practical result |
| --- | --- | --- |
| Start from zero | [Setup](docs/SETUP.md), Labs 1–2 | Understand commands, ports, HTTP and evidence |
| Investigate networks | [Network tools](docs/NETWORK.md), Labs 2 and 4 | Compare service-discovery and packet evidence |
| Learn modern web testing | [Web tools](docs/WEB.md), Labs 1, 3 and 5 | Use Katana, ffuf and Nuclei; verify a toy flaw and its fix |
| Practice SOC / analysis work | [Offline analysis](docs/OFFLINE.md), Labs 4, 6–8 | Inspect packets, logs, hashes, metadata and pattern matches |
| Explore recent Kali additions | [Current tools](docs/CURRENT.md) | Understand RustScan, Katana, qsreplace and Dalfox in context |
| Build portfolio evidence | [Report template](REPORT-TEMPLATE.md), Lab 8 | Produce a clear, bounded finding with a retest |

## Tools covered in detail

- **Discovery and packets:** Nmap, RustScan, Wireshark/TShark, tcpdump, Scapy.
- **Web analysis:** curl, ffuf, Katana, Nuclei, SQLmap, Burp Suite Community, Dalfox.
- **Offline analysis:** qsreplace, John the Ripper, YARA, ExifTool, jq, OpenSSL.

Each guide explains the problem a tool solves, how it works, important options, what its output means, common mistakes, limitations, and a practice checkpoint. Modern tools complement foundational ones: a fast port result still needs interpretation, and a scanner match still needs validation.

## Check, test, and recheck

The Python lab itself needs only Python 3.11+ and its standard library:

```bash
python3 -m unittest discover -s tests -v
python3 validate.py
```

After installing the lab packages **inside Kali** as described in setup, run actual tool checks:

```bash
python3 integration.py
```

This starts its own temporary loopback server, uses generated fictional fixtures, checks expected findings, then shuts that server down. It writes evidence to a new `outputs/run-.../` directory, including per-tool commands/output, SHA-256 evidence digests, a JSON result report, OS details and installed package versions. Missing tools cause a nonzero exit; they are never reported as passed. A limited local check is available, and is explicitly recorded as partial coverage:

```bash
python3 integration.py --tools curl,openssl,jq
```

The full integration suite covers **16 tool checks**. Burp's GUI and Dalfox's scanner are manual lessons, not automated passing tests. Wireless/SDR, Windows Active Directory, privileged live capture, and GUI behavior are outside automated coverage. See [validation scope](VALIDATION.md).

## What “current” and “effective” mean here

Sources come from Kali and tool maintainers. The examples focus on small, reproducible questions with an observable answer: which port is open, which endpoint exists, which packet contains the DNS answer, or whether the fixed query resists the same input. There is no invented tool ranking, unsupported accuracy score, or claim to replace professional assessment.

CI runs core checks and the full tool suite in an official `kalilinux/kali-rolling` image. The moving image and package versions are recorded as runtime evidence. The weekly workflow detects drift; it does not automatically rewrite lessons or guarantee future compatibility. Check the latest successful run and its evidence, not just this date.

## Share your work responsibly

Only assess systems you own or are explicitly authorized to assess. All network commands in these labs target the bundled loopback service. Keep real customer files, credentials, private repositories and assessment evidence outside this public repository. `generated/`, `outputs/` and personal answers/reports are ignored by Git. Git ignores are not a secret detector; review staged files before publishing a fork.

This independent learning project is not affiliated with or endorsed by Kali Linux, OffSec, or the tool maintainers. MIT license. Contributions should use original explanations and synthetic examples; see [contributing](CONTRIBUTING.md).

## More practical learning projects

Choose a project by the problem you want to solve. These are independent public projects; none requires access to private repositories.

| Need | Project |
|---|---|
| Analyse saved security evidence | [Python security analysis toolkit](https://github.com/MH1983-web/aidid-security-research-toolkit) |
| Practise Linux recovery and verification | [Linux recovery verifier](https://github.com/MH1983-web/aidid-linux-recovery-verifier) |
| Learn human-feedback and annotation work | [AI training freelance starter kit](https://github.com/MH1983-web/ai-training-freelance-starter-kit) |
| Clean CSV files without uploading them | [CSV Rescue — open the free app](https://mh1983-web.github.io/csv-rescue/) |
| Study post-quantum cryptography | [PQC and TLS learning roadmap](https://github.com/MH1983-web/pqc-tls-learning-lab) |
| Troubleshoot a Kali VM's connectivity | [Kali network recovery guide](https://github.com/MH1983-web/-kali-network-recovery-example-) |
| Plan and maintain a VirtualBox lab | [VirtualBox network playbook](https://github.com/MH1983-web/virtualbox-network-playbook) |

Found a confusing instruction? Open an issue with the lab number, package version, expected result and actual result, using synthetic evidence only. Star or share the repository if it helped you; contributions should improve reproducibility and beginner understanding.
