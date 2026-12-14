# Current tools and source policy

Last source review: **14 December 2026**. The official Kali release history lists **Kali Linux 2026.3**, released **26 October 2026**, as the latest point release at this review. Kali Rolling package versions can advance independently of that image. This repository does not invent a future release or claim that its example commands benchmark every tool.

- [Official release history](https://www.kali.org/releases/)
- [Official 2026.3 release announcement](https://www.kali.org/blog/kali-linux-2026-3-release/)
- [Kali branches](https://www.kali.org/docs/general-use/kali-branches/)
- [Updating Kali](https://www.kali.org/docs/general-use/updating-kali/)

The 2026.3 announcement names six newly added tools. “Newly added to Kali” does not mean newly invented, universally superior, or appropriate for every beginner.

| Addition | Purpose | This course's coverage |
|---|---|---|
| [Katana](https://www.kali.org/tools/katana/) | Web crawling | Detailed guide and real local integration test |
| [RustScan](https://www.kali.org/tools/rustscan/) | TCP port discovery | Detailed guide and one-port integration test |
| [Dalfox](https://www.kali.org/tools/dalfox/) | XSS analysis | Detailed orientation; active detection is not automated here |
| [qsreplace](https://www.kali.org/tools/qsreplace/) | Query-value transformation | Detailed guide and offline integration test |
| [SDRangel](https://www.kali.org/tools/sdrangel/) | Software-defined radio platform | Context only; requires separate radio knowledge/equipment |
| [snaffler-ng](https://www.kali.org/tools/snaffler-ng/) | File discovery in Windows/SMB environments | Context only; requires a separately authorized Windows lab |

## Why these tools are useful

The core curriculum combines newer additions with established tools: Nmap establishes local reachability, ffuf discovers candidate paths, Katana follows links, Nuclei evaluates a deliberately selected template, and TShark/Scapy make packet evidence explainable. Burp teaches manual request reasoning. Offline tools teach integrity, metadata, rules and structured log analysis. Effectiveness depends on the question, scope, configuration and interpretation; this project does not rank tools by marketing popularity.

The **18 detailed guides** cover Nmap, RustScan, Wireshark/TShark, tcpdump, Scapy, curl, ffuf, Katana, Nuclei, SQLmap, Burp Suite Community, Dalfox, qsreplace, John the Ripper, YARA, ExifTool, jq and OpenSSL. Wireshark/TShark counts as one tool family.

Useful next steps after this course include [feroxbuster](https://www.kali.org/tools/feroxbuster/), [httpx-toolkit](https://www.kali.org/tools/httpx-toolkit/) and [NetExec](https://www.kali.org/tools/netexec/). These are references, not tested course modules. Large vulnerability scanners, exploitation frameworks, wireless attacks and Active Directory assessments need additional isolated lab design and supervision.

## Verify your own version

```bash
cat /etc/os-release
apt-cache policy nmap katana nuclei rustscan
python3 lab.py doctor
python3 integration.py
```

The integration run writes a timestamped `report.json`, command evidence and `package-versions.tsv` under its unique `outputs/run-*` directory. Keep these together. They show what actually ran, rather than assuming a package page's version is installed. An official Rolling container checks current user-space packages; it does not test a Kali desktop image, hardware drivers or a VM kernel. Tool flags may drift; failed checks should be investigated and documented before examples change.

The weekly workflow detects potential drift, subject to GitHub's scheduling and Actions availability. It does not automatically rewrite the guides or certify every new Kali package. Review official sources again when updating this date.
