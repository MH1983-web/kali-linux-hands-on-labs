# Validation and honest coverage

This page distinguishes implemented checks from claims about security. A green workflow validates the scenarios listed here, not every tool feature or every Linux machine.

## Checks

| Check | What it establishes | What it does not establish |
|---|---|---|
| 18 Python unit tests | Fixture integrity, PCAP structure, HTTP boundaries, toy SQL/fix, answer validation | Complete web-server security or desktop compatibility |
| `validate.py` | Required guide coverage, local Markdown paths, Python syntax, high-confidence accidental-secret patterns, CI scope | A professional secret scan or exhaustive vulnerability audit |
| Full `integration.py` | Real execution and parsed expected results for 16 tools | GUI behavior, real-world vulnerability detection quality |
| `lab.py verify` | Standard fixture bytes match this source generator | Independent provenance or digital signatures |
| `lab.py check FILE` | Seven fixture facts use expected values and types | Proof of learning, lab participation or certification |

The integration tools are curl, OpenSSL, jq, Nmap, RustScan, ffuf, Katana, Nuclei, SQLmap, TShark, tcpdump, John, YARA, ExifTool, qsreplace and Scapy. Every required missing tool fails the full suite. A `--tools` subset sets `full_suite` false and must not be represented as a full pass.

Burp Community, Wireshark's GUI and Dalfox's active scanner are manual/unverified coverage. SDR, wireless hardware, Windows/AD, mobile devices and external targets are outside this edition. The official Kali Rolling container tests user-space packages, not the desktop image's kernel or drivers.

## Reproduce and recheck

On an installed Kali environment, follow [setup](docs/SETUP.md), then:

```bash
python3 lab.py init
python3 -m unittest discover -s tests -v
python3 validate.py
python3 integration.py
python3 lab.py verify
```

Each integration run creates a unique evidence directory containing per-tool commands/results, evidence digests, a structured report and installed Debian-package versions. Look at both exit status and report contents. Keep failed evidence when investigating a regression. The runner owns its temporary server, binds only loopback, offers no external-target parameter and closes the server afterward.

A fresh rerun is appropriate after changing tools, commands, fixtures or parsing. Do not make an assertion weaker just to obtain a green result; establish why behavior changed first. Assertions cover scenario results, rather than accepting a zero process exit alone.

## CI and privacy boundaries

The workflow uses the official `kalilinux/kali-rolling` container, installs packages using Kali's own repositories and runs the checks. Its repository token has read-only contents permission; checkout does not persist credentials. Official checkout and artifact actions are pinned to reviewed v7 commit SHAs. Kali's packaged Nmap binary has file capabilities that a restricted container may refuse to execute. CI removes those capabilities inside its disposable container and uses `--unprivileged -sT`; it does not grant additional host privileges. [Kali tracks this container behavior](https://bugs.kali.org/view.php?id=9085). No repository secrets, deployment credentials, external targets or private project checkout are configured. Artifacts contain synthetic outputs and package versions only. GitHub still controls runner isolation and scheduling.

This project changes no other repository's visibility, collaborator access, deploy keys or branch rules. Before contributing, review staged files: generated fixtures, outputs, local environment files, pot files and personal captures are ignored. Never add real investigation material. A pattern scan reduces accidental exposure but cannot guarantee that a manually added file is safe to publish.

## Recorded execution

Local development: Python unit tests and repository checks run on Debian; the available curl/OpenSSL/jq subset also runs locally. This is not described as full Kali coverage. The public repository's Actions history is the authoritative evidence for actual Kali runs. On **14 December 2026**, the full official-Kali suite passed in [run 5](https://github.com/MH1983-web/kali-linux-hands-on-labs/actions/runs/49293690158), then passed a fresh recheck in [run 6](https://github.com/MH1983-web/kali-linux-hands-on-labs/actions/runs/49293719705): 18 unit tests, repository validation, all 16 actual-tool integrations and fixture verification. The initial Nmap container launch failure was resolved by removing file capabilities inside the disposable CI container, without broadening container privileges. These runs establish the documented command scenarios only; manual GUI and active Dalfox coverage remain unverified.
