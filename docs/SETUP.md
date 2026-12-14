# Setup and Linux foundations

## A practical first environment

Use a Kali virtual machine, especially when learning on Windows or macOS. Download a current official image from [Get Kali](https://www.kali.org/get-kali/) and follow Kali's [virtualization documentation](https://www.kali.org/docs/virtualization/). Choose the image for your CPU architecture; an AMD64 image and an ARM64 image are different. Verify the downloaded image using Kali's published checksum/signature procedure, not a checksum copied from a third-party tutorial.

A reasonable starting allocation is 2 virtual CPUs, 4 GB RAM and 30 GB disk, subject to your computer's capacity. These are suggestions for this small curriculum, not official minimum requirements for every Kali tool. Take a VM snapshot before major updates. Use NAT for installation/update downloads. The included labs run on loopback; they do not require bridged networking, port forwarding or a public IP address.

Open the VM's terminal and run:

```bash
cat /etc/os-release
uname -m
python3 --version
pwd
ls
```

`cat` prints a file; `/etc/os-release` identifies the installed distribution. `uname -m` identifies the CPU architecture. `pwd` prints your current directory. `ls` lists its contents. Before running a Python file, check that `ls` shows that file. `cd folder-name` changes directory; `cd ..` moves to its parent. These commands do not install tools or scan a network.

## Keep Kali's packages consistent

Review the official [updating guide](https://www.kali.org/docs/general-use/updating-kali/) and [repository guide](https://www.kali.org/docs/general-use/kali-linux-sources-list-repositories/). On an existing Kali VM, after a snapshot and review of available disk space:

```bash
sudo apt update
sudo apt full-upgrade
```

`apt update` refreshes package indexes; it does not itself install every update. `full-upgrade` can install or remove packages to resolve dependencies, so read its proposed changes. Reboot if your update requires it. Do not change a Debian/Ubuntu host into Kali by adding Kali repositories. Do not disable signature verification to work around repository errors. Diagnose the mirror, clock and keyring using official guidance.

Install the packages used in the fully automated lab suite **on Kali**:

```bash
sudo apt install python3 curl openssl jq nmap rustscan ffuf katana nuclei sqlmap tshark tcpdump john yara libimage-exiftool-perl qsreplace python3-scapy
```

The package `libimage-exiftool-perl` provides the `exiftool` command. `python3-scapy` provides Scapy to Kali's system `python3`. Python virtual environments may not see these system packages. The lab framework has no pip dependencies and does not need a virtual environment. Never use `sudo pip install` or disable Python's externally-managed-environment protections for this course.

Optional GUI/manual packages:

```bash
sudo apt install wireshark burpsuite dalfox
```

Wireshark capture permissions are not needed to open the generated PCAP. The exercises do not require running the GUI as root or granting broad capture privileges. Burp Community can be launched from Kali's applications menu; any first-run licensing/setup prompts are for you to review.

If a package is unavailable, inspect `apt-cache policy PACKAGE` and the relevant official tool page. Package availability and versions can differ between `kali-rolling`, `kali-last-snapshot`, CPU architectures and point-release images. The rolling CI is a compatibility test, not permission to mix repositories.

## Terminal habits that prevent confusion

- The prompt (`kali@kali:~$`) is not part of the command. Copy only the code block's command.
- `sudo` grants elevated privileges for that one command. The lab server and most exercises do not need it.
- A command may keep running. The first terminal hosting the server must stay open; use another for tools.
- A port is a numbered service endpoint. Here `8765` identifies the training HTTP service. Burp commonly uses `8080` for its proxy; they are different services.
- A process exit code of zero means the program reported success, not that its interpretation is correct. This repo checks specific output as well.
- Single quotes preserve text such as jq filters and URLs containing `&`. Without quoting, the shell may interpret parts of the command.
- `>` writes output to a file, overwriting that file. Use a new evidence filename when preserving earlier results.
- `mkdir -p outputs` creates the evidence directory if needed. It does not start the server.

## First success and troubleshooting

From the repository root:

```bash
python3 lab.py init
python3 lab.py verify
python3 lab.py serve
```

Visit `http://127.0.0.1:8765/` in the Kali VM's browser. In a second terminal:

```bash
curl --noproxy '*' http://127.0.0.1:8765/health
```

Expect JSON containing `status: ok` and the training marker. “Connection refused” usually means the server is not running or you are in another machine/container. “Address already in use” means another process owns that port. Stop only your own conflicting process, or run `python3 lab.py serve --port 8877` and substitute `8877` in manual commands. Never solve this by binding to every interface. A proxy error can mean your environment routes localhost through a proxy; the curl example bypasses it explicitly.

`python3 lab.py init` regenerates the named synthetic files in `generated/`; keep your own work elsewhere. `verify` checks their bytes against the generator, so deliberate fixture modifications are reported as mismatches. `doctor` reports OS/tool availability without installing anything. Ctrl+C stops your foreground lab server. VM snapshots and downloaded files remain until you manage them yourself.
