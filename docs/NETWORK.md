# Network analysis: five practical tools

Start with [setup](SETUP.md). Run `python3 lab.py init` and leave `python3 lab.py serve` running in a separate terminal. All commands below run inside the same Kali VM. Save your own notes under `outputs/`.

## Nmap

**Purpose:** identify reachable ports and investigate services within an authorized scope. A port is a numbered endpoint for a service; an open TCP port means a program accepted a connection. It does not prove that the program is vulnerable.

```bash
nmap --unprivileged -sT -Pn -n -p 8765 --max-retries 0 -oX outputs/nmap.xml 127.0.0.1
```

`--unprivileged` prevents Nmap from assuming raw-packet privileges even when a container runs as root. `-sT` uses ordinary TCP connections without raw-packet privileges. `-Pn` skips host discovery; `-n` skips DNS lookups; `-p` limits the test to one port. `-oX` saves machine-readable evidence. Expect `8765/tcp open`. Stop the lab server and repeat: the port should be closed unless another local program uses it. Avoid broad port ranges until you understand scope and traffic volume. Service names inferred from port numbers are guesses; version detection is a separate operation.

**Practice:** explain why `open` describes reachability, not exploitability. Compare the two saved results. **Common error:** scanning a different VM's loopback scans that VM itself.

[Official Kali package and usage](https://www.kali.org/tools/nmap/) · [Nmap TCP connect documentation](https://nmap.org/book/scan-methods-connect-scan.html)

## RustScan

**Purpose:** quickly discover TCP ports, often before deeper analysis. Speed depends on resource limits, network conditions and settings; it is not a universal accuracy improvement over Nmap.

```bash
rustscan -n -a 127.0.0.1 -p 8765 -b 1 -t 1000 --scripts none
```

`-n` ignores configuration files, `-a` sets the address, `-b 1` permits a batch of one, and `-t 1000` uses a 1000 ms timeout. `--scripts none` prevents the usual follow-on scripting stage. Expect an open-port line for `127.0.0.1:8765`. Keep concurrency small in this exercise. Very short timeouts can miss slow services. This check does not fingerprint a service or validate a vulnerability.

**Practice:** compare the result to Nmap and explain what both actually established. **Common error:** command flags change across packages; inspect `rustscan --help` and record the installed version before changing settings.

[Official Kali package and usage](https://www.kali.org/tools/rustscan/)

## Wireshark and TShark

**Purpose:** inspect packet evidence. Wireshark provides a graphical packet tree; TShark offers scriptable field extraction using the same protocol-analysis family. This repository uses a generated three-packet file, not captured user traffic.

```bash
tshark -n -r generated/traffic.pcap -Y 'dns.flags.response == 0' -T fields -e dns.qry.name
tshark -n -r generated/traffic.pcap -Y 'dns.flags.response == 1' -T fields -e dns.a
tshark -n -r generated/traffic.pcap -Y 'http.request' -T fields -e http.request.uri
```

`-r` reads a file; `-Y` is a display filter; `-T fields` selects fields and `-e` names them. Expect `lab.example.test`, `192.0.2.50` and `/docs`. Open the same file in Wireshark using **File → Open**, enter `dns || http` in the display-filter bar, and expand DNS/HTTP fields. Do not start a live capture for this lab. Capture filters and display filters use different syntax.

**Practice:** identify request versus answer using the DNS response bit. Explain why plaintext HTTP reveals a path. The file has no complete TCP handshake and cannot prove a completed HTTP session. Offline HTTP uses port 8080, independently of the live server on 8765. GUI steps require manual verification; CI checks TShark only.

[Official Kali package and usage](https://www.kali.org/tools/wireshark/) · [Wireshark user guide](https://www.wireshark.org/docs/wsug_html_chunked/)

## tcpdump

**Purpose:** concise packet summaries and capture-filter expressions. Here it reads an existing file, so root access and capture privileges are unnecessary.

```bash
tcpdump -nn -r generated/traffic.pcap udp port 53
```

`-nn` avoids name and service resolution, `-r` reads the fixture, and `udp port 53` selects DNS packets in this example. Expect one query and one answer. Compare timestamps, source/destination pairs and the returned address. A port number alone does not establish that traffic is legitimate DNS. Name-resolution options can otherwise create additional traffic and confusing output.

**Practice:** explain why the third packet is excluded. **Common error:** putting a Wireshark display filter such as `dns.flags.response == 0` into tcpdump; its filter language differs.

[Official Kali package and usage](https://www.kali.org/tools/tcpdump/) · [tcpdump manual](https://www.tcpdump.org/manpages/tcpdump.1.html)

## Scapy

**Purpose:** programmatically read and reason about packet structures. Scapy also sends packets, but this exercise only reads the synthetic file. Install `python3-scapy` through Kali's package manager and use system `python3`.

```bash
python3 - <<'PY'
from scapy.all import rdpcap, DNSQR, IP
packets = rdpcap('generated/traffic.pcap')
print('Packet count:', len(packets))
print('First source:', packets[0][IP].src)
print('DNS name:', packets[0][DNSQR].qname.decode())
PY
```

Expect three packets, source `192.0.2.10` and `lab.example.test.` (a final dot denotes the DNS root). Index `0` is the first packet. `rdpcap` loads a file; it does not transmit. Check layer presence before indexing unknown captures, and avoid loading enormous files into memory.

**Practice:** print summaries for each packet and compare them with TShark. **Common error:** a virtual environment may not see packages installed for system Python. Do not solve this by running a root pip install.

[Official Kali package and usage](https://www.kali.org/tools/scapy/) · [Scapy reading packet files](https://scapy.readthedocs.io/en/latest/usage.html#reading-pcap-files)
