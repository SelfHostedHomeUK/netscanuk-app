![Netscan — Scan. Analyse. Understand.](docs/netscan-header.jpg)
# Netscan

**Home network security scanning with nmap and AI-powered analysis.**

Netscan scans a device on your home LAN with nmap, sends the results to Claude AI for analysis, and produces a plain English security report with a prioritised remediation plan and a downloadable bash fix script.

Built for self-hosters running Raspberry Pis, home servers, NAS boxes, and Docker stacks — not for enterprise security teams.

**Live at [netscan.uk](https://netscan.uk)**

---

## What it does

1. **Scans** — nmap scans the top 1000 ports on a target IP, runs service fingerprinting, version detection, NSE vulnerability scripts, SSL/TLS checks, and SSH auth method detection
2. **Analyses** — findings go to Claude AI, which acts as a home-network-aware security analyst and produces a structured report
3. **Reports** — executive summary, technical breakdown, attack path analysis, prioritised remediation plan, and a downloadable bash script to fix what it found

Scan time: **2–5 minutes** per host, and up to 40 minutes for a whole network.

This part needs an Anthropic API key.

### Find devices

**Find devices** looks round your whole LAN and saves what it finds as a file for the [Homelab Schematic Prompt Builder](https://github.com/SelfHostedHomeUK/homelab-schematic-prompt-builder). Your devices, IP addresses, NFS shares and the services it recognises are filled in, ready for you to add the wiring.

- It doesn't use AI, and nothing it finds leaves your network.
- Device types are best guesses, so check them.
- A scan can't see how things are connected. Cables, WiFi, USB disks, tunnels, and which box a VM runs on are yours to add.
- Phones and tablets that are asleep may not show up.
- Some WiFi extenders only answer on their own WiFi, so you may need to add yours by hand.

---

## What it finds

In real scans across a typical home setup, Netscan found:

- InfluxDB instance with no authentication enabled
- qBittorrent web UI serving credentials over plain HTTP
- NFS shares open to the entire LAN
- SSH password authentication left enabled
- Services running in development mode (verbose error output)
- Docker ports unnecessarily bound to `0.0.0.0`

---

## Requirements

- Docker and Docker Compose
- An [Anthropic API key](https://console.anthropic.com)
- Linux host (the container uses `network_mode: host` so nmap can reach your LAN)

---

## Quick start

```bash
git clone https://github.com/SelfHostedHomeUK/netscanuk-app.git
cd netscanuk-app
```

Create `app/.env`:

```env
ANTHROPIC_API_KEY=sk-ant-...
PORT=3004
```

Start the container:

```bash
docker compose up -d
```

Open `http://localhost:3004`, enter a target IP on your LAN, and start a scan.

---

## Stack

| Component | Role |
|-----------|------|
| **nmap** | Port scanning, service detection, NSE scripts |
| **Node.js / Express** | Backend, scan orchestration, API |
| **Claude AI** | Security analysis and report generation |
| **Docker** | Single container deployment |

The container runs as `node:24-alpine` with nmap installed. `network_mode: host` gives nmap direct access to the physical LAN — required for accurate scanning.

---

## Project structure

```
netscanuk-app/
├── app/
│   ├── server.js          # Express backend — scan, analyse, remediate
│   ├── devices.js         # Turns a LAN scan into a device list
│   ├── Dockerfile         # node:24-alpine + nmap
│   ├── package.json
│   ├── .env.example
│   └── public/
│       ├── index.html     # Security scan page
│       └── devices.html   # Find devices page
├── compose.yaml           # Single-container stack
└── README.md
```

---

## How the scan works

nmap is called with:

```
-sV                   # Service and version detection
-sC                   # Default NSE scripts
--script=...          # Additional targeted scripts (SSL, SSH, HTTP, FTP, SNMP)
-sT                   # Ordinary connections, so Docker's own ports are seen
--host-timeout 5m     # 5 minute max per host
--open                # Only report open ports
-oX -                 # XML output to stdout for parsing
```

The XML output is parsed into a structured findings array and sent to Claude with a prompt focused on home network context.

---

## Security

- **There is no login.** Anyone on your network who can reach port 3004 can start a scan and use your Anthropic API credit. Keep it on your LAN, never expose it to the internet, and stop the container when you're not using it.
- **Targets are checked.** Only an IPv4 address, a range such as `192.168.1.10-50`, or a network of /24 or smaller is accepted.
- **Read the remediation script before you run it.** It is written by an AI from the scan results, and those include text sent back by the devices themselves.

**If you installed Netscan before version 2.1.0, update it.** Earlier versions passed the target to a system shell unchecked, so anyone who could reach the page could run commands inside the container.

```bash
git pull
docker compose up -d --build
```

---

## Legal

Netscan is provided for use on networks and systems you own or have explicit 
written permission to scan. Unauthorised scanning may be illegal in your 
jurisdiction. This tool is provided as-is with no warranty of any kind. 
The authors, contributors, and Self Hosted Home UK accept no liability for 
any damages, data loss, legal consequences, or misuse arising from its use. 
Use entirely at your own risk.

---

## Licence

MIT — self-host it, fork it, improve it.

---

*Built by [Self Hosted Home UK](https://selfhostedhome.co.uk)*
