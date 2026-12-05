# Active TCP Session Hijacking on Telnet & Defense Using SSH

A Docker-based cybersecurity lab demonstrating **active TCP session hijacking** on an unencrypted Telnet session and showing how **SSH prevents** such attacks using encryption and integrity protection.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Phase 1: Normal Telnet Communication](#phase-1-normal-telnet-communication)
- [Phase 2: Active Session Hijacking](#phase-2-active-session-hijacking)
- [Phase 3: Defense Using SSH](#phase-3-defense-using-ssh)
- [Cleanup](#cleanup)
- [Expected Outcomes](#expected-outcomes)
- [Technical Details](#technical-details)

---

## Overview

| Protocol | Encryption | Integrity Check | Session Hijacking |
|----------|-----------|----------------|-------------------|
| Telnet   | ❌ None    | ❌ None         | ✅ Vulnerable      |
| SSH      | ✅ AES/ChaCha20 | ✅ HMAC/Poly1305 | ❌ Protected    |

This project uses three Docker containers on an isolated network:

- **Server** (`10.0.0.2`) — Runs Telnet and SSH servers
- **Client** (`10.0.0.3`) — Initiates Telnet/SSH sessions
- **Attacker** (`10.0.0.4`) — Sniffs traffic and injects packets

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                Docker Bridge Network (10.0.0.0/24)       │
│                                                          │
│  ┌──────────┐    ┌──────────┐    ┌──────────────────┐   │
│  │  CLIENT   │    │  SERVER   │    │    ATTACKER       │   │
│  │ 10.0.0.3  │◄──►│ 10.0.0.2  │    │    10.0.0.4       │   │
│  │           │    │           │    │                    │   │
│  │ • telnet  │    │ • telnetd │    │ • scapy (sniff)   │   │
│  │ • ssh     │    │ • sshd    │    │ • tcpdump          │   │
│  │ • expect  │    │ • xinetd  │    │ • packet injection │   │
│  └──────────┘    └──────────┘    └──────────────────┘   │
│        │                │                 │ (sniff)       │
│        └────────────────┴─────────────────┘              │
│                    Traffic Flow                          │
└─────────────────────────────────────────────────────────┘
```

## Prerequisites

- **Docker** (version 20.10+)
- **Docker Compose** (version 2.0+)
- Linux system (recommended)

## Quick Start

### 1. Build and Start All Containers

```bash
cd CourseProject
docker-compose build
docker-compose up -d
```

### 2. Verify All Containers Are Running

```bash
docker-compose ps
```

Expected output:
```
NAME       STATUS
server     Up
client     Up
attacker   Up
```

---

## Phase 1: Normal Telnet Communication

**Goal:** Demonstrate that Telnet transmits credentials and data in **plain text**.

### Step 1: Start the Telnet Sniffer (Attacker Terminal)

```bash
docker exec -it attacker python3 /scripts/sniff_telnet.py
```

### Step 2: Start Telnet Session (Client Terminal)

Open a **new terminal** and run:

```bash
docker exec -it client /scripts/phase1_telnet.sh
```

### What to Observe

In the **attacker terminal**, you will see:
- ✅ Username (`testuser`) transmitted in plain text
- ✅ Password (`password123`) transmitted in plain text
- ✅ All commands (`whoami`, `id`, `ls`) visible
- ✅ All command outputs readable
- ✅ TCP sequence numbers for each packet

**Press `Ctrl+C`** in the attacker terminal to stop sniffing.

### Key Takeaway

> **Telnet provides ZERO encryption.** Anyone on the same network can read all data, including credentials.

---

## Phase 2: Active Session Hijacking

**Goal:** Inject a forged command into an active Telnet session using observed TCP sequence numbers.

### Step 1: Start an Interactive Telnet Session (Client Terminal)

```bash
docker exec -it client telnet server
```

Log in with `testuser` / `password123` and type a few commands to generate traffic.

### Step 2: Run the Hijack Script (Attacker Terminal)

Open a **new terminal** and run:

```bash
docker exec -it attacker python3 /scripts/hijack_telnet.py
```

### Step 3: Verify the Attack Succeeded

```bash
docker exec -it server cat /tmp/pwned
```

Expected output:
```
HACKED_BY_ATTACKER
```

### How It Works

1. The attacker **sniffs** the active Telnet session to learn TCP sequence/acknowledgment numbers
2. The attacker **crafts a TCP packet** with:
   - Source IP spoofed as the client (`10.0.0.3`)
   - Correct TCP sequence number (what the server expects next)
   - Malicious payload: `echo 'HACKED_BY_ATTACKER' > /tmp/pwned`
3. The server **accepts the packet** because TCP only validates sequence numbers, not the sender's identity
4. The command executes on the server as if it came from the legitimate client

### Key Takeaway

> **TCP sequence numbers are the only "authentication" in a Telnet session.** Once observed, the attacker can inject arbitrary commands.

---

## Phase 3: Defense Using SSH

**Goal:** Show that SSH encryption and integrity checks **prevent** both eavesdropping and session hijacking.

### Step 1: Start the SSH Sniffer (Attacker Terminal)

```bash
docker exec -it attacker python3 /scripts/sniff_ssh.py
```

### Step 2: Start SSH Session (Client Terminal)

Open a **new terminal** and run:

```bash
docker exec -it client /scripts/phase3_ssh.sh
```

### What to Observe

In the **attacker terminal**, you will see:
- ❌ **No readable credentials** — everything is encrypted
- ❌ **No readable commands** — payload is encrypted binary data
- ❌ **Injection attempt FAILS** — the script automatically attempts injection and it is rejected

### Verify Injection Failed

```bash
docker exec -it server cat /tmp/pwned_ssh
```

Expected output:
```
cat: /tmp/pwned_ssh: No such file or directory
```

The file was **never created** because SSH rejected the forged packet.

### Why SSH Prevents Hijacking

| Defense Layer | How It Works |
|--------------|-------------|
| **Encryption** (AES-256 / ChaCha20) | All payload data is encrypted; attacker cannot read or craft valid data |
| **Message Authentication Code (MAC)** | Each packet has a cryptographic hash; any modification is detected |
| **SSH Sequence Numbers** | SSH maintains its own encrypted counters, independent of TCP seq numbers |
| **Key Exchange** (Diffie-Hellman) | Session keys are never transmitted; attacker cannot derive them |

### Key Takeaway

> **SSH provides encryption, integrity, and authentication** — making session hijacking practically impossible.

---

## Cleanup

```bash
# Stop all containers
docker-compose down

# Remove images (optional)
docker-compose down --rmi all

# Remove volumes and orphans
docker-compose down -v --remove-orphans
```

---

## Expected Outcomes

| Phase | Protocol | Eavesdropping | Injection | Result |
|-------|----------|--------------|-----------|--------|
| 1     | Telnet   | ✅ All data visible | —        | **Vulnerable** |
| 2     | Telnet   | ✅ Seq numbers observed | ✅ Command injected | **Hijacked** |
| 3     | SSH      | ❌ Data encrypted | ❌ Injection rejected | **Protected** |

## Technical Details

### Project Structure

```
CourseProject/
├── docker-compose.yml          # Orchestrates all containers
├── README.md                   # This file
├── server/
│   ├── Dockerfile              # Ubuntu + telnetd + sshd
│   └── setup.sh                # Starts services
├── client/
│   ├── Dockerfile              # Ubuntu + telnet + ssh clients
│   └── scripts/
│       ├── phase1_telnet.sh    # Automated Telnet session
│       └── phase3_ssh.sh       # Automated SSH session
└── attacker/
    ├── Dockerfile              # Python + Scapy + tcpdump
    ├── requirements.txt        # Python dependencies
    └── scripts/
        ├── sniff_telnet.py     # Telnet traffic sniffer
        ├── hijack_telnet.py    # TCP session hijacker
        └── sniff_ssh.py        # SSH traffic analyzer
```

### Network Configuration

- **Network:** `10.0.0.0/24` (Docker bridge)
- **Server:** `10.0.0.2` (ports 22, 23)
- **Client:** `10.0.0.3`
- **Attacker:** `10.0.0.4` (privileged mode, NET_ADMIN + NET_RAW)

### Tools Used

- **Scapy** — Packet crafting, sniffing, and injection (Python)
- **tcpdump / tshark** — Network traffic capture
- **expect** — Automated Telnet session scripting
- **sshpass** — Non-interactive SSH password authentication
- **xinetd** — Telnet daemon management

### Test Credentials

- **Username:** `testuser`
- **Password:** `password123`

---

## Conclusion

This project demonstrates:
1. **Telnet is fundamentally insecure** — credentials and commands are transmitted in plain text
2. **TCP alone provides no security** — sequence numbers can be observed and spoofed
3. **Active session hijacking is practical** — an attacker on the same network can inject commands
4. **SSH is the proper defense** — encryption, integrity checks, and key exchange prevent all these attacks

> **Always use SSH instead of Telnet for remote administration.**

---

*This project is for educational purposes only. All testing is performed in an isolated Docker environment.*
