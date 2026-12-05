# Tutorial: Active TCP Session Hijacking on Telnet & Defense Using SSH

This step-by-step tutorial walks you through the entire project — from building the lab environment to demonstrating all three attack/defense phases.

---

## Prerequisites

- **Docker** (v20.10+) and **Docker Compose** (v2.0+) installed
- Linux system (recommended)
- Two terminal windows (minimum)

---

## Step 1: Build and Start the Lab

```bash
cd CourseProject
sudo docker compose build
sudo docker compose up -d
```

Verify all containers are running:

```bash
sudo docker compose ps
```

Expected output:
```
NAME       IMAGE                    COMMAND               SERVICE    STATUS
server     courseproject-server     "/setup.sh"           server     Up
client     courseproject-client     "tail -f /dev/null"   client     Up
attacker   courseproject-attacker   "tail -f /dev/null"   attacker   Up
```

### Network Layout

| Container | IP Address | Role |
|-----------|-----------|------|
| Server    | `10.0.0.2` | Runs Telnet (port 23) and SSH (port 22) |
| Client    | `10.0.0.3` | Legitimate user connecting to server |
| Attacker  | `10.0.0.4` | Eavesdrops and injects packets |

Test credentials: **testuser** / **password123**

---

## Step 2: Verify Connectivity

Test that client can reach the server:

```bash
sudo docker exec -it client ping -c 2 server
```

Test Telnet is working:

```bash
sudo docker exec -it client bash -c "echo 'quit' | telnet server 23"
```

Test SSH is working:

```bash
sudo docker exec -it client sshpass -p password123 ssh -o StrictHostKeyChecking=no testuser@server echo 'SSH OK'
```

---

## Phase 1: Normal Telnet Communication

**Goal:** Show that Telnet transmits everything — including credentials — in **plain text**.

### Terminal 1 — Start the Attacker Sniffer

```bash
sudo docker exec -it attacker python3 /scripts/sniff_telnet.py
```

You will see:
```
╔══════════════════════════════════════════════════════╗
║       PHASE 1/2: TELNET TRAFFIC SNIFFER             ║
║       Capturing plaintext Telnet traffic...          ║
╚══════════════════════════════════════════════════════╝
[*] Sniffing Telnet traffic on port 23...
[*] Waiting for Telnet session from client...
```

### Terminal 2 — Start the Client Telnet Session

```bash
sudo docker exec -it client /scripts/phase1_telnet.sh
```

### What You'll See (Attacker Terminal)

The sniffer will display **every packet** in real time:

```
──────────────────────────────────────────────────────────
  [CLIENT → SERVER]
  10.0.0.3:54321 → 10.0.0.2:23
  SEQ: 12345678  |  ACK: 87654321
  Payload (8 bytes): testuser
  Raw hex: 746573747573657200
──────────────────────────────────────────────────────────

──────────────────────────────────────────────────────────
  [CLIENT → SERVER]
  10.0.0.3:54321 → 10.0.0.2:23
  SEQ: 12345686  |  ACK: 87654340
  Payload (11 bytes): password123
  Raw hex: 70617373776f726431323300
──────────────────────────────────────────────────────────
```

**Key observations:**
- ✅ `testuser` appears in plain text
- ✅ `password123` appears in plain text
- ✅ All commands (`whoami`, `id`, `ls`) are readable
- ✅ TCP SEQ/ACK numbers are visible for each packet

Press **Ctrl+C** in Terminal 1 to stop the sniffer. A pcap file is saved to `/tmp/telnet_capture.pcap`.

### Conclusion

> Telnet has **zero encryption**. Any machine on the same network can passively read all data, including login credentials.

---

## Phase 2: Active Session Hijacking

**Goal:** Use observed TCP sequence numbers to **inject a forged command** into an active Telnet session.

### Terminal 1 — Start an Interactive Telnet Session (Client)

```bash
sudo docker exec -it client telnet server
```

Log in:
```
login: testuser
Password: password123
```

Type a few commands to generate traffic:
```bash
whoami
ls
pwd
```

**Keep this session open** — do not exit.

### Terminal 2 — Run the Hijack Script (Attacker)

```bash
sudo docker exec -it attacker python3 /scripts/hijack_telnet.py
```

The script will:
1. **Sniff** the active session to learn TCP sequence numbers
2. **Craft** a forged TCP packet impersonating the client
3. **Inject** a malicious command: `echo 'HACKED_BY_ATTACKER' > /tmp/pwned`

You'll see output like:
```
[✓] Session learned successfully!
    Client: 10.0.0.3:54321
    Server: 10.0.0.2:23
    Packets observed: 15

════════════════════════════════════════════════════════════
  INJECTING FORGED PACKET
════════════════════════════════════════════════════════════
  Spoofed Source: 10.0.0.3:54321
  Target:         10.0.0.2:23
  SEQ:            87654340
  ACK:            12345700
  Command:        echo 'HACKED_BY_ATTACKER' > /tmp/pwned
════════════════════════════════════════════════════════════

[✓] Forged packet sent successfully!
```

### Verify the Attack

```bash
sudo docker exec -it server cat /tmp/pwned
```

Expected output:
```
HACKED_BY_ATTACKER
```

**The server executed the attacker's command** as if it came from the legitimate client!

### How the Attack Works

```
1. Client ←──── Telnet (plaintext) ────→ Server
                      ↑
2. Attacker sniffs traffic, observes:
   - Client IP and port
   - TCP sequence numbers (SEQ/ACK)
                      ↓
3. Attacker crafts a FORGED packet:
   - Source IP: Client's IP (spoofed)
   - SEQ number: What the server expects next
   - Payload: malicious command
                      ↓
4. Server receives the packet, validates SEQ → ACCEPTS IT
   - The command runs as if the client sent it
```

### Conclusion

> TCP sequence numbers are the **only validation** in a Telnet session. Once observed, an attacker can inject arbitrary commands. TCP alone provides **no encryption or authentication**.

---

## Phase 3: Defense Using SSH

**Goal:** Show that SSH **encrypts all traffic** and **rejects injected packets**.

### Terminal 1 — Start the SSH Sniffer (Attacker)

```bash
sudo docker exec -it attacker python3 /scripts/sniff_ssh.py
```

### Terminal 2 — Start the Client SSH Session

```bash
sudo docker exec -it client /scripts/phase3_ssh.sh
```

### What You'll See (Attacker Terminal)

```
──────────────────────────────────────────────────────────
  [CLIENT → SERVER]
  10.0.0.3:45678 → 10.0.0.2:22
  SEQ: 98765432  |  ACK: 23456789
  Payload size: 64 bytes
  Raw hex: 7d3f8a2b1c4e9f0d...
  [✗] ENCRYPTED - Cannot read payload contents!
  [✗] No credentials, commands, or data visible!
──────────────────────────────────────────────────────────
```

The script also **attempts injection** and shows:

```
════════════════════════════════════════════════════════════
  ATTEMPTING SSH SESSION INJECTION (will fail)
════════════════════════════════════════════════════════════
  [*] Sending forged packet with plaintext command...
  [*] Packet sent!

  [✗] RESULT: Injection FAILED!
  [✗] Reasons:
      1. SSH payload is ENCRYPTED
      2. SSH uses Message Authentication Codes (MAC)
      3. SSH maintains its own encrypted sequence counters
════════════════════════════════════════════════════════════
```

### Verify Injection Failed

```bash
sudo docker exec -it server cat /tmp/pwned_ssh
```

Expected:
```
cat: /tmp/pwned_ssh: No such file or directory
```

The file was **never created** — SSH rejected the forged packet.

### Why SSH Prevents Hijacking

| Defense | Explanation |
|---------|-------------|
| **Encryption** (AES-256/ChaCha20) | All data is encrypted; attacker cannot read or produce valid ciphertext |
| **MAC** (HMAC-SHA2/Poly1305) | Each packet has a cryptographic integrity tag; modifications are detected |
| **Key Exchange** (Diffie-Hellman) | Session keys are negotiated, never transmitted; attacker cannot derive them |
| **SSH Sequence Numbers** | SSH has its own encrypted counters, independent of TCP SEQ numbers |

### Conclusion

> SSH provides **encryption + integrity + authentication**, making session hijacking practically impossible even for an attacker on the same network.

---

## Comparison Summary

| Feature | Telnet | SSH |
|---------|--------|-----|
| Data encryption | ❌ None | ✅ AES-256 / ChaCha20 |
| Integrity check | ❌ None | ✅ HMAC / Poly1305 |
| Credential protection | ❌ Plaintext | ✅ Encrypted |
| Session hijacking | ✅ Possible | ❌ Prevented |
| Packet injection | ✅ Accepted | ❌ Rejected |

---

## Cleanup

```bash
# Stop and remove all containers
sudo docker compose down

# Also remove built images
sudo docker compose down --rmi all

# Full cleanup including volumes
sudo docker compose down -v --remove-orphans
```

---

## Automated Test

To run all three phases automatically:

```bash
sudo bash run_all.sh
```

This script builds the lab, runs all phases, and verifies results in sequence.

---

*This project is for educational purposes only. All testing is performed in an isolated Docker environment.*
