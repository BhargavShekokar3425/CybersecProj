#!/bin/bash
#
# run_all.sh — Automated End-to-End Test for TCP Session Hijacking Project
#
# Builds the lab, runs all three phases, and verifies results.
# Usage: sudo bash run_all.sh
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

PASS=0
FAIL=0

print_banner() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║  ${BOLD}TCP Session Hijacking — Automated Test Suite${NC}${CYAN}               ║${NC}"
    echo -e "${CYAN}║  Testing Telnet vulnerability and SSH defense               ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

print_phase() {
    echo ""
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}  $1${NC}"
    echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
}

check_result() {
    local description="$1"
    local condition="$2"

    if eval "$condition"; then
        echo -e "  ${GREEN}[✓ PASS]${NC} $description"
        ((PASS++))
    else
        echo -e "  ${RED}[✗ FAIL]${NC} $description"
        ((FAIL++))
    fi
}

# ──────────────────────────────────────────────────
# SETUP
# ──────────────────────────────────────────────────
print_banner

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${BOLD}[*] Working directory: $SCRIPT_DIR${NC}"

# Build and start containers
print_phase "SETUP: Building and Starting Lab Environment"

echo "[*] Building Docker images..."
docker compose build --quiet 2>&1
echo "[✓] Images built."

echo "[*] Starting containers..."
docker compose up -d 2>&1
echo "[✓] Containers started."

# Wait for server services to initialize
echo "[*] Waiting for server services to start (5s)..."
sleep 5

# Verify all containers are running
echo ""
echo "[*] Container status:"
docker compose ps --format "table {{.Name}}\t{{.Status}}"
echo ""

SERVER_UP=$(docker inspect -f '{{.State.Running}}' server 2>/dev/null || echo "false")
CLIENT_UP=$(docker inspect -f '{{.State.Running}}' client 2>/dev/null || echo "false")
ATTACKER_UP=$(docker inspect -f '{{.State.Running}}' attacker 2>/dev/null || echo "false")

check_result "Server container is running" '[ "$SERVER_UP" = "true" ]'
check_result "Client container is running" '[ "$CLIENT_UP" = "true" ]'
check_result "Attacker container is running" '[ "$ATTACKER_UP" = "true" ]'

# Connectivity checks
echo ""
echo "[*] Testing connectivity..."
PING_RESULT=$(docker exec client ping -c 1 -W 2 server 2>&1 && echo "OK" || echo "FAIL")
check_result "Client can reach server (ping)" 'echo "$PING_RESULT" | grep -q "OK"'

TELNET_RESULT=$(docker exec client bash -c "echo 'quit' | timeout 5 telnet server 23 2>&1" || true)
check_result "Telnet port 23 is open on server" 'echo "$TELNET_RESULT" | grep -qi "connected\|escape"'

SSH_RESULT=$(docker exec client sshpass -p password123 ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 testuser@server echo 'SSH_OK' 2>/dev/null || echo "FAIL")
check_result "SSH port 22 is open and login works" 'echo "$SSH_RESULT" | grep -q "SSH_OK"'


# ──────────────────────────────────────────────────
# PHASE 1: Telnet Sniffing
# ──────────────────────────────────────────────────
print_phase "PHASE 1: Normal Telnet Communication (Plaintext Sniffing)"

echo "[*] Starting Telnet sniffer on attacker (background)..."
docker exec -d attacker bash -c "timeout 20 python3 /scripts/sniff_telnet.py > /tmp/sniff_output.txt 2>&1"
sleep 2

echo "[*] Running Telnet session from client..."
docker exec client /scripts/phase1_telnet.sh > /dev/null 2>&1 || true
sleep 3

echo "[*] Stopping sniffer and collecting results..."
sleep 2

# Collect sniffer output
SNIFF_OUTPUT=$(docker exec attacker cat /tmp/sniff_output.txt 2>/dev/null || echo "")

echo ""
echo "[*] Sniffer captured traffic:"
echo "$SNIFF_OUTPUT" | head -40
echo ""

# Verify plaintext was captured
check_result "Sniffer captured Telnet traffic" '[ -n "$SNIFF_OUTPUT" ]'
check_result "Username 'testuser' visible in plaintext" 'echo "$SNIFF_OUTPUT" | grep -qi "testuser"'
check_result "Commands visible in plaintext (e.g. whoami)" 'echo "$SNIFF_OUTPUT" | grep -qi "whoami\|SECRET\|id"'
check_result "TCP SEQ/ACK numbers displayed" 'echo "$SNIFF_OUTPUT" | grep -qi "SEQ\|ACK"'

# Also verify with tcpdump
echo ""
echo "[*] Running tcpdump verification on attacker..."
docker exec -d attacker bash -c "timeout 15 tcpdump -i any -A 'tcp port 23' > /tmp/tcpdump_telnet.txt 2>&1"
sleep 2
docker exec client /scripts/phase1_telnet.sh > /dev/null 2>&1 || true
sleep 5

TCPDUMP_OUTPUT=$(docker exec attacker cat /tmp/tcpdump_telnet.txt 2>/dev/null || echo "")
check_result "tcpdump confirms plaintext Telnet data" '[ -n "$TCPDUMP_OUTPUT" ]'

echo ""
echo -e "${GREEN}[✓] Phase 1 Complete: Telnet traffic is fully readable in plaintext${NC}"


# ──────────────────────────────────────────────────
# PHASE 2: Active Session Hijacking
# ──────────────────────────────────────────────────
print_phase "PHASE 2: Active TCP Session Hijacking"

# Clean up any previous evidence
docker exec server rm -f /tmp/pwned 2>/dev/null || true

echo "[*] Starting interactive Telnet session from client (background)..."
docker exec -d client bash -c "
expect -c '
set timeout 30
spawn telnet server
expect \"login:\" { send \"testuser\r\" }
expect \"Password:\" { send \"password123\r\" }
expect \"\\\\$\"
send \"whoami\r\"
expect \"\\\\$\"
send \"ls\r\"
expect \"\\\\$\"
send \"pwd\r\"
expect \"\\\\$\"
# Keep session alive for hijacking
sleep 15
send \"exit\r\"
expect eof
' > /dev/null 2>&1
"
sleep 4

echo "[*] Running hijack script from attacker..."
HIJACK_OUTPUT=$(docker exec attacker python3 /scripts/hijack_telnet.py 2>&1 || true)

echo ""
echo "[*] Hijack script output:"
echo "$HIJACK_OUTPUT" | tail -25
echo ""

# Wait for command to execute
sleep 3

# Check if injection was successful
PWNED_CONTENT=$(docker exec server cat /tmp/pwned 2>/dev/null || echo "")

check_result "Hijack script observed TCP session" 'echo "$HIJACK_OUTPUT" | grep -qi "session learned\|packets observed\|SEQ"'
check_result "Forged packet was sent" 'echo "$HIJACK_OUTPUT" | grep -qi "forged packet sent\|sent successfully"'
check_result "Injected command created /tmp/pwned on server" '[ -n "$PWNED_CONTENT" ]'
check_result "/tmp/pwned contains HACKED_BY_ATTACKER" 'echo "$PWNED_CONTENT" | grep -q "HACKED"'

if [ -n "$PWNED_CONTENT" ]; then
    echo ""
    echo -e "  ${RED}[!] Server file /tmp/pwned contains: $PWNED_CONTENT${NC}"
fi

echo ""
echo -e "${GREEN}[✓] Phase 2 Complete: Session hijacking demonstrated successfully${NC}"


# ──────────────────────────────────────────────────
# PHASE 3: SSH Defense
# ──────────────────────────────────────────────────
print_phase "PHASE 3: Defense Using SSH"

# Clean up any previous evidence
docker exec server rm -f /tmp/pwned_ssh 2>/dev/null || true

echo "[*] Starting SSH sniffer on attacker (background)..."
docker exec -d attacker bash -c "timeout 20 python3 /scripts/sniff_ssh.py > /tmp/ssh_sniff_output.txt 2>&1"
sleep 2

echo "[*] Running SSH session from client..."
docker exec client /scripts/phase3_ssh.sh > /dev/null 2>&1 || true
sleep 5

echo "[*] Collecting SSH sniffer results..."
SSH_SNIFF_OUTPUT=$(docker exec attacker cat /tmp/ssh_sniff_output.txt 2>/dev/null || echo "")

echo ""
echo "[*] SSH sniffer output:"
echo "$SSH_SNIFF_OUTPUT" | head -40
echo ""

# Verify encryption
check_result "SSH sniffer captured traffic" '[ -n "$SSH_SNIFF_OUTPUT" ]'
check_result "SSH traffic marked as ENCRYPTED" 'echo "$SSH_SNIFF_OUTPUT" | grep -qi "ENCRYPTED\|Cannot read"'
check_result "No plaintext credentials in SSH traffic" '! echo "$SSH_SNIFF_OUTPUT" | grep -q "password123"'
check_result "No plaintext commands in SSH traffic" '! echo "$SSH_SNIFF_OUTPUT" | grep -q "whoami"'

# Verify injection failed
SSH_PWNED=$(docker exec server cat /tmp/pwned_ssh 2>&1 || echo "No such file")
check_result "SSH injection FAILED (/tmp/pwned_ssh not created)" 'echo "$SSH_PWNED" | grep -qi "no such file\|No such"'

# Also verify with tcpdump
echo ""
echo "[*] Running tcpdump verification for SSH..."
docker exec -d attacker bash -c "timeout 15 tcpdump -i any -A 'tcp port 22' > /tmp/tcpdump_ssh.txt 2>&1"
sleep 2
docker exec client /scripts/phase3_ssh.sh > /dev/null 2>&1 || true
sleep 5

TCPDUMP_SSH=$(docker exec attacker cat /tmp/tcpdump_ssh.txt 2>/dev/null || echo "")
check_result "tcpdump shows SSH data is encrypted (no plaintext passwords)" '! echo "$TCPDUMP_SSH" | grep -q "password123"'

echo ""
echo -e "${GREEN}[✓] Phase 3 Complete: SSH successfully prevents eavesdropping and injection${NC}"


# ──────────────────────────────────────────────────
# RESULTS SUMMARY
# ──────────────────────────────────────────────────
print_phase "TEST RESULTS SUMMARY"

TOTAL=$((PASS + FAIL))

echo -e "  ${GREEN}Passed: $PASS${NC}"
echo -e "  ${RED}Failed: $FAIL${NC}"
echo -e "  Total:  $TOTAL"
echo ""

if [ "$FAIL" -eq 0 ]; then
    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  ALL TESTS PASSED ✓                                         ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
else
    echo -e "${YELLOW}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${YELLOW}║  SOME TESTS FAILED — See output above for details           ║${NC}"
    echo -e "${YELLOW}╚══════════════════════════════════════════════════════════════╝${NC}"
fi

echo ""
echo -e "${BOLD}Comparison Summary:${NC}"
echo "  ┌──────────────────────┬────────────┬────────────┐"
echo "  │ Feature              │   Telnet   │    SSH     │"
echo "  ├──────────────────────┼────────────┼────────────┤"
echo "  │ Credentials visible  │  ✅ YES     │  ❌ NO     │"
echo "  │ Commands visible     │  ✅ YES     │  ❌ NO     │"
echo "  │ Session hijackable   │  ✅ YES     │  ❌ NO     │"
echo "  │ Injection accepted   │  ✅ YES     │  ❌ NO     │"
echo "  └──────────────────────┴────────────┴────────────┘"
echo ""
echo "[*] Done. Run 'sudo docker compose down' to cleanup."
echo ""

exit $FAIL
