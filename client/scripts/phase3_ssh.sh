#!/bin/bash
#
# Phase 3: SSH Defense Demonstration
# Demonstrates that SSH encrypts all traffic, preventing eavesdropping.
# Run the attacker's sniff_ssh.py FIRST in another terminal to observe traffic.
#

echo "============================================"
echo " Phase 3: Defense Using SSH"
echo "============================================"
echo "Connecting to server via SSH..."
echo "(Run attacker sniff_ssh.py to observe traffic)"
echo ""

# Disable strict host key checking for lab environment
export SSHPASS='password123'

echo "--- Running commands over SSH ---"
echo ""

# Run the same commands as in Telnet to compare
sshpass -e ssh -o StrictHostKeyChecking=no testuser@server << 'COMMANDS'
echo "=== SSH Session Started ==="
whoami
id
ls -la /home/testuser
echo 'This is a SECRET message transmitted over SSH'
cat /etc/hostname
echo "=== SSH Session Complete ==="
COMMANDS

echo ""
echo "--- SSH session complete ---"
echo "Check the attacker terminal - all traffic is ENCRYPTED!"
echo "The attacker cannot read any commands or output."
echo ""
