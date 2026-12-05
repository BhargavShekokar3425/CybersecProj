#!/bin/bash
# Start SSH server
service ssh start

# Start xinetd (which manages telnetd)
xinetd -stayalive -dontfork &

echo "=========================================="
echo " Server is running"
echo " Telnet: port 23"
echo " SSH:    port 22"
echo " User:   testuser / password123"
echo "=========================================="

# Keep container alive
wait
