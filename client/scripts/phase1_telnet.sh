#!/usr/bin/expect -f
#
# Phase 1: Normal Telnet Communication
# Demonstrates that Telnet sends credentials and commands in plain text.
# Run the attacker's sniff_telnet.py FIRST in another terminal to observe traffic.
#

set timeout 10

puts "============================================"
puts " Phase 1: Normal Telnet Communication"
puts "============================================"
puts "Connecting to server via Telnet..."
puts "(Run attacker sniff_telnet.py to observe traffic)\n"

spawn telnet server

# Wait for login prompt and send username
expect {
    "login:" { send "testuser\r" }
    timeout  { puts "ERROR: No login prompt"; exit 1 }
}

# Wait for password prompt and send password
expect {
    "Password:" { send "password123\r" }
    timeout     { puts "ERROR: No password prompt"; exit 1 }
}

# Wait for shell prompt
expect {
    "\\$" { }
    timeout { puts "ERROR: Login failed"; exit 1 }
}

puts "\n--- Logged in successfully! Running commands ---\n"

# Run sample commands that will be visible in plain text
send "whoami\r"
expect "\\$"

send "id\r"
expect "\\$"

send "ls -la /home/testuser\r"
expect "\\$"

send "echo 'This is a SECRET message transmitted over Telnet'\r"
expect "\\$"

send "cat /etc/hostname\r"
expect "\\$"

puts "\n--- All commands executed. Telnet session complete ---"
puts "Check the attacker terminal to see captured plaintext traffic!\n"

send "exit\r"
expect eof
