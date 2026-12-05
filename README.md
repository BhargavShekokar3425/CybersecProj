# Telnet vs. SSH | Docker Network Security Lab

This lab compares two ways to open a remote shell. Telnet carries credentials, commands, and terminal output in plaintext. SSH encrypts and authenticates session traffic after key exchange, so a network observer can still see connection metadata while the shell contents stay private.

## What the comparison shows

| Property | Telnet | SSH |
| --- | --- | --- |
| Credentials and shell traffic | Readable to an observer who can capture the traffic | Encrypted after key exchange |
| Session integrity | No cryptographic integrity protection | Detects unauthorized changes to protected SSH messages |
| Server identity | No cryptographic host verification | The client can verify the server's host key |
| Network metadata | IP addresses, ports, timing, and packet sizes remain visible | IP addresses, ports, timing, and packet sizes remain visible |

TCP delivers an ordered byte stream. SSH adds confidentiality, integrity, and host authentication above that transport. Host authentication depends on verifying the server's key. An SSH connection can still be interrupted at the network layer.

## Lab topology

The services share a Docker bridge on 10.0.0.0/24. Compose publishes no service ports to the host.

| Service | Address | Role |
| --- | --- | --- |
| **server** | 10.0.0.2 | Runs OpenSSH on port 22 and Telnet on port 23 |
| **client** | 10.0.0.3 | Opens remote shell sessions using either protocol |
| **attacker** | 10.0.0.4 | Holds the project's packet-analysis tooling and runs with elevated network privileges |

```mermaid
flowchart LR
    Host[Host terminal]
    subgraph Bridge[Docker bridge - hijack_net - 10.0.0.0/24]
        Client[client - 10.0.0.3]
        subgraph Server[server - 10.0.0.2]
            Telnet[xinetd and telnetd - TCP 23]
            SSH[OpenSSH sshd - TCP 22]
            Shell[Remote shell as testuser]
            Telnet --> Shell
            SSH --> Shell
        end
        Analysis[attacker - 10.0.0.4 - packet analysis tools]
        Client <-->|Telnet| Telnet
        Client <-->|SSH| SSH
    end
    Host -->|docker compose exec| Client
```

Compose builds the server and client from Ubuntu 22.04 images and the analysis service from Python 3.11 Slim. The server startup script starts OpenSSH and xinetd. When a Telnet connection arrives, xinetd launches the Telnet daemon. Both login paths use the same local Linux account, so the commands run with the same user permissions. The analysis service is a separate bridge peer with raw network access. Its placement represents network membership and is outside the client-server login path.

## Connection workflow

```mermaid
sequenceDiagram
    participant C as Client container
    participant S as Server container
    C->>S: Open TCP connection to port 23
    S-->>C: Negotiate Telnet options and prompt for login
    C->>S: Send credentials and shell input in plaintext
    S-->>C: Return shell output in plaintext
    Note over C,S: Close the Telnet session
    C->>S: Open TCP connection to port 22
    C->>S: Exchange SSH versions and negotiate algorithms
    S-->>C: Prove possession of the host key during key exchange
    Note over C,S: Client verifies host identity and both sides derive session keys
    C->>S: Authenticate and open a shell inside the protected session
    S-->>C: Return encrypted, integrity-protected shell output
```

## How to interpret the results

Running the same commands against the same account keeps the comparison focused on the connection. `whoami` identifies the server-side user and `hostname` identifies the container executing the command. Matching output confirms both protocols reach a working shell under the same account. The difference is visible in the bytes exchanged across the network.

TCP sequence numbers let each endpoint order bytes and recognize gaps or duplicates. Telnet carries login data and terminal input alongside protocol control bytes without cryptographic integrity protection for the shell traffic. SSH uses the negotiated integrity mechanism and session keys to authenticate protected messages. If modified data reaches the SSH protocol layer, that check can fail and terminate the connection.

SSH verifies the server and the user at different points. Host-key verification establishes the server's identity during key exchange. User authentication follows inside the encrypted connection. A network observer can still see the initial SSH version strings and metadata such as endpoint addresses, timing, and packet sizes. Both endpoints still handle plaintext when reading terminal input or producing output.

```mermaid
flowchart LR
    Terminal["Host terminal"]
    subgraph Lab["Docker bridge · hijack_net · 10.0.0.0/24"]
        Client["client · 10.0.0.3"]
        subgraph Server["server · 10.0.0.2"]
            Telnet["xinetd → telnetd · TCP 23"]
            SSH["OpenSSH sshd · TCP 22"]
            Shell["Shell as testuser"]
            Telnet --> Shell
            SSH --> Shell
        end
        Analysis["attacker · 10.0.0.4<br/>Python, Scapy, tcpdump, tshark"]
        Client <-->|Telnet| Telnet
        Client <-->|SSH| SSH
    end
    Terminal -->|docker compose exec| Client
```

Compose builds each service from its own directory. The server and client use Ubuntu 22.04, and the analysis container uses Python 3.11 Slim. At startup, the server launches OpenSSH and starts xinetd, which handles incoming Telnet connections. Both services authenticate against the same local Linux account. The client stays running so you can open either connection from it on demand. The analysis container is a separate bridge peer with raw network access and is outside the login path.

## Connection workflow

```mermaid
sequenceDiagram
    participant C as Client container
    participant S as Server container
    C->>S: Open TCP connection to port 23
    S-->>C: Negotiate Telnet options and prompt for login
    C->>S: Send credentials and shell input in plaintext
    S-->>C: Return shell output in plaintext
    Note over C,S: Close the Telnet session
    C->>S: Open TCP connection to port 22
    C->>S: Exchange SSH versions and negotiate algorithms
    S-->>C: Present host key and prove possession during key exchange
    Note over C,S: Client verifies the host key and both sides derive session keys
    C->>S: Authenticate and open a shell over protected SSH traffic
    S-->>C: Return encrypted and integrity-protected shell output
```

## How to interpret the results

Running the same commands against the same account keeps the comparison focused on the transport. In either session, **whoami** identifies the server-side user and **hostname** identifies the container executing the command. Matching output confirms the remote shells behave the same from the user's perspective. The protocol determines what a network observer could read and what the receiver can authenticate.

TCP sequence numbers let each endpoint order bytes and recognize gaps or duplicates. Those numbers are transport metadata. With Telnet, the stream carries login data and terminal input alongside protocol control bytes, with no cryptographic integrity protection for the shell traffic. With SSH, the negotiated integrity mechanism checks protected messages using session keys. If modified data reaches the SSH layer, verification fails and the connection can close.

SSH server authentication and user authentication occur at different points. The host key establishes which server the client is talking to during key exchange. The password then identifies the user inside the encrypted connection. Initial SSH version strings and connection metadata such as packet timing and sizes remain observable. These protections apply to traffic in transit. The endpoints still handle plaintext as they read input and produce output.

## Compare the two logins

You need Docker running with Linux containers and Docker Compose v2. From the repository root, start the server and client.

~~~sh
docker compose up -d --build server client
docker compose ps
~~~

Open a Telnet session and sign in as **testuser** with the lab password **password123**.

~~~sh
docker compose exec client telnet server
~~~

Run **whoami** and **hostname**. Expect **testuser** and **server**. Type **exit** to return to your local terminal.

Open an SSH session using the same lab account.

~~~sh
docker compose exec client ssh testuser@server
~~~

On first connection, compare the fingerprint in the SSH prompt with the corresponding server key before accepting it. For an ED25519 prompt, print the server fingerprint from a second terminal.

~~~sh
docker compose exec server ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
~~~

Run **whoami** and **hostname** again. The remote shell output should match the Telnet session. The difference is how the credentials and shell traffic travel across the network. The bundled account and password are for this disposable lab.

## Troubleshooting and cleanup

If login fails, check the server's startup logs. A running container can appear in Compose before its login services are ready.

~~~sh
docker compose logs server
~~~

If Docker reports an overlapping address pool, check whether another Docker network already uses 10.0.0.0/24.

Stop the lab and remove its containers and Compose network when finished.

~~~sh
docker compose down
~~~

## Repository layout

| Path | Contents |
| --- | --- |
| [docker-compose.yml](docker-compose.yml) | Service definitions and bridge network configuration |
| [server/](server/) | Server image and service startup script |
| [client/](client/) | Client image and scripted login examples |
| [attacker/](attacker/) | Packet-analysis image, Python dependencies, and lab scripts |
| [run_all.sh](run_all.sh) | Repository lab runner |
| [tutorial.md](tutorial.md) | Companion lab notes |
