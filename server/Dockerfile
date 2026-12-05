FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    telnetd \
    xinetd \
    openssh-server \
    net-tools \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Create test user for Telnet and SSH login
RUN useradd -m -s /bin/bash testuser && \
    echo "testuser:password123" | chpasswd

# Configure xinetd for telnetd
RUN echo 'service telnet\n\
{\n\
    disable         = no\n\
    flags           = REUSE\n\
    socket_type     = stream\n\
    wait            = no\n\
    user            = root\n\
    server          = /usr/sbin/in.telnetd\n\
    log_on_failure  += USERID\n\
}' > /etc/xinetd.d/telnet

# Allow root login for SSH (optional, mainly using testuser)
RUN mkdir -p /var/run/sshd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config

# Allow telnet login for non-root users (remove securetty restrictions)
RUN rm -f /etc/securetty

COPY setup.sh /setup.sh
RUN chmod +x /setup.sh

EXPOSE 23 22

CMD ["/setup.sh"]
