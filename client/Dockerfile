FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    telnet \
    openssh-client \
    tcpdump \
    tshark \
    expect \
    sshpass \
    net-tools \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/ /scripts/
RUN chmod +x /scripts/*.sh

# Keep container alive
CMD ["tail", "-f", "/dev/null"]
