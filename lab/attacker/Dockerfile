# Attaquant du laboratoire. Ubuntu plutôt que Kali : version figée (ENF-10)
# et image bien plus légère, avec les mêmes outils (nmap, hydra, sqlmap, ab).
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap hydra sqlmap curl apache2-utils openssh-client sshpass iproute2 iputils-ping ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /scripts
CMD ["sleep", "infinity"]
