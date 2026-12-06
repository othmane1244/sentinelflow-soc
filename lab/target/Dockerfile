# Cible SSH du laboratoire : OpenSSH + rsyslog, journal dans /var/log/ssh/auth.log
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server rsyslog \
 && rm -rf /var/lib/apt/lists/*

# Pas de journal noyau dans un conteneur ; journal SSH dans un volume partagé avec Filebeat
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
 && echo 'auth,authpriv.*  /var/log/ssh/auth.log' > /etc/rsyslog.d/10-ssh.conf \
 && mkdir -p /var/log/ssh /run/sshd \
 && chown syslog:adm /var/log/ssh \
 && useradd -m -s /bin/bash admin

# Authentification par mot de passe et nombreuses connexions simultanées (hydra -t 4)
RUN printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\nMaxStartups 100:30:200\nMaxAuthTries 6\nUseDNS no\n' \
      > /etc/ssh/sshd_config.d/10-lab.conf

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
