#!/bin/bash
set -e
# Mot de passe volontairement faible (appât du laboratoire), fourni par .env
echo "admin:${LAB_SSH_PASSWORD:-sunshine}" | chpasswd
ssh-keygen -A > /dev/null
rm -f /run/rsyslogd.pid
rsyslogd
exec /usr/sbin/sshd -D
