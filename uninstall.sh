#!/usr/bin/env bash
# Désinstalle f2b-discord. Ajoute --purge pour supprimer aussi /etc/f2b-discord.conf.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Lance ce script en root : sudo ./uninstall.sh" >&2; exit 1; }

systemctl disable --now f2b-discord-report.timer f2b-discord-ssh.timer f2b-discord-boot.service 2>/dev/null || true
rm -f /etc/systemd/system/f2b-discord-report.service /etc/systemd/system/f2b-discord-report.timer \
      /etc/systemd/system/f2b-discord-ssh.service /etc/systemd/system/f2b-discord-ssh.timer \
      /etc/systemd/system/f2b-discord-boot.service
systemctl daemon-reload
rm -rf /var/lib/f2b-discord

rm -f /etc/fail2ban/jail.d/discord.local
systemctl restart fail2ban
rm -f /etc/fail2ban/action.d/discord.conf /usr/local/bin/f2b-discord

if [ "${1:-}" = "--purge" ]; then
    rm -f /etc/f2b-discord.conf
    echo "f2b-discord désinstallé (configuration supprimée)."
else
    echo "f2b-discord désinstallé. Configuration conservée : /etc/f2b-discord.conf (--purge pour la supprimer)."
fi
