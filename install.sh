#!/usr/bin/env bash
# Installe f2b-discord : notifications fail2ban sur un webhook Discord.
# Usage : sudo ./install.sh
#         (ou sans question : sudo WEBHOOK_URL="https://discord.com/api/webhooks/..." ./install.sh)
set -euo pipefail

CONF=/etc/f2b-discord.conf
cd "$(dirname "$0")"

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Lance ce script en root : sudo ./install.sh"
command -v fail2ban-client >/dev/null || fail "fail2ban n'est pas installé : apt install fail2ban"
command -v python3 >/dev/null || fail "python3 est introuvable : apt install python3"

valid_url() {
    # Uniquement un vrai webhook Discord (évite d'envoyer les infos du serveur ailleurs)
    local re='^https://((ptb|canary)\.)?(discord|discordapp)\.com/api(/v[0-9]+)?/webhooks/[0-9]+/[A-Za-z0-9_-]+(\?[A-Za-z0-9_=&-]*)?$'
    [[ "$1" =~ $re ]]
}

say "Installation du script dans /usr/local/bin/f2b-discord"
install -m 755 f2b-discord.py /usr/local/bin/f2b-discord

say "Installation de l'action fail2ban"
install -m 644 fail2ban/action.d/discord.conf /etc/fail2ban/action.d/discord.conf

# ----- Configuration ------------------------------------------------------- #
if [ -f "$CONF" ]; then
    say "$CONF existe déjà : conservé tel quel"
else
    url="${WEBHOOK_URL:-}"
    while ! valid_url "$url"; do
        [ -n "$url" ] && warn "Ça ne ressemble pas à une URL de webhook Discord."
        read -rp "URL du webhook Discord : " url
    done
    say "Création de $CONF (lisible uniquement par root)"
    umask 077
    awk -v url="$url" '/^WEBHOOK_URL=/{print "WEBHOOK_URL=" url; next} {print}' \
        f2b-discord.conf.example > "$CONF"
    chmod 600 "$CONF"
    chown root:root "$CONF"
fi

say "Envoi d'un message de test sur Discord"
if /usr/local/bin/f2b-discord test; then
    say "Message de test envoyé : regarde ton salon Discord"
else
    warn "Le message de test n'est pas parti. Vérifie WEBHOOK_URL dans $CONF"
fi

# ----- Branchement sur fail2ban ------------------------------------------- #
say "Ajout de l'action discord aux jails fail2ban"
install -m 644 fail2ban/jail.d/discord.local /etc/fail2ban/jail.d/discord.local

if ! fail2ban-client -t >/dev/null 2>&1; then
    rm -f /etc/fail2ban/jail.d/discord.local
    fail2ban-client -t || true
    fail "La configuration fail2ban est invalide : modification annulée."
fi

say "Redémarrage de fail2ban"
systemctl restart fail2ban

# ----- Rapport quotidien --------------------------------------------------- #
say "Activation du rapport quotidien (9h, heure du serveur)"
install -m 644 systemd/f2b-discord-report.service /etc/systemd/system/
install -m 644 systemd/f2b-discord-report.timer /etc/systemd/system/

say "Activation de la surveillance SSH (toutes les 5 minutes)"
install -m 644 systemd/f2b-discord-ssh.service /etc/systemd/system/
install -m 644 systemd/f2b-discord-ssh.timer /etc/systemd/system/

say "Activation des messages de démarrage et d'arrêt du serveur"
install -m 644 systemd/f2b-discord-boot.service /etc/systemd/system/

systemctl daemon-reload
systemctl enable --now f2b-discord-report.timer f2b-discord-ssh.timer >/dev/null
systemctl enable --now f2b-discord-boot.service >/dev/null

echo
say "Terminé !"
echo "    Simuler un ban :     fail2ban-client set sshd banip 192.0.2.1"
echo "    Puis débannir :      fail2ban-client set sshd unbanip 192.0.2.1"
echo "    Rapport maintenant : f2b-discord report"
echo "    Vérif SSH maintenant : f2b-discord ssh-watch"
echo "    Réglages :           nano $CONF"
