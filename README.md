# fail2ban-discord

Reçois les bans **fail2ban** de ton serveur directement dans un salon **Discord**, plus un **rapport quotidien**.

- 🔨 Un message à chaque IP bannie (jail, IP, nombre de tentatives, durée, liens AbuseIPDB / ipinfo)
- ✅ Une alerte à chaque **connexion SSH réussie** (utilisateur, IP, clé utilisée)
- 🔐 Un résumé des **tentatives de connexion SSH** échouées toutes les 5 minutes (IP, nombre d'essais, utilisateurs essayés)
- 🟢 Un message à chaque **démarrage** et **arrêt** du serveur, avec une alerte 🔴 s'il redémarre après un crash ou une coupure
- 📊 Un rapport tous les jours à 9h : bans et tentatives des dernières 24h, top des IP, état de chaque jail
- 🔓 Débans et démarrage/arrêt des jails en option
- 🪶 Aucune dépendance : un seul script Python 3 (déjà présent, fail2ban en a besoin)
- 🔁 Pas de spam au redémarrage de fail2ban (les bans restaurés ne sont pas renvoyés)

Testé sur Debian 12 avec fail2ban 1.0.

## 1. Créer le webhook Discord

1. Sur Discord, ouvre les **paramètres du salon** où tu veux recevoir les alertes.
2. **Intégrations** → **Webhooks** → **Nouveau webhook**.
3. Clique sur **Copier l'URL du webhook**.

> ⚠️ Cette URL permet à n'importe qui de poster dans ton salon : ne la partage pas et ne la mets jamais dans Git.

## 2. Installer sur le serveur

Prérequis : fail2ban installé et fonctionnel (`fail2ban-client status`).

```bash
git clone https://github.com/p0wny-cyber/fail2ban-discord.git
cd fail2ban-discord
sudo ./install.sh
```

Le script demande l'URL du webhook, envoie un message de test, branche l'action sur fail2ban et active la surveillance SSH et le rapport quotidien.

**Mettre à jour** : `git pull && sudo ./install.sh` (ta configuration est conservée).

Sans question (pour automatiser) :

```bash
sudo WEBHOOK_URL="https://discord.com/api/webhooks/..." ./install.sh
```

## 3. Tester

```bash
# Simule un ban sur une IP de test (192.0.2.1 est réservée à la documentation)
sudo fail2ban-client set sshd banip 192.0.2.1
# Puis débannis-la
sudo fail2ban-client set sshd unbanip 192.0.2.1

# Envoie le rapport tout de suite
sudo f2b-discord report

# Vérifie les connexions SSH tout de suite (sinon : toutes les 5 minutes)
sudo f2b-discord ssh-watch
```

## Configuration

Tout se règle dans `/etc/f2b-discord.conf` (lisible uniquement par root) :

| Option | Par défaut | Rôle |
|---|---|---|
| `WEBHOOK_URL` | | URL du webhook Discord (obligatoire) |
| `SERVER_NAME` | nom de la machine | Affiché en bas des messages |
| `BOT_NAME` | `Fail2ban` | Nom de l'expéditeur des messages |
| `MENTION` | vide | Mention à chaque ban et connexion réussie : `<@ID_UTILISATEUR>`, `<@&ID_ROLE>` ou `@here` |
| `NOTIFY_BAN` | `1` | Message à chaque ban |
| `NOTIFY_UNBAN` | `0` | Message à chaque déban |
| `NOTIFY_START_STOP` | `0` | Message quand une jail démarre ou s'arrête |
| `NOTIFY_BOOT` | `1` | Message au démarrage et à l'arrêt du serveur |
| `NOTIFY_LOGIN` | `1` | Alerte à chaque connexion SSH réussie |
| `NOTIFY_ATTEMPTS` | `1` | Résumé des tentatives SSH échouées |
| `IGNORE_IPS` | vide | IP ou réseaux à ne pas compter comme tentatives (ex. `192.0.2.10 2001:db8::/64`) |
| `LOG_FILE` | `/var/log/fail2ban.log` | Log lu pour le rapport quotidien |

Les changements sont pris en compte immédiatement, sans redémarrage.

**Changer l'heure du rapport** : modifie `OnCalendar=` dans `/etc/systemd/system/f2b-discord-report.timer`, puis `sudo systemctl daemon-reload`. L'heure est celle du serveur (souvent UTC : `timedatectl` pour vérifier).

## Commandes

```bash
f2b-discord test                     # message de test
f2b-discord report                   # rapport des dernières 24h
f2b-discord ssh-watch                # connexions SSH depuis la dernière vérification
f2b-discord ban <jail> <ip> [tentatives] [durée]
f2b-discord unban <jail> <ip>
```

Pour voir le JSON envoyé sans rien poster : `DRY_RUN=1 f2b-discord test`

## Comment ça marche

| Fichier | Installé dans | Rôle |
|---|---|---|
| `f2b-discord.py` | `/usr/local/bin/f2b-discord` | Construit et envoie les messages |
| `fail2ban/action.d/discord.conf` | `/etc/fail2ban/action.d/` | Action fail2ban qui appelle le script |
| `fail2ban/jail.d/discord.local` | `/etc/fail2ban/jail.d/` | Ajoute l'action `discord` à toutes les jails |
| `systemd/f2b-discord-report.*` | `/etc/systemd/system/` | Rapport quotidien |
| `systemd/f2b-discord-boot.service` | `/etc/systemd/system/` | Messages au démarrage et à l'arrêt |
| `systemd/f2b-discord-ssh.*` | `/etc/systemd/system/` | Surveillance SSH toutes les 5 minutes (lit le journal de `sshd`) |
| `f2b-discord.conf.example` | `/etc/f2b-discord.conf` | Configuration |

Une jail qui définit déjà sa propre ligne `action =` garde la sienne. Pour la notifier aussi, ajoute `discord` à sa liste d'actions.

## Désinstaller

```bash
sudo ./uninstall.sh           # garde /etc/f2b-discord.conf
sudo ./uninstall.sh --purge   # supprime aussi la configuration
```

## Dépannage

- **Aucun message** : `sudo f2b-discord test` affiche l'erreur renvoyée par Discord.
- **Les bans ne déclenchent rien** : `sudo fail2ban-client get sshd actions` doit lister `discord`.
- **Logs de fail2ban** : `sudo tail -f /var/log/fail2ban.log`
- **Rien sur les connexions SSH** : `sudo systemctl status f2b-discord-ssh.timer` doit être actif, et `sudo journalctl -u f2b-discord-ssh` montre les erreurs.

**Arrêt inattendu** : à chaque arrêt propre (`reboot`, `poweroff`), le script laisse une marque. Si le serveur redémarre sans cette marque, c'est qu'il s'est arrêté brutalement : le message de démarrage le signale (avec la mention configurée).

Une « tentative » correspond à une connexion qui n'a pas réussi à s'authentifier. Avec les mots de passe désactivés, les bots apparaissent surtout comme des connexions fermées avant la fin de l'authentification : elles sont bien comptées.
