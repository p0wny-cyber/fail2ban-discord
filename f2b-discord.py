#!/usr/bin/env python3
"""f2b-discord : envoie les événements fail2ban sur un webhook Discord.

Utilisation :
    f2b-discord ban <jail> <ip> <tentatives> <durée_en_secondes>
    f2b-discord unban <jail> <ip>
    f2b-discord start <jail>
    f2b-discord stop <jail>
    f2b-discord report      # rapport des dernières 24h
    f2b-discord ssh-watch   # connexions SSH réussies + résumé des tentatives
    f2b-discord boot        # message "serveur démarré" (lancé au démarrage)
    f2b-discord shutdown    # message "serveur en cours d'arrêt" (lancé à l'arrêt)
    f2b-discord test        # envoie un message de test

Aucune dépendance : uniquement la bibliothèque standard de Python 3
(déjà présente sur le serveur, puisque fail2ban est écrit en Python).
"""

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone

CONFIG_PATH = os.environ.get("F2B_DISCORD_CONFIG", "/etc/f2b-discord.conf")

DEFAULTS = {
    "WEBHOOK_URL": "",
    "SERVER_NAME": socket.gethostname(),
    "BOT_NAME": "Fail2ban",
    "MENTION": "",
    "NOTIFY_BAN": "1",
    "NOTIFY_UNBAN": "0",
    "NOTIFY_START_STOP": "0",
    "NOTIFY_LOGIN": "1",
    "NOTIFY_ATTEMPTS": "1",
    "NOTIFY_BOOT": "1",
    "IGNORE_IPS": "",
    "LOG_FILE": "/var/log/fail2ban.log",
    "STATE_DIR": "/var/lib/f2b-discord",
    "DRY_RUN": "0",
}

COLORS = {
    "ban": 0xE74C3C,
    "unban": 0x2ECC71,
    "start": 0x3498DB,
    "stop": 0x95A5A6,
    "report": 0x9B59B6,
    "test": 0xF1C40F,
    "login": 0x1ABC9C,
    "attempts": 0xE67E22,
    "boot": 0x2ECC71,
    "crash": 0xE74C3C,
    "shutdown": 0x7F8C8D,
}

# Messages de sshd dans le journal systemd.
SSH_ACCEPTED = re.compile(
    r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: (.*))?"
)
# Le nom d'utilisateur est choisi par l'attaquant et peut contenir des espaces,
# par ex. "x from 6.6.6.6 port 1". Le (.*) gourmand fait donc lire l'IP dans le
# DERNIER "from ... port ...", celui que sshd ajoute lui-même après le nom.
SSH_FAILED = [
    re.compile(r"^Invalid user (.*) from (\S+) port (\d+)"),
    re.compile(r"^Failed \S+ for (?:invalid user )?(.*) from (\S+) port (\d+)"),
    # Avec les mots de passe désactivés, les bots apparaissent surtout comme ça :
    re.compile(
        r"^(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port (\d+)"
    ),
    re.compile(
        r"maximum authentication attempts exceeded for (?:invalid user )?(.*) from (\S+) port (\d+)"
    ),
]

# URL de webhook Discord acceptée (évite d'envoyer les infos du serveur ailleurs).
WEBHOOK_RE = re.compile(
    r"^https://(?:(?:ptb|canary)\.)?(?:discord|discordapp)\.com/api(?:/v\d+)?/webhooks/\d+/[A-Za-z0-9_-]+(?:\?[A-Za-z0-9_=&-]*)?$"
)

# Ligne de log fail2ban, ex. :
# 2026-12-05 10:00:00,123 fail2ban.actions [1234]: NOTICE  [sshd] Ban 1.2.3.4
# ("Restore Ban" n'est volontairement pas compté.)
BAN_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.actions\s+\[\d+\]:\s+\w+\s+"
    r"\[([^\]]+)\] Ban (\S+)"
)


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                cfg[key.strip()] = value.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    except PermissionError:
        die(f"Impossible de lire {CONFIG_PATH} (lance la commande en root).")
    # Les variables d'environnement ont la priorité (pratique pour tester).
    for key in DEFAULTS:
        if key in os.environ:
            cfg[key] = os.environ[key]
    return cfg


def enabled(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on", "oui")


def die(message, code=1):
    print(f"f2b-discord: {message}", file=sys.stderr)
    sys.exit(code)


# --------------------------------------------------------------------------- #
# Envoi Discord
# --------------------------------------------------------------------------- #
def send(cfg, embed, mention=False):
    embeds = embed if isinstance(embed, list) else [embed]
    payload = {"username": cfg["BOT_NAME"], "embeds": embeds[:10]}
    if mention and cfg["MENTION"]:
        payload["content"] = cfg["MENTION"]
        payload["allowed_mentions"] = {"parse": ["users", "roles", "everyone"]}
    else:
        payload["allowed_mentions"] = {"parse": []}

    if enabled(cfg["DRY_RUN"]):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return True

    url = cfg["WEBHOOK_URL"]
    if not WEBHOOK_RE.match(url):
        die(f"WEBHOOK_URL manquante ou invalide dans {CONFIG_PATH}.")

    data = json.dumps(payload).encode("utf-8")
    for attempt in range(3):
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                # Discord/Cloudflare bloque parfois l'User-Agent par défaut de Python.
                "User-Agent": "f2b-discord/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10):
                return True
        except urllib.error.HTTPError as err:
            if err.code == 429 and attempt < 2:  # trop de messages : on attend
                try:
                    wait = float(json.loads(err.read() or b"{}").get("retry_after", 1))
                except ValueError:
                    wait = 1.0
                time.sleep(min(wait, 10) + 0.1)
                continue
            print(f"f2b-discord: Discord a répondu {err.code} {err.reason}", file=sys.stderr)
            return False
        except (urllib.error.URLError, OSError) as err:
            print(f"f2b-discord: envoi impossible : {err}", file=sys.stderr)
            return False
    return False


# --------------------------------------------------------------------------- #
# Mise en forme
# --------------------------------------------------------------------------- #
def now_iso():
    return datetime.now(timezone.utc).isoformat()


def footer(cfg):
    return {"text": cfg["SERVER_NAME"]}


def fmt_duration(seconds):
    try:
        seconds = int(float(seconds))
    except (TypeError, ValueError):
        return str(seconds)
    if seconds < 0:
        return "permanent"
    parts = []
    for unit, size in (("j", 86400), ("h", 3600), ("min", 60), ("s", 1)):
        if seconds >= size:
            value, seconds = divmod(seconds, size)
            parts.append(f"{value} {unit}")
    return " ".join(parts) or "0 s"


def ip_field(ip):
    """Affiche l'IP et des liens de vérification, seulement si c'est une vraie IP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"`{clean(ip, 60)}`", None
    links = (
        f"[AbuseIPDB](https://www.abuseipdb.com/check/{addr}) · "
        f"[ipinfo](https://ipinfo.io/{addr})"
    )
    return f"`{addr}`", links


def cmd_ban(cfg, jail, ip, failures="?", bantime="?"):
    if not enabled(cfg["NOTIFY_BAN"]):
        return True
    ip_text, links = ip_field(ip)
    fields = [
        {"name": "IP", "value": ip_text, "inline": True},
        {"name": "Tentatives", "value": str(failures), "inline": True},
        {"name": "Durée", "value": fmt_duration(bantime), "inline": True},
    ]
    if links:
        fields.append({"name": "Vérifier", "value": links, "inline": False})
    embed = {
        "title": f"🔨 IP bannie · {jail}",
        "color": COLORS["ban"],
        "fields": fields,
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed, mention=True)


def cmd_unban(cfg, jail, ip):
    if not enabled(cfg["NOTIFY_UNBAN"]):
        return True
    ip_text, _ = ip_field(ip)
    embed = {
        "title": f"🔓 IP débannie · {jail}",
        "description": ip_text,
        "color": COLORS["unban"],
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed)


def cmd_start_stop(cfg, action, jail):
    if not enabled(cfg["NOTIFY_START_STOP"]):
        return True
    title = f"▶️ Jail démarrée · {jail}" if action == "start" else f"⏹️ Jail arrêtée · {jail}"
    embed = {
        "title": title,
        "color": COLORS[action],
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed)


def cmd_test(cfg):
    embed = {
        "title": "✅ f2b-discord fonctionne",
        "description": "Les bans fail2ban de ce serveur arriveront dans ce salon.",
        "color": COLORS["test"],
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed)


# --------------------------------------------------------------------------- #
# Rapport quotidien
# --------------------------------------------------------------------------- #
def fail2ban_client(*args):
    out = subprocess.run(
        ["fail2ban-client", *args], capture_output=True, text=True, timeout=15
    )
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or out.stdout.strip() or "erreur inconnue")
    return out.stdout


def parse_status_value(text, label):
    match = re.search(rf"{re.escape(label)}:\s*(.*)", text)
    return match.group(1).strip() if match else "?"


def jail_stats():
    status = fail2ban_client("status")
    jails = [j.strip() for j in parse_status_value(status, "Jail list").split(",") if j.strip()]
    stats = []
    for jail in jails:
        text = fail2ban_client("status", jail)
        stats.append(
            {
                "jail": jail,
                "failed": parse_status_value(text, "Currently failed"),
                "banned": parse_status_value(text, "Currently banned"),
                "total_banned": parse_status_value(text, "Total banned"),
                "ips": parse_status_value(text, "Banned IP list").split(),
            }
        )
    return stats


def bans_since(log_file, since):
    """Compte les bans dans les logs fail2ban (fichier courant + rotation .1)."""
    counter = Counter()
    per_jail = Counter()
    for path in (log_file + ".1", log_file):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    match = BAN_LINE.match(line)
                    if not match:
                        continue
                    when = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
                    if when >= since:
                        per_jail[match.group(2)] += 1
                        counter[match.group(3)] += 1
        except FileNotFoundError:
            continue
    return counter, per_jail


def cmd_report(cfg):
    since = datetime.now() - timedelta(hours=24)
    ips, per_jail = bans_since(cfg["LOG_FILE"], since)
    total = sum(ips.values())

    lines = [f"**{total}** ban(s) sur les dernières 24h."]
    try:
        entries, _ = read_ssh_journal(since="-24h")
        logins, attempts = parse_ssh(entries, ignore_list(cfg))
        tries = sum(len(c) for c in attempts.values())
        lines.append(
            f"**{tries}** tentative(s) SSH échouée(s) depuis **{len(attempts)}** IP, "
            f"**{len(logins)}** connexion(s) réussie(s)."
        )
    except (RuntimeError, FileNotFoundError, subprocess.SubprocessError):
        pass
    if ips:
        lines.append("")
        lines.append("**Top IP :**")
        for ip, count in ips.most_common(5):
            lines.append(f"`{ip}` · {count} ban(s)")

    fields = []
    try:
        for s in jail_stats():
            banned_list = ", ".join(s["ips"][:10]) or "aucune"
            if len(s["ips"]) > 10:
                banned_list += f" (+{len(s['ips']) - 10})"
            fields.append(
                {
                    "name": f"🛡️ {s['jail']}",
                    "value": (
                        f"Bans 24h : **{per_jail.get(s['jail'], 0)}**\n"
                        f"Bannies maintenant : **{s['banned']}**\n"
                        f"Échecs en cours : {s['failed']}\n"
                        f"Total depuis le démarrage : {s['total_banned']}\n"
                        f"IP : {banned_list}"
                    )[:1024],
                    "inline": False,
                }
            )
    except (RuntimeError, FileNotFoundError, subprocess.SubprocessError) as err:
        fields.append({"name": "⚠️ fail2ban-client", "value": str(err)[:1024], "inline": False})

    embed = {
        "title": "📊 Rapport fail2ban quotidien",
        "description": "\n".join(lines)[:4096],
        "color": COLORS["report"],
        "fields": fields[:25],
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed)


# --------------------------------------------------------------------------- #
# Surveillance SSH : connexions réussies et tentatives échouées
# --------------------------------------------------------------------------- #
JOURNAL_CMD = ["journalctl", "--no-pager", "-o", "json", "_COMM=sshd", "_COMM=sshd-session"]


def read_ssh_journal(cursor=None, since="-15min"):
    """Lit les messages sshd du journal. Renvoie ([(timestamp, message)], dernier_curseur)."""
    def run(extra):
        return subprocess.run(
            JOURNAL_CMD + extra, capture_output=True, text=True, timeout=60
        )

    out = run(["--after-cursor", cursor]) if cursor else run(["--since", since])
    if out.returncode != 0 and cursor:  # curseur périmé (journal tourné) : on repart
        out = run(["--since", since])
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "journalctl a échoué")

    entries, last = [], cursor
    for line in out.stdout.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        last = entry.get("__CURSOR", last)
        msg = entry.get("MESSAGE")
        if isinstance(msg, list):  # message non UTF-8 : journalctl donne des octets
            msg = bytes(b & 0xFF for b in msg).decode("utf-8", "replace")
        if isinstance(msg, str):
            entries.append((int(entry.get("__REALTIME_TIMESTAMP", 0)), msg))
    return entries, last


def ignore_list(cfg):
    nets = []
    for item in re.split(r"[\s,]+", cfg["IGNORE_IPS"].strip()):
        if item:
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                pass
    return nets


def is_ignored(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets if net.version == addr.version)


def valid_ip(ip):
    """Renvoie l'IP normalisée, ou None si ce n'est pas une vraie adresse IP."""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def parse_ssh(entries, ignored=()):
    """Sépare les connexions réussies et les tentatives échouées.

    Une tentative = une connexion (IP + port source) qui n'a pas réussi à s'authentifier,
    même si sshd écrit plusieurs lignes pour elle.
    """
    logins = []
    attempts = {}  # ip -> {port: utilisateur}
    for ts, msg in entries:
        match = SSH_ACCEPTED.search(msg)
        if match:
            method, user, ip, port, key = match.groups()
            logins.append(
                {"ts": ts, "method": method, "user": user, "ip": ip, "port": port, "key": key or ""}
            )
            continue
        for regex in SSH_FAILED:
            match = regex.search(msg)
            if match:
                user, ip, port = match.groups()
                ip = valid_ip(ip)
                if ip is None:  # ligne trafiquée : on ne fait pas confiance
                    break
                if not is_ignored(ip, ignored):
                    conns = attempts.setdefault(ip, {})
                    if user or port not in conns:
                        conns[port] = user
                break
    return logins, attempts


def clean(text, limit=32):
    """Nettoie un texte choisi par un attaquant (nom d'utilisateur) avant de l'afficher."""
    text = re.sub(r"[`\r\n\t]", "", text or "")
    return (text[:limit] + "…") if len(text) > limit else (text or "(vide)")


def hhmm(ts_us):
    # Horodatage Discord : chacun le voit dans son propre fuseau horaire.
    return f"<t:{int(ts_us // 1_000_000)}:t>"


def login_embed(cfg, login):
    ip_text, links = ip_field(login["ip"])
    fields = [
        {"name": "Utilisateur", "value": f"`{clean(login['user'])}`", "inline": True},
        {"name": "IP", "value": ip_text, "inline": True},
        {"name": "Méthode", "value": login["method"], "inline": True},
    ]
    if login["key"]:
        fields.append({"name": "Clé", "value": f"`{clean(login['key'], 100)}`", "inline": False})
    if links:
        fields.append({"name": "Vérifier", "value": links, "inline": False})
    return {
        "title": "✅ Connexion SSH réussie",
        "color": COLORS["login"],
        "fields": fields,
        "footer": footer(cfg),
        "timestamp": datetime.fromtimestamp(login["ts"] / 1_000_000, timezone.utc).isoformat(),
    }


def attempts_embed(cfg, attempts, first_ts, last_ts, title):
    per_ip = sorted(attempts.items(), key=lambda kv: len(kv[1]), reverse=True)
    total = sum(len(conns) for _, conns in per_ip)
    users = Counter(u for _, conns in per_ip for u in conns.values() if u)

    lines = [
        f"**{total}** tentative(s) échouée(s) depuis **{len(per_ip)}** IP"
        f" · entre {hhmm(first_ts)} et {hhmm(last_ts)}"
    ]
    lines.append("")
    for ip, conns in per_ip[:10]:
        tried = Counter(u for u in conns.values() if u)
        names = ", ".join(f"`{clean(u)}`" for u, _ in tried.most_common(3)) or "?"
        lines.append(f"`{ip}` · {len(conns)}× · {names}")
    if len(per_ip) > 10:
        lines.append(f"… et {len(per_ip) - 10} autre(s) IP")

    fields = []
    if users:
        fields.append(
            {
                "name": "Utilisateurs les plus essayés",
                "value": ", ".join(f"`{clean(u)}` ({n})" for u, n in users.most_common(8))[:1024],
                "inline": False,
            }
        )
    return {
        "title": title,
        "description": "\n".join(lines)[:4096],
        "color": COLORS["attempts"],
        "fields": fields,
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }


def cmd_ssh_watch(cfg):
    if not (enabled(cfg["NOTIFY_LOGIN"]) or enabled(cfg["NOTIFY_ATTEMPTS"])):
        return True
    cursor_file = os.path.join(cfg["STATE_DIR"], "ssh.cursor")
    try:
        with open(cursor_file, encoding="utf-8") as f:
            cursor = f.read().strip() or None
    except FileNotFoundError:
        cursor = None

    try:
        entries, last = read_ssh_journal(cursor)
    except (RuntimeError, FileNotFoundError, subprocess.SubprocessError) as err:
        die(f"lecture du journal impossible : {err}")

    logins, attempts = parse_ssh(entries, ignore_list(cfg))
    ok = True

    if logins and enabled(cfg["NOTIFY_LOGIN"]):
        for i in range(0, len(logins), 10):
            ok &= send(cfg, [login_embed(cfg, l) for l in logins[i:i + 10]], mention=True)

    if attempts and enabled(cfg["NOTIFY_ATTEMPTS"]):
        stamps = [ts for ts, _ in entries]
        ok &= send(
            cfg,
            attempts_embed(cfg, attempts, min(stamps), max(stamps), "🔐 Tentatives de connexion SSH"),
        )

    # On n'avance le curseur que si tout est parti, pour ne rien perdre.
    if ok and last and last != cursor and not enabled(cfg["DRY_RUN"]):
        os.makedirs(cfg["STATE_DIR"], mode=0o700, exist_ok=True)
        with open(cursor_file, "w", encoding="utf-8") as f:
            f.write(last)
    return ok


# --------------------------------------------------------------------------- #
# Démarrage et arrêt du serveur
# --------------------------------------------------------------------------- #
def run_quiet(cmd, timeout=10):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def uptime_seconds():
    try:
        with open("/proc/uptime", encoding="ascii") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def previous_boot_end():
    """Heure du dernier message du démarrage précédent (si le journal est conservé)."""
    line = run_quiet(["journalctl", "-b", "-1", "-n", "1", "-o", "json", "--no-pager"])
    try:
        return int(json.loads(line.splitlines()[-1])["__REALTIME_TIMESTAMP"]) // 1_000_000
    except (ValueError, KeyError, IndexError):
        return None


def send_with_retry(cfg, embed, mention=False, tries=6, delay=10):
    """Au démarrage, le réseau peut mettre quelques secondes à être prêt."""
    for attempt in range(tries):
        if send(cfg, embed, mention=mention):
            return True
        if attempt < tries - 1:
            time.sleep(delay)
    return False


def cmd_boot(cfg):
    state = cfg["STATE_DIR"]
    seen_file = os.path.join(state, "seen")
    clean_file = os.path.join(state, "clean-shutdown")
    seen, clean = os.path.exists(seen_file), os.path.exists(clean_file)
    if not enabled(cfg["DRY_RUN"]):
        os.makedirs(state, mode=0o700, exist_ok=True)
        open(seen_file, "w").close()
        if clean:
            os.remove(clean_file)

    if not enabled(cfg["NOTIFY_BOOT"]):
        return True

    up = uptime_seconds()
    boot_ts = int(time.time() - up) if up is not None else int(time.time())
    crashed = seen and not clean

    fields = [{"name": "Démarré", "value": f"<t:{boot_ts}:f> (<t:{boot_ts}:R>)", "inline": False}]
    if seen:
        fields.append(
            {
                "name": "Arrêt précédent",
                "value": "⚠️ **inattendu** (crash, coupure ou arrêt forcé)" if crashed else "normal",
                "inline": True,
            }
        )
    prev_end = previous_boot_end()
    if prev_end and prev_end < boot_ts:
        fields.append(
            {"name": "Hors ligne pendant", "value": fmt_duration(boot_ts - prev_end), "inline": True}
        )

    f2b = run_quiet(["systemctl", "is-active", "fail2ban"]) or "inconnu"
    f2b_text = "✅ actif" if f2b == "active" else f"❌ {f2b}"
    if f2b == "active":
        jails = run_quiet(["fail2ban-client", "status"])
        match = re.search(r"Jail list:\s*(.*)", jails)
        if match and match.group(1).strip():
            f2b_text += f" · jails : {match.group(1).strip()}"
    fields.append({"name": "fail2ban", "value": f2b_text[:1024], "inline": False})
    fields.append({"name": "Noyau", "value": platform.release(), "inline": True})

    embed = {
        "title": "🔴 Serveur redémarré après un arrêt inattendu" if crashed else "🟢 Serveur en ligne",
        "color": COLORS["crash" if crashed else "boot"],
        "fields": fields,
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send_with_retry(cfg, embed, mention=crashed)


def cmd_shutdown(cfg):
    # Ne rien envoyer si quelqu'un arrête juste le service à la main.
    if run_quiet(["systemctl", "is-system-running"]) != "stopping":
        return True
    if not enabled(cfg["DRY_RUN"]):
        os.makedirs(cfg["STATE_DIR"], mode=0o700, exist_ok=True)
        open(os.path.join(cfg["STATE_DIR"], "clean-shutdown"), "w").close()

    if not enabled(cfg["NOTIFY_BOOT"]):
        return True

    jobs = run_quiet(["systemctl", "list-jobs", "--no-legend"])
    if "reboot.target" in jobs or "kexec.target" in jobs:
        title = "🔄 Serveur en cours de redémarrage"
    elif "poweroff.target" in jobs or "halt.target" in jobs:
        title = "⏻ Serveur en cours d'extinction"
    else:
        title = "⏹️ Serveur en cours d'arrêt"
    fields = []
    up = uptime_seconds()
    if up is not None:
        fields.append({"name": "Était en ligne depuis", "value": fmt_duration(up), "inline": True})
    embed = {
        "title": title,
        "color": COLORS["shutdown"],
        "fields": fields,
        "footer": footer(cfg),
        "timestamp": now_iso(),
    }
    return send(cfg, embed)


# --------------------------------------------------------------------------- #
def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cfg = load_config()
    action, args = argv[1], argv[2:]

    if action == "ban" and len(args) >= 2:
        ok = cmd_ban(cfg, *args[:4])
    elif action == "unban" and len(args) >= 2:
        ok = cmd_unban(cfg, args[0], args[1])
    elif action in ("start", "stop") and len(args) >= 1:
        ok = cmd_start_stop(cfg, action, args[0])
    elif action == "report":
        ok = cmd_report(cfg)
    elif action == "ssh-watch":
        ok = cmd_ssh_watch(cfg)
    elif action == "boot":
        ok = cmd_boot(cfg)
    elif action == "shutdown":
        ok = cmd_shutdown(cfg)
    elif action == "test":
        ok = cmd_test(cfg)
    else:
        print(__doc__)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
