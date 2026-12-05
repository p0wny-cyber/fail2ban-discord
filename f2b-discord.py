#!/usr/bin/env python3
"""f2b-discord : envoie les événements fail2ban sur un webhook Discord.

Utilisation :
    f2b-discord ban <jail> <ip> <tentatives> <durée_en_secondes>
    f2b-discord unban <jail> <ip>
    f2b-discord start <jail>
    f2b-discord stop <jail>
    f2b-discord report      # rapport des dernières 24h
    f2b-discord test        # envoie un message de test

Aucune dépendance : uniquement la bibliothèque standard de Python 3
(déjà présente sur le serveur, puisque fail2ban est écrit en Python).
"""

import ipaddress
import json
import os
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
    "LOG_FILE": "/var/log/fail2ban.log",
    "DRY_RUN": "0",
}

COLORS = {
    "ban": 0xE74C3C,
    "unban": 0x2ECC71,
    "start": 0x3498DB,
    "stop": 0x95A5A6,
    "report": 0x9B59B6,
    "test": 0xF1C40F,
}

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
    payload = {"username": cfg["BOT_NAME"], "embeds": [embed]}
    if mention and cfg["MENTION"]:
        payload["content"] = cfg["MENTION"]
        payload["allowed_mentions"] = {"parse": ["users", "roles", "everyone"]}
    else:
        payload["allowed_mentions"] = {"parse": []}

    if enabled(cfg["DRY_RUN"]):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return True

    url = cfg["WEBHOOK_URL"]
    if not url.startswith("https://") or "/api/webhooks/" not in url:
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
        return f"`{ip[:60]}`", None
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
    elif action == "test":
        ok = cmd_test(cfg)
    else:
        print(__doc__)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
