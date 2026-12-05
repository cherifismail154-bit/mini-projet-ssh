import hashlib
from pathlib import Path
from datetime import datetime


def compute_sha256(filepath):
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            block = f.read(8192)
            if not block:
                break
            sha256.update(block)
    return sha256.hexdigest()


def generate_report(log_file, stats, df, alerts, analysis_mod, output="rapport.md"):
    sha = compute_sha256(log_file)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    top_ips = analysis_mod.top10_ips(df)
    top_users = analysis_mod.top_usernames(df)
    ratio = analysis_mod.invalid_user_ratio(df)

    lines = []
    lines.append("# Rapport d analyse - Detection d attaques SSH par force brute")
    lines.append("")
    lines.append("## 1. Resume")
    lines.append("")
    lines.append(f"- **Date d analyse** : {now}")
    lines.append(f"- **Fichier analyse** : `{log_file}`")
    lines.append(f"- **Empreinte SHA-256** : `{sha}`")
    lines.append(f"- **Lignes lues** : {stats['lines_read']}")
    lines.append(f"- **Lignes reconnues** : {stats['lines_matched']}")
    lines.append(f"- **Lignes ignorees** : {stats['lines_ignored']}")
    lines.append(f"- **Proportion echecs sur utilisateurs invalides** : {ratio:.1f}%")
    lines.append("")

    lines.append("## 2. Top 10 des IP les plus actives")
    lines.append("")
    lines.append("| IP | Nombre d echecs |")
    lines.append("|---|---|")
    for ip, count in top_ips.items():
        lines.append(f"| {ip} | {count} |")
    lines.append("")

    lines.append("## 3. Utilisateurs les plus cibles")
    lines.append("")
    lines.append("| Utilisateur | Tentatives |")
    lines.append("|---|---|")
    for user, count in top_users.items():
        lines.append(f"| {user} | {count} |")
    lines.append("")

    lines.append("## 4. Alertes de securite")
    lines.append("")
    if not alerts:
        lines.append("Aucune alerte detectee.")
    else:
        lines.append(f"**{len(alerts)} alertes detectees**, triees par severite :")
        lines.append("")
        for i, alert in enumerate(alerts, 1):
            lines.append(f"### Alerte {i} - {alert.severity.name}")
            lines.append(f"- **Type** : {alert.rule_type}")
            lines.append(f"- **IP** : {alert.ip}")
            lines.append(f"- **Evenements** : {alert.event_count}")
            lines.append(f"- **Periode** : {alert.start_time} -> {alert.end_time}")
            lines.append(f"- **Description** : {alert.description}")
            lines.append("")
    lines.append("")

    lines.append("## 5. Graphiques")
    lines.append("")
    lines.append("![Top 10 IP](top10_ips.png)")
    lines.append("")
    lines.append("![Repartition horaire](hourly_distribution.png)")
    lines.append("")

    lines.append("## 6. Recommandations de remediation")
    lines.append("")
    lines.append("### R1 - Authentification par cle SSH")
    lines.append("Desactiver l authentification par mot de passe dans `/etc/ssh/sshd_config` ")
    lines.append("(`PasswordAuthentication no`) et imposer les cles publiques. Cela elimine ")
    lines.append("totalement le vecteur d attaque par force brute sur les mots de passe.")
    lines.append("")
    lines.append("### R2 - Desactiver la connexion root distante")
    lines.append("Configurer `PermitRootLogin no` dans sshd_config. Les attaquants ciblent ")
    lines.append("massivement le compte root ; supprimer cette possibilite reduit la surface ")
    lines.append("d attaque. Les administrateurs utilisent sudo apres connexion avec un compte nominal.")
    lines.append("")
    lines.append("### R3 - Blocage automatique (fail2ban)")
    lines.append("Deployer fail2ban pour bannir automatiquement les IP apres N echecs ")
    lines.append("consecutifs. Exemple : bannir pendant 1h apres 5 echecs en 10 minutes. ")
    lines.append("Cela stoppe les attaques en cours et reduit la charge sur le serveur SSH.")
    lines.append("")

    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"  Rapport genere: {output}")
    return output
