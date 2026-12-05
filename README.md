# Détection d'attaques par force brute dans des logs SSH

Mini-projet Python — Master SSII, ISI

## Description

Outil Python qui analyse les journaux d'authentification SSH pour détecter les attaques par force brute. Il parse les logs, détecte les tentatives d'intrusion via 3 détecteurs complémentaires, et génère un rapport avec des statistiques.

## Structure du projet

```
mini-projet-ssh/
├── models.py              # LogEntry (dataclass) + EventType (Enum)
├── log_parser.py          # Parseur avec générateur + regex
├── detectors.py           # 3 détecteurs + DetectionEngine
├── analysis.py            # Statistiques pandas + graphiques matplotlib
├── report.py              # Génération rapport Markdown + SHA-256
├── main.py                # Point d'entrée CLI (argparse)
├── test_parser.py         # 6 tests unitaires (parsing)
├── test_detectors.py      # 8 tests unitaires (détection)
├── SSH_2k.log             # Fichier de logs (Loghub)
└── README.md
```

## Prérequis

- Python 3.11+
- pip install pytest pandas matplotlib bandit

## Utilisation

```bash
python main.py SSH_2k.log
```

Options :
- `--threshold N` : nombre d'échecs pour déclencher une alerte brute force (défaut : 5)
- `--window T` : fenêtre de temps en minutes (défaut : 10)
- `--users K` : seuil d'utilisateurs distincts pour l'énumération (défaut : 5)

## Les 3 étapes du projet

### Étape 1 — Parsing et modélisation
- Lecture ligne par ligne avec un **générateur** (économie mémoire)
- Extraction via **expressions régulières** : timestamp, IP, username, type d'événement
- 5 types : FAILED_PASSWORD, FAILED_INVALID_USER, ACCEPTED, FAILED_NONE, BREAK_IN_ATTEMPT

### Étape 2 — Moteur de détection
- **BruteForceDetector** : N≥5 échecs depuis la même IP en T=10 min (fenêtre glissante avec deque)
- **UserEnumerationDetector** : une IP teste K≥5 usernames distincts
- **CompromiseDetector** : connexion réussie après des échecs (sévérité CRITICAL)

### Étape 3 — Analyse statistique et rapport
- DataFrame pandas pour les statistiques
- Graphiques matplotlib (top 10 IPs, répartition horaire)
- Rapport Markdown avec empreinte SHA-256 du fichier analysé
- Audit de sécurité avec bandit

## Résultats

- **100 alertes** détectées : 96 HIGH (brute force) + 4 MEDIUM (énumération)
- **IP la plus active** : 183.62.140.253 (~290 échecs)
- **Pic d'activité** : entre 9h et 11h
- **14/14 tests** passent
- **Bandit** : 1 alerte Low (faux positif B105)

## Tests

```bash
pytest test_parser.py test_detectors.py -v
```

## Auteur

Ismail Cherif — Master SSII, ISI
