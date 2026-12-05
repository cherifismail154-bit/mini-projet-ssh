import argparse
from log_parser import LogParser
from detectors import (
    BruteForceDetector, UserEnumerationDetector,
    CompromiseDetector, DetectionEngine,
)
import analysis
import report


def main():
    parser = argparse.ArgumentParser(
        description="Detection d attaques par force brute dans des logs SSH"
    )
    parser.add_argument("logfile", help="Chemin vers le fichier de logs SSH")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Seuil d echecs pour la detection brute force (defaut: 5)")
    parser.add_argument("--window", type=int, default=10,
                        help="Fenetre glissante en minutes (defaut: 10)")
    parser.add_argument("--users", type=int, default=5,
                        help="Seuil d utilisateurs distincts pour l enumeration (defaut: 5)")
    args = parser.parse_args()

    print("=" * 60)
    print("  ANALYSEUR DE LOGS SSH - Detection de brute force")
    print("=" * 60)

    # Etape 1 : Parsing
    print("\n[1/4] Parsing du fichier de logs...")
    log_parser = LogParser(args.logfile)
    entries = list(log_parser.parse())
    stats = log_parser.get_stats()
    print(f"  Lignes lues: {stats['lines_read']}")
    print(f"  Lignes reconnues: {stats['lines_matched']}")
    print(f"  Lignes ignorees: {stats['lines_ignored']}")

    # Etape 2 : Detection
    print("\n[2/4] Execution des detecteurs...")
    engine = DetectionEngine([
        BruteForceDetector(threshold=args.threshold, window_minutes=args.window),
        UserEnumerationDetector(min_users=args.users),
        CompromiseDetector(window_minutes=args.window),
    ])
    alerts = engine.run(entries)
    print(f"  {len(alerts)} alertes detectees")

    for alert in alerts:
        print(f"  [{alert.severity.name}] {alert.description}")

    # Etape 3 : Analyse statistique
    print("\n[3/4] Analyse statistique avec pandas...")
    df = analysis.create_dataframe(entries)
    analysis.plot_top10_ips(df)
    analysis.plot_hourly(df)

    # Etape 4 : Rapport
    print("\n[4/4] Generation du rapport...")
    report.generate_report(args.logfile, stats, df, alerts, analysis)

    print("\n" + "=" * 60)
    print("  ANALYSE TERMINEE")
    print("=" * 60)


if __name__ == "__main__":
    main()
