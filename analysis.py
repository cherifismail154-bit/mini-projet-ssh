import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from models import EventType


def create_dataframe(entries):
    data = []
    for e in entries:
        data.append({
            "timestamp": e.timestamp,
            "ip": e.ip,
            "username": e.username,
            "event_type": e.event_type.value,
            "hour": e.timestamp.hour,
        })
    return pd.DataFrame(data)


def top10_ips(df):
    failed = df[df["event_type"].isin(["failed_password", "failed_invalid_user"])]
    return failed["ip"].value_counts().head(10)


def hourly_distribution(df):
    failed = df[df["event_type"].isin(["failed_password", "failed_invalid_user"])]
    return failed["hour"].value_counts().sort_index()


def top_usernames(df):
    failed = df[df["event_type"].isin(["failed_password", "failed_invalid_user"])]
    return failed["username"].value_counts().head(10)


def invalid_user_ratio(df):
    failed = df[df["event_type"].isin(["failed_password", "failed_invalid_user"])]
    if len(failed) == 0:
        return 0.0
    invalid = len(failed[failed["event_type"] == "failed_invalid_user"])
    return invalid / len(failed) * 100


def plot_top10_ips(df, output="top10_ips.png"):
    top = top10_ips(df)
    fig, ax = plt.subplots(figsize=(10, 6))
    top.plot(kind="barh", ax=ax, color="crimson")
    ax.set_title("Top 10 des IP les plus actives (echecs)")
    ax.set_xlabel("Nombre d echecs")
    ax.set_ylabel("Adresse IP")
    ax.invert_yaxis()
    plt.tight_layout()
    fig.savefig(output, dpi=150)
    plt.close(fig)
    print(f"  Graphique sauvegarde: {output}")
    return output


def plot_hourly(df, output="hourly_distribution.png"):
    hourly = hourly_distribution(df)
    fig, ax = plt.subplots(figsize=(10, 6))
    hourly.plot(kind="bar", ax=ax, color="steelblue")
    ax.set_title("Repartition horaire des tentatives echouees")
    ax.set_xlabel("Heure de la journee")
    ax.set_ylabel("Nombre de tentatives")
    plt.tight_layout()
    fig.savefig(output, dpi=150)
    plt.close(fig)
    print(f"  Graphique sauvegarde: {output}")
    return output
