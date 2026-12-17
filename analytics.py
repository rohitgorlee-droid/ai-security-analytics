"""Core logic: sample data, rule-based checks and ML anomaly detection."""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

REQUIRED = ["timestamp", "user", "ip", "action", "status", "bytes_sent"]


def generate_sample_logs(n=1000, seed=42):
    """Create synthetic logs with a few planted incidents."""
    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2026-12-01")
    users = ["asha", "ravi", "meena", "john", "sara"]

    rows = []
    for _ in range(n):
        u = int(rng.integers(len(users)))
        rows.append({
            "timestamp": start + pd.Timedelta(days=int(rng.integers(7)),
                                              hours=int(rng.integers(8, 19)),
                                              minutes=int(rng.integers(60))),
            "user": users[u],
            "ip": f"10.0.0.{u + 10}",
            "action": str(rng.choice(["login", "file_access", "download"])),
            "status": "failed" if rng.random() < 0.03 else "success",
            "bytes_sent": int(rng.integers(500, 50_000)),
        })

    # Incident 1: repeated failed logins
    for i in range(12):
        rows.append({"timestamp": start + pd.Timedelta(days=2, hours=2, seconds=20 * i),
                     "user": "john", "ip": "203.0.113.50", "action": "login",
                     "status": "failed", "bytes_sent": 300})
    # Incident 2: very large download at night
    rows.append({"timestamp": start + pd.Timedelta(days=4, hours=3),
                 "user": "sara", "ip": "198.51.100.7", "action": "download",
                 "status": "success", "bytes_sent": 8_000_000})

    return pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)


def analyze(logs, contamination=0.02):
    """Return the logs with risk_score (0-100), severity and reasons."""
    missing = [c for c in REQUIRED if c not in logs.columns]
    if missing:
        raise ValueError(f"Missing columns: {', '.join(missing)}")

    df = logs.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("timestamp").reset_index(drop=True)
    df["failed"] = (df["status"] == "failed").astype(int)
    df["hour"] = df["timestamp"].dt.hour
    df["off_hours"] = ((df["hour"] < 7) | (df["hour"] >= 21)).astype(int)

    # Failed attempts by the same user and IP in the last 10 minutes
    df["recent_failures"] = 0
    for _, g in df.groupby(["user", "ip"]):
        counts = g.set_index("timestamp")["failed"].rolling("10min").sum()
        df.loc[g.index, "recent_failures"] = counts.to_numpy().astype(int)

    # Machine learning: Isolation Forest finds unusual events
    features = df[["hour", "off_hours", "failed", "recent_failures"]].copy()
    features["log_bytes"] = np.log1p(df["bytes_sent"])
    model = IsolationForest(n_estimators=200, contamination=contamination,
                            random_state=42)
    df["ml_anomaly"] = model.fit_predict(features) == -1

    # Explainable rules
    rules = [
        ("Possible brute force", df["recent_failures"] >= 5, 60),
        ("Large data transfer", df["bytes_sent"] > 1_000_000, 50),
        ("Off-hours activity", df["off_hours"] == 1, 15),
        ("Unusual pattern (ML)", df["ml_anomaly"], 25),
    ]
    df["risk_score"] = 0
    df["reasons"] = ""
    for name, mask, points in rules:
        df.loc[mask, "risk_score"] += points
        df.loc[mask, "reasons"] += name + "; "

    df["risk_score"] = df["risk_score"].clip(upper=100)
    df["reasons"] = df["reasons"].str.rstrip("; ")
    df["severity"] = pd.cut(df["risk_score"], [-1, 24, 49, 74, 100],
                            labels=["Normal", "Low", "Medium", "High"]).astype(str)
    return df
