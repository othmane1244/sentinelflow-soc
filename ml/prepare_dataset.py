"""ETL hors ligne de CIC-IDS2017 (cahier des charges, section 6).

    python ml/prepare_dataset.py                 # exclut features.NOT_REPRODUCIBLE
    python ml/prepare_dataset.py --exclude ""     # ablation : toutes les features

1. Lecture des 8 CSV « TrafficLabelling » : colonnes utiles seulement, converties en
   float32 fichier par fichier (2,8 millions de flux tiennent ainsi en ~1,5 Go).
2. Lignes vides, valeurs infinies et doublons exacts (features + label) supprimés.
3. 15 labels regroupés en 7 classes (Infiltration et Heartbleed écartés).
4. Horodatage reconstruit : les CSV écrivent l'heure sur 12 h SANS AM/PM (« 3:30 »
   veut dire 15 h 30) ; les captures allant de 8 h à 17 h, une heure < 8 est de
   l'après-midi.
5. Découpage CHRONOLOGIQUE, pas aléatoire : pour chaque (jour, label d'origine), les 70 %
   de flux les plus anciens vont à l'entraînement, les 15 % suivants à la validation,
   les 15 % les plus récents au test, avec une purge de 1 % à chaque frontière.
   Un découpage aléatoire place des flux voisins de la même attaque (même outil, même
   seconde, mêmes valeurs à quelques octets près) des deux côtés : le test mesure alors
   la mémoire du modèle plus que sa capacité à détecter la suite d'une attaque.
6. Flux contradictoires (même vecteur de features, labels différents) : retirés de
   l'entraînement seulement (impossibles à apprendre), gardés en validation et en test
   (le modèle les rencontrera en production).
7. Transformation log signée (cyberstream_common.preprocessing), puis sélection
   d'environ 30 features sur l'entraînement seul (variance nulle, corrélation > 0,98,
   importance d'un XGBoost rapide) et standardisation apprise sur l'entraînement.
8. Rééquilibrage de l'entraînement : sous-échantillonnage de Normal (les classes rares
   sont ensuite pondérées à l'entraînement).

Sorties : data/processed/{train,val,test,replay}.parquet, selection.json,
reports/dataset_summary.json.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from common_ml import PROCESSED, REPORTS, ROOT, SEED, save_json, set_seed
from cyberstream_common.features import CANONICAL_FEATURES, CIC2017_COLUMNS, CIC2017_META, NOT_REPRODUCIBLE, map_label
from cyberstream_common.preprocessing import check_transform, transform

WANTED = set(CIC2017_COLUMNS.values()) | set(CIC2017_META.values()) | {"Label"}
TEXT_META = ("src_ip", "dst_ip", "timestamp")


def parse_time(text: pd.Series) -> pd.Series:
    """Horodatages CIC-IDS2017 -> datetime64 (jour en premier, 12 h sans AM/PM corrigé)."""
    text = text.astype(str).str.strip()
    t = pd.to_datetime(text, format="%d/%m/%Y %H:%M:%S", errors="coerce")
    missing = t.isna()
    if missing.any():
        t[missing] = pd.to_datetime(text[missing], format="%d/%m/%Y %H:%M", errors="coerce")
    afternoon = t.dt.hour < 8
    t[afternoon] = t[afternoon] + pd.Timedelta(hours=12)
    return t


def read_file(path: Path, order: int) -> pd.DataFrame:
    df = pd.read_csv(path, encoding="latin-1", low_memory=False, usecols=lambda c: str(c).strip() in WANTED)
    df.columns = [str(c).strip() for c in df.columns]
    df = df.loc[:, ~pd.Index(df.columns).duplicated()]          # « Fwd Header Length » est en double
    if "Label" not in df.columns:
        raise SystemExit(f"{path.name} : colonne Label absente")
    rows_in = len(df)
    df = df[df["Label"].notna()]
    missing = [col for col in CIC2017_COLUMNS.values() if col not in df.columns]
    if missing:
        raise SystemExit(f"{path.name} : colonnes manquantes {missing[:5]}...")

    out = pd.DataFrame({canon: pd.to_numeric(df[col], errors="coerce").astype(np.float32)
                        for canon, col in CIC2017_COLUMNS.items()})
    for key, col in CIC2017_META.items():
        if col in df.columns:
            out[key] = df[col].astype(str).str.strip().values if key in TEXT_META \
                else pd.to_numeric(df[col], errors="coerce").values
    out["time"] = parse_time(df["Timestamp"]).values if "Timestamp" in df.columns else pd.NaT
    out["label"] = df["Label"].map(map_label).values
    out["raw_label"] = df["Label"].astype(str).str.strip().values
    out["file_order"] = order
    out["row_order"] = np.arange(len(out))
    out = out[out["label"].notna()]
    print(f"  {path.name}: {rows_in:,} lignes lues, {len(out):,} gardées", flush=True)
    return out


def chrono_split(df: pd.DataFrame, train: float = 0.70, val: float = 0.15,
                 purge: float = 0.01) -> dict[str, pd.DataFrame]:
    """Découpage chronologique par (jour, label d'origine), purge aux frontières."""
    parts: dict[str, list] = {"train": [], "val": [], "test": []}
    for _, group in df.groupby(["file_order", "raw_label"], sort=False):
        order = group.sort_values(["time", "row_order"], kind="stable").index.to_numpy()
        n = len(order)
        a, b, gap = int(round(n * train)), int(round(n * (train + val))), int(n * purge)
        parts["train"].append(order[:a])
        parts["val"].append(order[a + gap:b])
        parts["test"].append(order[b + gap:])
    return {name: df.loc[np.concatenate(idx)] if idx else df.iloc[0:0] for name, idx in parts.items()}


def contradictory(df: pd.DataFrame) -> pd.Series:
    """Vrai pour les flux dont le vecteur de features existe aussi avec un autre label."""
    key = pd.util.hash_pandas_object(df[CANONICAL_FEATURES], index=False)
    labels_per_key = df.groupby(key.values)["label"].nunique()
    return key.map(labels_per_key).gt(1).set_axis(df.index)


def select_features(train: pd.DataFrame, n_features: int, sample: int, kind: str,
                    exclude: list[str]) -> dict:
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier

    part = train.sample(n=min(sample, len(train)), random_state=SEED)
    pool = [c for c in CANONICAL_FEATURES if c not in exclude]
    x = pd.DataFrame(transform(part[pool].to_numpy(np.float32), kind), columns=pool, index=part.index)

    std = x.std()
    constant = sorted(std[std == 0].index)
    candidates = [c for c in pool if c not in constant]

    corr = x[candidates].astype(np.float64).corr().abs()
    kept, correlated = [], []
    for col in candidates:
        twin = next((k for k in kept if corr.loc[col, k] > 0.98), None)
        if twin is None:
            kept.append(col)
        else:
            correlated.append({"feature": col, "kept_instead": twin, "corr": round(float(corr.loc[col, twin]), 4)})

    classes = sorted(part["label"].unique())
    y = part["label"].map({c: i for i, c in enumerate(classes)})
    model = XGBClassifier(n_estimators=80, max_depth=6, learning_rate=0.2, tree_method="hist",
                          importance_type="gain", random_state=SEED, n_jobs=-1)
    model.fit(x[kept].to_numpy(np.float32), y, sample_weight=compute_sample_weight("balanced", y))
    importance = sorted(zip(kept, model.feature_importances_), key=lambda t: -t[1])
    selected = [name for name, _ in importance[:n_features]]
    selected = [c for c in CANONICAL_FEATURES if c in selected]     # ordre canonique stable
    return {
        "features": selected,
        "transform": kind,
        "excluded": exclude,
        "dropped_constant": constant,
        "dropped_correlated": correlated,
        "importance": [{"feature": n, "gain": round(float(g), 6)} for n, g in importance],
    }


def time_ranges(parts: dict[str, pd.DataFrame]) -> dict:
    out = {}
    for name, part in parts.items():
        g = part.groupby("label")["time"].agg(["min", "max", "size"])
        out[name] = {cls: {"from": str(r["min"]), "to": str(r["max"]), "flows": int(r["size"])}
                     for cls, r in g.iterrows()}
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--raw-dir", default=str(ROOT / "data" / "raw" / "cic-ids2017"))
    parser.add_argument("--n-features", type=int, default=30)
    parser.add_argument("--normal-cap", type=int, default=600_000,
                        help="nombre max de flux Normal gardés dans le train")
    parser.add_argument("--selection-sample", type=int, default=300_000)
    parser.add_argument("--transform", default="signed_log1p", help="none | signed_log1p")
    parser.add_argument("--exclude", default=",".join(NOT_REPRODUCIBLE),
                        help="features écartées d'office, séparées par des virgules (défaut : celles que le "
                             "labo ne peut pas reproduire, voir features.NOT_REPRODUCIBLE)")
    parser.add_argument("--purge", type=float, default=0.01, help="part retirée à chaque frontière")
    parser.add_argument("--sample", type=float, default=1.0, help="fraction du dataset (essais rapides)")
    args = parser.parse_args()
    set_seed()
    kind = check_transform(args.transform)
    exclude = [c.strip() for c in args.exclude.split(",") if c.strip()]
    unknown = [c for c in exclude if c not in CANONICAL_FEATURES]
    if unknown:
        raise SystemExit(f"features inconnues : {unknown}")

    raw_dir = Path(args.raw_dir)
    files = sorted(raw_dir.glob("*.csv"))
    if not files:
        print(f"Aucun CSV dans {raw_dir}. Voir data/README.md.", file=sys.stderr)
        return 1
    print(f"Lecture de {len(files)} fichiers de {raw_dir}")
    df = pd.concat([read_file(f, i) for i, f in enumerate(files)], ignore_index=True)
    rows_read = len(df)

    feats = df[CANONICAL_FEATURES]
    df = df[np.isfinite(feats.to_numpy()).all(axis=1)]
    rows_finite = len(df)
    df = df.drop_duplicates(subset=CANONICAL_FEATURES + ["label"])
    rows_unique = len(df)
    if df["time"].isna().any():
        print(f"  attention : {int(df['time'].isna().sum()):,} horodatages illisibles (placés en fin d'ordre)")
    if args.sample < 1.0:
        df = df.groupby("label", group_keys=False).apply(lambda g: g.sample(frac=args.sample, random_state=SEED))
    print(f"{rows_read:,} lignes -> {rows_finite:,} finies -> {rows_unique:,} uniques -> {len(df):,} gardées")

    df["contradictory"] = contradictory(df)
    parts = chrono_split(df, purge=args.purge)
    train, val, test = parts["train"], parts["val"], parts["test"]
    contradictory_train = int(train["contradictory"].sum())
    train = train[~train["contradictory"]]
    print(f"Découpage chronologique : train {len(train):,} (dont {contradictory_train:,} contradictoires retirés), "
          f"val {len(val):,}, test {len(test):,}")

    print("Sélection des features (train uniquement)...")
    selection = select_features(train, args.n_features, args.selection_sample, kind, exclude)
    feats = selection["features"]
    xt = transform(train[feats].to_numpy(np.float32), kind).astype(np.float64)
    mean, std = xt.mean(axis=0), xt.std(axis=0)
    std[std == 0] = 1.0
    selection["scaler"] = {"mean": np.round(mean, 8).tolist(), "scale": np.round(std, 8).tolist()}

    normal = train[train["label"] == "Normal"]
    if len(normal) > args.normal_cap:
        normal = normal.sample(n=args.normal_cap, random_state=SEED)
    train_bal = pd.concat([normal, train[train["label"] != "Normal"]]).sample(frac=1.0, random_state=SEED)

    PROCESSED.mkdir(parents=True, exist_ok=True)
    drop = ["contradictory"]
    train_bal.drop(columns=drop).to_parquet(PROCESSED / "train.parquet", index=False)
    val.drop(columns=drop).to_parquet(PROCESSED / "val.parquet", index=False)
    test.drop(columns=drop).to_parquet(PROCESSED / "test.parquet", index=False)
    test.drop(columns=drop).sort_values(["time", "file_order", "row_order"]).to_parquet(
        PROCESSED / "replay.parquet", index=False)
    save_json(selection, PROCESSED / "selection.json")

    summary = {
        "dataset": "CIC-IDS2017 (TrafficLabelling)",
        "files": [f.name for f in files],
        "rows": {"read": rows_read, "finite": rows_finite, "unique": rows_unique, "kept": len(df),
                 "contradictory_all": int(df["contradictory"].sum()),
                 "contradictory_removed_from_train": contradictory_train},
        "split": {"method": "chronologique par (jour, label d'origine)", "train": 0.70, "val": 0.15,
                  "test": 0.15, "purge": args.purge},
        "transform": kind,
        "has_ips": bool("src_ip" in df.columns),
        "features_selected": feats,
        "features_excluded": exclude,
        "distribution": {
            name: part["label"].value_counts().to_dict()
            for name, part in (("all", df), ("train_balanced", train_bal), ("val", val), ("test", test))
        },
        "time_ranges": time_ranges({"train": train, "val": val, "test": test}),
        "raw_labels": df["raw_label"].value_counts().to_dict(),
    }
    save_json(summary, REPORTS / "dataset_summary.json")
    print(f"{len(feats)} features : {', '.join(feats)}")
    print(pd.DataFrame(summary["distribution"]).fillna(0).astype(int).to_string())
    print(f"Fichiers écrits dans {PROCESSED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
