"""Do the 17 attack scenarios cluster into the four families we hold out?

python scripts/scenario_similarity.py [--dataset ...] [--per-label 3000]

Two views, both from the feature cache:
  1. Profile distance: per scenario, the median of each feature (signed log, standardized over attack flows);
     average-linkage clustering on Euclidean distance, cut into as many clusters as families.
  2. Confusability: a random forest trained to tell the scenarios apart (attack flows only, 50/50 split);
     the share of each scenario's held-out flows predicted as each other scenario.
Reports the adjusted Rand index between each clustering and the family grouping in the config, and each
scenario's nearest neighbour. Writes results/tables/scenario-similarity-<dataset>.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.cluster.hierarchy import fcluster, linkage
from scipy.spatial.distance import pdist, squareform
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import adjusted_rand_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.baselines.models import _signed_log  # noqa: E402
from src.data.config import REPO_ROOT  # noqa: E402
from src.data.features import load_feature_cache  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="bccc-cpacket-cloud-ddos-2024")
    ap.add_argument("--per-label", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--n-jobs", type=int, default=-1)
    a = ap.parse_args()
    c = load_feature_cache(REPO_ROOT / "data" / "processed" / a.dataset)
    lab, fam = c["label"], c["family"]
    att = np.flatnonzero(c["is_attack"] == 1)
    rng = np.random.default_rng(a.seed)
    rows = np.sort(np.concatenate([rng.choice(att[lab[att] == l], min(a.per_label, (lab[att] == l).sum()), replace=False)
                                   for l in np.unique(lab[att])]))
    X = _signed_log(np.asarray(c["X"][rows], np.float64))
    X = np.where(np.isnan(X), np.nanmedian(X, axis=0), X)
    X = np.nan_to_num(X)
    sd = X.std(axis=0)
    X = (X[:, sd > 0] - X[:, sd > 0].mean(axis=0)) / sd[sd > 0]
    L = lab[rows]
    scen = sorted(np.unique(L))
    famof = {l: fam[rows][L == l][0] for l in scen}
    k = len(set(famof.values()))
    short = lambda s: s.replace("attack-", "")  # noqa: E731

    prof = np.vstack([np.median(X[L == l], axis=0) for l in scen])
    D = squareform(pdist(prof))
    cl_prof = fcluster(linkage(pdist(prof), "average"), k, "maxclust")

    Xa, Xb, la, lb = train_test_split(X, L, test_size=0.5, random_state=a.seed, stratify=L)
    rf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=a.n_jobs, random_state=a.seed).fit(Xa, la)
    pred = rf.predict(Xb)
    conf = pd.crosstab(pd.Series(lb, name="true"), pd.Series(pred, name="pred"), normalize="index").reindex(
        index=scen, columns=scen, fill_value=0.0)
    S = (conf.to_numpy() + conf.to_numpy().T) / 2
    Dc = 1 - S
    np.fill_diagonal(Dc, 0)
    cl_conf = fcluster(linkage(squareform(Dc, checks=False), "average"), k, "maxclust")

    fam_codes = pd.factorize(np.array([famof[l] for l in scen]))[0]
    tab = pd.DataFrame({
        "family": [famof[l] for l in scen],
        "profile cluster": cl_prof,
        "nearest (profile)": [short(scen[np.argsort(D[i])[1]]) for i in range(len(scen))],
        "confusion cluster": cl_conf,
        "most confused with": [short(scen[np.argsort(-np.where(np.eye(len(scen))[i] == 1, -1, conf.to_numpy()[i]))[0]])
                               for i in range(len(scen))],
        "share confused": [round(1 - conf.to_numpy()[i, i], 3) for i in range(len(scen))],
    }, index=[short(s) for s in scen])
    out = [f"# Scenario similarity: {a.dataset}", "",
           f"Up to {a.per_label} flows per scenario, signed-log standardized features. Clusters cut at k={k}.", "",
           f"- Adjusted Rand index vs. families: profile clustering **{adjusted_rand_score(fam_codes, cl_prof):.3f}**, "
           f"confusion clustering **{adjusted_rand_score(fam_codes, cl_conf):.3f}** (1 = identical, 0 = chance).",
           f"- Scenario classifier accuracy on held-out half: {(pred == lb).mean():.3f}", "",
           tab.to_markdown(), "", "## Confusion between scenarios (row = true, share of its flows)", "",
           conf.rename(index=short, columns=short).round(2).to_markdown(), ""]
    dst = REPO_ROOT / "results" / "tables" / f"scenario-similarity-{a.dataset}.md"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text("\n".join(out))
    print("\n".join(out[:6]))
    print(f"Wrote {dst}")


if __name__ == "__main__":
    main()
