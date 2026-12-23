"""Conventional baselines. Every model exposes fit(X, y, X_val, y_val) and score(X) -> attack score."""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def _signed_log(X: np.ndarray) -> np.ndarray:
    """Flow features are heavy-tailed; sign(x)*log1p(|x|) stabilizes linear/NN models."""
    return np.sign(X) * np.log1p(np.abs(X))


def _identity(X: np.ndarray) -> np.ndarray:
    return X


# Built-in input transform of the scale-sensitive models. "slog" is the default used in every result so far;
# "none" is for the transform sweep (transform sweep), where run_baselines.py --transform applies it outside.
PREP = {"slog": _signed_log, "none": _identity}


class LogReg:
    name = "logreg"

    def __init__(self, seed: int, prep: str = "slog"):
        self.f = PREP[prep]
        self.m = make_pipeline(StandardScaler(), LogisticRegression(
            max_iter=2000, class_weight="balanced", random_state=seed))

    def fit(self, X, y, X_val=None, y_val=None):
        self.m.fit(self.f(X), y)
        return self

    def score(self, X):
        return self.m.predict_proba(self.f(X))[:, 1]


class RandomForest:
    name = "rf"

    def __init__(self, seed: int, n_jobs: int = -1):
        self.m = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample",
                                        n_jobs=n_jobs, random_state=seed)

    def fit(self, X, y, X_val=None, y_val=None):
        self.m.fit(X, y)
        return self

    def score(self, X):
        return self.m.predict_proba(X)[:, 1]


class XGB:
    name = "xgb"

    def __init__(self, seed: int):
        import torch  # only to detect a GPU
        import xgboost as xgb
        self.xgb = xgb
        self.params = dict(n_estimators=1000, learning_rate=0.05, max_depth=8, subsample=0.8,
                           colsample_bytree=0.8, tree_method="hist", early_stopping_rounds=50,
                           eval_metric="logloss", random_state=seed,
                           device="cuda" if torch.cuda.is_available() else "cpu")

    def fit(self, X, y, X_val, y_val):
        pos = max(int(y.sum()), 1)
        self.m = self.xgb.XGBClassifier(scale_pos_weight=(len(y) - pos) / pos, **self.params)
        self.m.fit(X, y, eval_set=[(X_val, y_val)], verbose=False)
        return self

    def score(self, X):
        return self.m.predict_proba(X)[:, 1]


class MLP:
    """3-layer MLP in PyTorch with early stopping on validation loss (GPU if available)."""
    name = "mlp"

    def __init__(self, seed: int, hidden: int = 256, epochs: int = 50, batch: int = 2048, lr: float = 1e-3,
                 prep: str = "slog"):
        import torch
        self.torch, self.seed, self.f = torch, seed, PREP[prep]
        self.hidden, self.epochs, self.batch, self.lr = hidden, epochs, batch, lr
        self.dev = "cuda" if torch.cuda.is_available() else "cpu"

    def _t(self, X):
        Z = self.scaler.transform(self.f(X)).astype(np.float32)
        return self.torch.from_numpy(Z)

    def fit(self, X, y, X_val, y_val):
        torch, nn = self.torch, self.torch.nn
        torch.manual_seed(self.seed)
        self.scaler = StandardScaler().fit(self.f(X))
        d = X.shape[1]
        self.net = nn.Sequential(nn.Linear(d, self.hidden), nn.ReLU(), nn.Dropout(0.2),
                                 nn.Linear(self.hidden, self.hidden), nn.ReLU(), nn.Dropout(0.2),
                                 nn.Linear(self.hidden, 1)).to(self.dev)
        pos = max(float(y.sum()), 1.0)
        lossf = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([(len(y) - pos) / pos], device=self.dev))
        opt = torch.optim.AdamW(self.net.parameters(), lr=self.lr, weight_decay=1e-4)
        Xt, yt = self._t(X), torch.from_numpy(y.astype(np.float32))
        Xv, yv = self._t(X_val).to(self.dev), torch.from_numpy(y_val.astype(np.float32)).to(self.dev)
        best, best_state, bad = np.inf, None, 0
        g = torch.Generator().manual_seed(self.seed)
        for _ in range(self.epochs):
            self.net.train()
            perm = torch.randperm(len(Xt), generator=g)
            for i in range(0, len(Xt), self.batch):
                idx = perm[i:i + self.batch]
                opt.zero_grad()
                loss = lossf(self.net(Xt[idx].to(self.dev)).squeeze(1), yt[idx].to(self.dev))
                loss.backward()
                opt.step()
            self.net.eval()
            with torch.no_grad():
                vl = float(lossf(self.net(Xv).squeeze(1), yv))
            if vl < best - 1e-4:
                best, bad = vl, 0
                best_state = {k: v.detach().clone() for k, v in self.net.state_dict().items()}
            else:
                bad += 1
                if bad >= 5:
                    break
        self.net.load_state_dict(best_state)
        return self

    def score(self, X):
        torch = self.torch
        self.net.eval()
        out = []
        with torch.no_grad():
            Xt = self._t(X)
            for i in range(0, len(Xt), 65536):
                out.append(torch.sigmoid(self.net(Xt[i:i + 65536].to(self.dev)).squeeze(1)).cpu().numpy())
        return np.concatenate(out)


class IForest:
    """Benign-only anomaly detector: the label-free zero-day reference point."""
    name = "iforest"

    def __init__(self, seed: int, n_jobs: int = -1, prep: str = "slog"):
        self.f = PREP[prep]
        self.m = IsolationForest(n_estimators=300, max_samples=256, n_jobs=n_jobs, random_state=seed)

    def fit(self, X, y, X_val=None, y_val=None):
        self.m.fit(self.f(X[y == 0]))
        return self

    def score(self, X):
        return -self.m.score_samples(self.f(X))


class LGBM:
    """LightGBM (transform sweep). Histogram trees like XGBoost but leaf-wise growth; CPU."""
    name = "lgbm"

    def __init__(self, seed: int, n_jobs: int = -1):
        import lightgbm as lgb
        self.lgb = lgb
        self.params = dict(n_estimators=2000, learning_rate=0.05, num_leaves=127, min_child_samples=20,
                           subsample=0.8, subsample_freq=1, colsample_bytree=0.8, random_state=seed,
                           n_jobs=n_jobs, verbose=-1)

    def fit(self, X, y, X_val, y_val):
        pos = max(int(y.sum()), 1)
        self.m = self.lgb.LGBMClassifier(scale_pos_weight=(len(y) - pos) / pos, **self.params)
        self.m.fit(X, y, eval_set=[(X_val, y_val)], eval_metric="binary_logloss",
                   callbacks=[self.lgb.early_stopping(50, verbose=False)])
        return self

    def score(self, X):
        return self.m.predict_proba(X)[:, 1]


class KNN:
    """k-nearest neighbours on standardized inputs (transform sweep): the purest distance-based model, so it shows
    directly whether the input transform lets capture-time values dominate the geometry. Training rows are
    subsampled to `max_train` (brute-force search over ~220k x 313 per test flow would take hours); distance
    weighting gives a graded score."""
    name = "knn"

    def __init__(self, seed: int, n_jobs: int = -1, k: int = 15, max_train: int = 100_000, prep: str = "none"):
        self.seed, self.n_jobs, self.k, self.max_train, self.f = seed, n_jobs, k, max_train, PREP[prep]

    def fit(self, X, y, X_val=None, y_val=None):
        from sklearn.neighbors import KNeighborsClassifier
        self.kept = np.arange(len(X))       # training rows searched (scripts/diag_sentinel.py looks them up)
        if len(X) > self.max_train:
            from sklearn.model_selection import train_test_split
            keep, _ = train_test_split(np.arange(len(X)), train_size=self.max_train, random_state=self.seed,
                                       stratify=y)
            X, y, self.kept = X[keep], y[keep], keep
        self.scaler = StandardScaler().fit(self.f(X))
        self.m = KNeighborsClassifier(n_neighbors=self.k, weights="distance", algorithm="brute",
                                      n_jobs=self.n_jobs).fit(self._z(X), y)
        return self

    def _z(self, X):
        return np.nan_to_num(self.scaler.transform(self.f(X)).astype(np.float32), posinf=0.0, neginf=0.0)

    def score(self, X):
        out = [self.m.predict_proba(self._z(X[i:i + 20_000]))[:, 1] for i in range(0, len(X), 20_000)]
        return np.concatenate(out)


class FTTransformer:
    """FT-Transformer (Gorishniy et al., NeurIPS 2021) in plain PyTorch, for Transform sweep.

    Every numeric feature becomes a token (x_j * w_j + b_j), a [CLS] token is prepended, pre-norm Transformer
    blocks mix the tokens, and the [CLS] output gives the logit. Sizes follow the paper's default
    (d=192, 3 blocks, 8 heads, ReGLU FFN 4/3 d, attention dropout 0.2, FFN dropout 0.1, residual dropout 0,
    AdamW lr 1e-4, wd 1e-5) except d=96 to keep 314 tokens per flow fast. Early stopping on validation loss.
    Needs a GPU in practice (~1-3 min per epoch on an H100 for ~220k flows)."""
    name = "ftt"

    def __init__(self, seed: int, d: int = 96, blocks: int = 3, heads: int = 8, epochs: int = 40,
                 batch: int = 512, lr: float = 1e-4, patience: int = 5, prep: str = "none"):
        import torch
        self.torch, self.seed, self.f = torch, seed, PREP[prep]
        self.d, self.blocks, self.heads, self.epochs = d, blocks, heads, epochs
        self.batch, self.lr, self.patience = batch, lr, patience
        self.dev = "cuda" if torch.cuda.is_available() else "cpu"

    def _net(self, n_feat):
        nn, torch = self.torch.nn, self.torch
        d, h = self.d, self.heads

        class ReGLU(nn.Module):
            def forward(self, x):
                a, b = x.chunk(2, dim=-1)
                return a * torch.relu(b)

        class Block(nn.Module):
            def __init__(self, first):
                super().__init__()
                self.n1 = nn.Identity() if first else nn.LayerNorm(d)   # paper: no norm before the first attention
                self.att = nn.MultiheadAttention(d, h, dropout=0.2, batch_first=True)
                self.n2 = nn.LayerNorm(d)
                hid = int(d * 4 / 3)
                self.ffn = nn.Sequential(nn.Linear(d, 2 * hid), ReGLU(), nn.Dropout(0.1), nn.Linear(hid, d))

            def forward(self, x):
                z = self.n1(x)
                x = x + self.att(z, z, z, need_weights=False)[0]
                return x + self.ffn(self.n2(x))

        class Net(nn.Module):
            def __init__(self, blocks):
                super().__init__()
                self.w = nn.Parameter(torch.empty(n_feat, d))
                self.b = nn.Parameter(torch.empty(n_feat, d))
                self.cls = nn.Parameter(torch.empty(1, 1, d))
                for p in (self.w, self.b, self.cls):
                    nn.init.uniform_(p, -d ** -0.5, d ** -0.5)
                self.blocks = nn.ModuleList([Block(i == 0) for i in range(blocks)])
                self.head = nn.Sequential(nn.LayerNorm(d), nn.ReLU(), nn.Linear(d, 1))

            def forward(self, x):
                t = x.unsqueeze(-1) * self.w + self.b
                t = torch.cat([self.cls.expand(len(x), -1, -1), t], dim=1)
                for blk in self.blocks:
                    t = blk(t)
                return self.head(t[:, 0]).squeeze(1)

        return Net(self.blocks)

    def _t(self, X):
        Z = self.scaler.transform(self.f(X)).astype(np.float32)
        return self.torch.from_numpy(np.nan_to_num(np.clip(Z, -1e4, 1e4)))

    def _logits(self, Xt):
        torch = self.torch
        out = []
        with torch.no_grad(), torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=self.dev == "cuda"):
            for i in range(0, len(Xt), 8192):
                out.append(self.net(Xt[i:i + 8192].to(self.dev)).float())
        return torch.cat(out)

    def fit(self, X, y, X_val, y_val):
        torch, nn = self.torch, self.torch.nn
        torch.manual_seed(self.seed)
        self.scaler = StandardScaler().fit(self.f(X))
        self.net = self._net(X.shape[1]).to(self.dev)
        pos = max(float(y.sum()), 1.0)
        lossf = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([(len(y) - pos) / pos], device=self.dev))
        decay = [p for n, p in self.net.named_parameters() if p.ndim > 1 and n not in ("w", "b", "cls")]
        rest = [p for n, p in self.net.named_parameters() if not (p.ndim > 1 and n not in ("w", "b", "cls"))]
        opt = torch.optim.AdamW([{"params": decay, "weight_decay": 1e-5}, {"params": rest, "weight_decay": 0.0}],
                                lr=self.lr)
        Xt, yt = self._t(X), torch.from_numpy(y.astype(np.float32))
        Xv, yv = self._t(X_val), torch.from_numpy(y_val.astype(np.float32)).to(self.dev)
        best, best_state, bad = np.inf, None, 0
        g = torch.Generator().manual_seed(self.seed)
        self.epochs_run = 0
        for _ in range(self.epochs):
            self.net.train()
            perm = torch.randperm(len(Xt), generator=g)
            for i in range(0, len(Xt), self.batch):
                idx = perm[i:i + self.batch]
                opt.zero_grad(set_to_none=True)
                with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=self.dev == "cuda"):
                    logit = self.net(Xt[idx].to(self.dev, non_blocking=True))
                loss = lossf(logit.float(), yt[idx].to(self.dev))
                loss.backward()
                opt.step()
            self.net.eval()
            vl = float(lossf(self._logits(Xv), yv))
            self.epochs_run += 1
            if vl < best - 1e-4:
                best, bad = vl, 0
                best_state = {k: v.detach().clone() for k, v in self.net.state_dict().items()}
            else:
                bad += 1
                if bad >= self.patience:
                    break
        self.net.load_state_dict(best_state)
        return self

    def score(self, X):
        self.net.eval()
        return self.torch.sigmoid(self._logits(self._t(X))).cpu().numpy()


REGISTRY = {c.name: c for c in (LogReg, RandomForest, XGB, MLP, IForest, LGBM, KNN, FTTransformer)}
# Models whose built-in signed-log can be switched off (run_baselines.py --transform applies one outside).
TAKES_PREP = {"logreg", "mlp", "iforest", "knn", "ftt"}
