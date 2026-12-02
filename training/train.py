"""Train Random Forest + XGBoost on the PhiUSIIL dataset and export to JSON for the extension."""
import json, sys
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier
import features as F

CSV = sys.argv[1] if len(sys.argv) > 1 else "PhiUSIIL_Phishing_URL_Dataset.csv"
OUT = sys.argv[2] if len(sys.argv) > 2 else "../extension"
SEED = 42

df = pd.read_csv(CSV, usecols=["URL", "label"])
df["phish"] = (df["label"] == 0).astype(int)          # dataset: 1 = legit, 0 = phishing
df["reg"] = df["URL"].map(F.registered_domain)
df = df[df["reg"] != ""]
# One row per registered domain; drop domains that appear with both labels.
g = df.groupby("reg")["phish"].agg(["mean", "size"])
clean = g[(g["mean"] == 0) | (g["mean"] == 1)].index
df = df[df["reg"].isin(clean)].drop_duplicates("reg").reset_index(drop=True)
print(f"{len(df)} unique domains | phishing share {df.phish.mean():.2%}")

train_df, test_df = train_test_split(df, test_size=0.2, stratify=df["phish"], random_state=SEED)

# Target-encode the suffix (TLD / platform) using the TRAIN split only.
train_df = train_df.copy()
train_df["suffix"] = train_df["URL"].map(lambda u: F.split_host(F.get_host(u))[1])
prior = float(train_df["phish"].mean())
M = 20
agg = train_df.groupby("suffix")["phish"].agg(["sum", "count"])
tld_map = {s: float((r["sum"] + M * prior) / (r["count"] + M)) for s, r in agg.iterrows()}

def matrix(d):
    return np.array([F.extract(u, tld_map, prior) for u in d["URL"]], dtype=np.float64)

Xtr, ytr = matrix(train_df), train_df["phish"].values
Xte, yte = matrix(test_df), test_df["phish"].values

rf = RandomForestClassifier(n_estimators=80, max_depth=14, min_samples_leaf=5,
                            n_jobs=-1, random_state=SEED).fit(Xtr, ytr)
xgb = XGBClassifier(n_estimators=150, max_depth=5, learning_rate=0.1, subsample=0.85,
                    colsample_bytree=0.85, eval_metric="logloss", n_jobs=-1, random_state=SEED).fit(Xtr, ytr)

def report(name, p, thr=0.5):
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(yte, pred).ravel()
    print(f"{name:14s} acc={accuracy_score(yte,pred):.4f} prec={precision_score(yte,pred):.4f} "
          f"rec={recall_score(yte,pred):.4f} f1={f1_score(yte,pred):.4f} auc={roc_auc_score(yte,p):.4f} "
          f"FPR={fp/(fp+tn):.4f}")

p_rf, p_xgb = rf.predict_proba(Xte)[:, 1], xgb.predict_proba(Xte)[:, 1]
p_ens = (p_rf + p_xgb) / 2
print("\nHeld-out test set (unseen domains), threshold 0.5")
report("RandomForest", p_rf); report("XGBoost", p_xgb); report("Ensemble", p_ens)
for thr in (0.7, 0.8, 0.9):
    report(f"Ensemble@{thr}", p_ens, thr)
print("\nTop features (XGBoost):")
for n, v in sorted(zip(F.FEATURE_NAMES, xgb.feature_importances_), key=lambda t: -t[1])[:8]:
    print(f"  {n:26s}{v:.3f}")

# ---------- export ----------
def flat_rf(model):
    feat, thr, left, right, val, roots = [], [], [], [], [], []
    for est in model.estimators_:
        t = est.tree_; off = len(feat); roots.append(off)
        for i in range(t.node_count):
            leaf = t.children_left[i] == -1
            feat.append(-1 if leaf else int(t.feature[i]))
            thr.append(0 if leaf else float(t.threshold[i]))
            left.append(-1 if leaf else int(t.children_left[i]) + off)
            right.append(-1 if leaf else int(t.children_right[i]) + off)
            c = t.value[i][0]; val.append(round(float(c[1] / c.sum()), 5) if leaf else 0)
    return dict(roots=roots, feature=feat, threshold=thr, left=left, right=right, value=val)

def flat_xgb(model):
    feat, thr, left, right, val, roots = [], [], [], [], [], []
    for dump in model.get_booster().get_dump(dump_format="json"):
        tree = json.loads(dump); nodes = {}
        def walk(n):
            nodes[n["nodeid"]] = n
            for c in n.get("children", []): walk(c)
        walk(tree)
        off = len(feat); roots.append(off); ids = sorted(nodes); pos = {nid: off + i for i, nid in enumerate(ids)}
        for nid in ids:
            n = nodes[nid]
            if "leaf" in n:
                feat.append(-1); thr.append(0); left.append(-1); right.append(-1); val.append(float(n["leaf"]))
            else:
                feat.append(int(n["split"][1:])); thr.append(float(n["split_condition"]))
                left.append(pos[n["yes"]]); right.append(pos[n["no"]]); val.append(0)
    return dict(roots=roots, feature=feat, threshold=thr, left=left, right=right, value=val)

xg = flat_xgb(xgb)
# Recover the exact bias (base score as logit) by comparing with XGBoost's own margin.
def leaf_sum(row):
    s = 0.0
    for r in xg["roots"]:
        i = r
        while xg["left"][i] != -1:
            i = xg["left"][i] if row[xg["feature"][i]] < xg["threshold"][i] else xg["right"][i]
        s += xg["value"][i]
    return s
Xb = Xte[:300].astype(np.float32)
margin = xgb.predict(Xb, output_margin=True)
diffs = np.array([margin[i] - leaf_sum(Xb[i]) for i in range(len(Xb))])
xg["bias"] = float(np.median(diffs))
print(f"XGB bias {xg['bias']:.6f} (spread across rows: {diffs.std():.2e})")

model = dict(feature_names=F.FEATURE_NAMES, tld_map=tld_map,
             tld_prior=prior, platform_suffixes=F.PLATFORM_SUFFIXES, keywords=F.KEYWORDS,
             second_level=sorted(F.SECOND_LEVEL), rf=flat_rf(rf), xgb=xg,
             thresholds=dict(suspicious=0.7, dangerous=0.9))
with open(f"{OUT}/model.json", "w") as f:
    json.dump(model, f, separators=(",", ":"))

# Test vectors so the JS port can be verified against Python.
samp = test_df.sample(400, random_state=1)
vec = [dict(url=u, rf=float(a), xgb=float(b)) for u, a, b in zip(
    samp["URL"], rf.predict_proba(matrix(samp))[:, 1], xgb.predict_proba(matrix(samp))[:, 1])]
json.dump(vec, open("test_vectors.json", "w"))

# Real-world sanity check on domains NOT taken from the dataset's labels.
print("\nSanity check (phishing probability, ensemble):")
for u in ["https://github.com/torvalds/linux", "https://mail.google.com/mail/u/0/", "https://docs.python.org/3/",
          "https://en.wikipedia.org/wiki/Phishing", "https://www.amazon.in/gp/cart", "https://stackoverflow.com/questions/1",
          "https://www.irctc.co.in", "https://news.ycombinator.com", "https://paypal-secure-login-verify.xyz/signin",
          "http://192.168.4.7/bank/login.php", "https://xk3j9qzv7t.web.app/", "https://secure-update-account-4421.top/",
          "https://my-bank-verify.firebaseapp.com/", "https://paypal.com.account-confirm.info/"]:
    x = np.array([F.extract(u, tld_map, prior)])
    print(f"  {(rf.predict_proba(x)[0,1]+xgb.predict_proba(x)[0,1])/2:5.2f}  {u}")
print("\nmodel.json size: %.2f MB" % (len(json.dumps(model, separators=(',', ':'))) / 1e6))
