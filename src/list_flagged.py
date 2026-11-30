import os
import sys
import joblib
import pandas as pd
from features import extract_url_features, registered_domain

#same decision the extension gets from the backend: known sites skip the model,
#everything else is scored and 0.7 and up shows the warning page
sys.path.insert(0, "backend")
from api import allowlisted
from classify import PHISHING_AT

OUT = "reports"


def read(path):
    with open(path) as f:
        return [l.strip() for l in f if l.strip()]


def score(urls, clf, cols):
    X = pd.DataFrame([{c: extract_url_features(u).get(c, 0) for c in cols} for u in urls])
    return clf.predict_proba(X)[:, 1]


def main():
    b = joblib.load("data/model.joblib")
    clf, cols = b["model"], b["feature_cols"]
    train = set(pd.read_csv("data/dataset.csv").url)

    phishing = list(dict.fromkeys(read("data/openphish.txt") + read("data/openphish_fresh.txt")))
    legit = list(dict.fromkeys(read("data/legit_crawled_val.txt") + read("data/legit_crawled_train.txt")))

    rows = []
    for label, urls in (("phishing", phishing), ("legit", legit)):
        p = score(urls, clf, cols)
        for u, pr in zip(urls, p):
            known = allowlisted(u)
            rows.append({"url": u, "truth": label, "prob": round(float(pr), 3),
                         "warned": (not known) and pr >= PHISHING_AT,
                         "skipped_known_site": known})
    df = pd.DataFrame(rows)
    os.makedirs(OUT, exist_ok=True)
    df.to_csv(f"{OUT}/all_scored_urls.csv", index=False)

    caught = df[(df.truth == "phishing") & df.warned].sort_values("prob", ascending=False)
    missed = df[(df.truth == "phishing") & ~df.warned].sort_values("prob", ascending=False)
    #every legit url here is from a top 20000 site, so the known-sites list skips all of them.
    #the honest false positive count is what the model alone flags, before that list
    wrong = df[(df.truth == "legit") & (df.prob >= PHISHING_AT)].sort_values("prob", ascending=False)

    with open(f"{OUT}/flagged_urls.txt", "w") as f:
        f.write("URLs the extension would show the warning page for (fast model, probability >= %.1f,\n" % PHISHING_AT)
        f.write("known top sites skipped). These are text only: never open them in a browser.\n\n")
        f.write(f"== TRUE PHISHING flagged: {len(caught)} of {len(caught) + len(missed)} phishing URLs ==\n")
        for _, r in caught.iterrows():
            f.write(f"{r.prob:.2f}  {r.url}\n")
        f.write(f"\n== LEGIT pages the MODEL ALONE would flag (false positives): {len(wrong)} of {(df.truth == 'legit').sum()} ==\n")
        f.write("(the extension's known-sites list stops the warning for those on top 20000 sites, which is all of these)\n")
        for _, r in wrong.iterrows():
            f.write(f"{r.prob:.2f}  {r.url}  {'[hidden by known-sites list]' if r.skipped_known_site else '[WOULD WARN]'}\n")
        f.write(f"\n== PHISHING that is NOT flagged (missed): {len(missed)} ==\n")
        for _, r in missed.iterrows():
            f.write(f"{r.prob:.2f}  {r.url}\n")

    seen = lambda u: u in train
    print(f"phishing URLs: {len(caught) + len(missed)}, flagged {len(caught)} ({len(caught) / (len(caught) + len(missed)):.0%})")
    print(f"legit URLs: {(df.truth == 'legit').sum()}, flagged by the model alone {len(wrong)}, still warned in the extension {int(wrong.warned.sum())}")
    print(f"flagged phishing that were in the training set: {caught.url.map(seen).sum()} of {len(caught)}")
    print(f"saved {OUT}/flagged_urls.txt and {OUT}/all_scored_urls.csv")


if __name__ == "__main__":
    main()
