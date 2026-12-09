"""
Optional machine-learning model (the second layer of the system).

Trains a TF-IDF + Logistic Regression classifier on data/dataset.csv
(label: 1 = fake, 0 = genuine) and saves it to ml/model.joblib.
The rule engine in detector.py works without this model; the model adds
a learned probability that can be combined with the rule score.

Install the extra packages first:
    pip install -r requirements.txt
Run:
    python3 ml/train_model.py
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data", "dataset.csv")


def main():
    try:
        import joblib
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.model_selection import cross_val_score, StratifiedKFold
        from sklearn.pipeline import Pipeline
    except ImportError:
        raise SystemExit("scikit-learn / joblib are not installed. Run: pip install -r requirements.txt")

    texts, labels = [], []
    with open(DATA, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(int(row["label"]))

    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=1)),
        ("clf", LogisticRegression(max_iter=1000)),
    ])
    if len(set(labels)) > 1 and min(labels.count(0), labels.count(1)) >= 3:
        scores = cross_val_score(model, texts, labels, cv=StratifiedKFold(3, shuffle=True, random_state=42))
        print(f"Cross-validation accuracy: {scores.mean():.2f} (+/- {scores.std():.2f})")
    model.fit(texts, labels)
    out = os.path.join(HERE, "model.joblib")
    joblib.dump(model, out)
    print(f"Model trained on {len(texts)} messages and saved to {out}")
    print("Note: the bundled dataset is a small starter set for demonstration. "
          "Add more labelled messages to data/dataset.csv to improve accuracy.")


if __name__ == "__main__":
    main()
