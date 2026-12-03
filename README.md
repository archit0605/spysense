# Mobile Security Threat Analyzer

A course project that uses the KronoDroid dataset to train a model that classifies Android apps as malware or benign, evaluates it honestly, explains its predictions, and wraps everything in a small demo. The deployable model uses static features only (permissions, intent filters, metadata). All code lives in Jupyter notebooks in `notebooks/`.

## Planned stages

1. **Baseline**: random forest and XGBoost with a normal random train/test split.
2. **Honest evaluation**: time-based split (train on old apps, test on new ones) and report the accuracy drop.
3. **Explainability**: SHAP, with the top features turned into plain sentences and MITRE ATT&CK Mobile techniques.
4. **Demo**: Streamlit page where you upload an APK, Androguard extracts features, and it shows a verdict with reasons.

## Future work

Parked for later, not part of the current scope:

- dynamic (system call) features comparison
- CICMalDroid
- resource monitoring
- network features
- simulated data
- obfuscation / robustness tests
- smishing / Hinglish model
- GNN
- Android app
- LLM explanation layer
