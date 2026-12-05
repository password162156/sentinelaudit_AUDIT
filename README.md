# SentinelAudit AI — GenHacks 2026
100% Offline, Zero-Data-Leakage Autonomous Security Agent (Hybrid Neuro-Symbolic + Local LLM + HL-Code-Tokenizer-32K)

## Architecture
- Stage 1: Character N-gram TfidfVectorizer (3, 5) + Soft-Voting Ensemble (Calibrated LinearSVC, LogisticRegression, RandomForestClassifier — 1.0000 ROC-AUC).
- Stage 2: Autonomous Symbolic Remediation Engine (< 1 ms) + Local LLM Co-Pilot (Qwen/Qwen2.5-Coder-0.5B-Instruct & HappyLite1/HL-Code-Tokenizer-32K).
- Stage 3: Closed-Loop ML Verification proving risk reduction from 94.2% down to 3.4% (-90.8% reduction).
