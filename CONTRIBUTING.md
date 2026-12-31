# Contributing to Wardknox

Thanks for helping improve Wardknox! Contributions for detections, sensors, alert channels, docs, and security fixes are welcome.

## Local Development Setup

### Prerequisites
- Rust (stable, `https://rustup.rs`)
- Node.js 20+ & npm
- Python 3.12+
- PostgreSQL 16+ (or Docker Desktop)

### Run Checks Before Opening a PR

```bash
# 1. Rust workspace tests
cargo test --workspace

# 2. Web dashboard typecheck & production build
cd web
npm ci
npm run typecheck
npm run build

# 3. LLM triage security tests
cd ../llm
pip install -r requirements.txt
python -m pytest -v
```

### Adding Detection Rules

You can add/edit rules directly from the **Rules & Safety Rails** UI (`/rules`) — Wardknox validates the rule and generates valid Sigma-subset YAML automatically under `rules-content/`. For built-in rules submitted via PR, add a YAML file in `rules-content/` and verify `cargo test -p rules` passes.

### Pull Request Guidelines

- Keep PRs focused and small.
- Never commit `.env`, `.runtime_*.json`, API keys, certificates, or private keys.
- Run all checks above and include test output for behavior changes.
- Preserve monitor-first defaults (`alert_only`) and explicit human approval for Level 3 disruptive actions.
- For security bugs, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
