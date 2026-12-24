# UpgradeProof + Gamma

**No customer, no emission. Fake customer, negative expected value. Bypass patch, no reward.**

UpgradeProof is a verified dependency-migration subnet design for the 2026 Bittensor Global Hackathon, Track 1. Customers pay Gamma for real upgrade cases. Miners submit patches. Validators verify the Gamma spend delta, the patch, and the attribution before any reward weight is assigned.

## Try it in one minute

```bash
python3 hybrid_demo.py
```

Expected verdicts:

- honest customer: `ALLOW`, reward capped at 70% of verified Gamma spend
- self-dealing: `BLOCK`
- copycat attribution after spend: `BLOCK`
- bypass patch: `BLOCK`
- reward over-claim: `ALLOW` only up to the cap

Honest label: the Gamma ledger in this demo is a local simulation of the documented cumulative `GammaSpent(netuid, service, hotkey)` counter. It is not a chain transaction yet. Patch evaluation is real and imports the hardened evaluator from `upgradeproof_v2.py`.

## What already exists

- Hardened patch evaluator: call-through required, randomized canary, anti-monkeypatch, fresh process per check, strict typed results, FAIL_TO_PASS/PASS_TO_PASS, AST score, resource limits.
- 16 adversarial patches rejected.
- 8 real upgrade cases from public issues/PRs.
- 5 formerly-stub cases now run with pinned real libraries: NumPy 2.0.0, pytest 8.0.0, Pydantic 2.4.2 + pydantic-settings 2.0.3, SQLAlchemy 2.0.36, Flask 3.0.0.

## What is not proven yet

- No testnet subnet or NetUID yet.
- No Gamma mint/spend on our own subnet yet.
- No customer, pilot, LOI, or maintainer-accepted patch yet.
- Validator sandbox is local hardening, not production container/microVM isolation.

## Next gates

1. Testnet subnet registered and active.
2. Gamma service published; customer mints and spends Gamma; validator reads `GammaSpent` delta on a finalized block.
3. One real upgrade case end-to-end on testnet.
4. One maintainer/customer pilot case.
5. HackQuest registration/roster and checkpoint package.
