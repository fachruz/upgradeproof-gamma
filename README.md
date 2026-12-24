# UpgradeProof + Gamma

**No customer, no emission. Bypass patch, no reward.**

UpgradeProof is a verified dependency-migration subnet for the 2026 Bittensor Global Hackathon, Track 1. Customers pay Gamma for real upgrade cases. Miners submit patches. Validators verify the Gamma spend delta, the patch, and the attribution before any reward weight is assigned. Solver rewards are capped below verified customer spend; customer acquisition is not paid.

## Live testnet proof

- Testnet subnet **NetUID 771**, registered at block 8729879 and active.
- `gamma_enabled=true`.
- Gamma service document: https://fachruz.github.io/upgradeproof-gamma/services.json
- Customer minted **1.684095059 Gamma** from 0.01 test TAO, extrinsic `8730145-0006`.
- Customer spent **1 Gamma** at the service hotkey, extrinsic `8730147-0006`.
- `GammaSpent` moved **0 → 1**; remaining deposit **0.684095059 Gamma**.
- Owner validator **UID 0**; miner **UID 1**, registration extrinsic `8730256-0007`.
- Validator committed weights UID 0 **0.93** / miner UID 1 **0.07**, extrinsic `8730259-0006`, commit-reveal round `35102494`.

Honest limits: the Gamma customer above is our own testnet wallet, not an outside customer or pilot. Weight reveal and miner emission distribution are not proven yet. UID 0 is not claimed as a pure burn slot. Miner/validator axons are not serving yet.

## Try the local demo in one minute

```bash
python3 hybrid_demo.py
```

Expected verdicts:

- honest customer: `ALLOW`, reward capped at 70% of verified Gamma spend
- same-coldkey self-dealing: `BLOCK`
- copycat attribution after spend: `BLOCK`
- bypass patch: `BLOCK`
- reward over-claim: `ALLOW` only up to the cap

The local demo still simulates its own Gamma ledger for repeatable verdicts; the live testnet mint/spend proof above is separate chain evidence. Same-coldkey blocking is not Sybil resistance: a second coldkey is handled by the reward cap and attacker-P&L model, not by identity claims.

## What already exists

- Hardened patch evaluator: call-through required, randomized canary, anti-monkeypatch, fresh process per check, strict typed results, FAIL_TO_PASS/PASS_TO_PASS, AST score, resource limits.
- 16 adversarial patches rejected.
- 8 real upgrade cases from public issues/PRs.
- 5 formerly-stub cases now run with pinned real libraries: NumPy 2.0.0, pytest 8.0.0, Pydantic 2.4.2 + pydantic-settings 2.0.3, SQLAlchemy 2.0.36, Flask 3.0.0.
- HackQuest project: https://www.hackquest.io/projects/UpgradeProof-Gamma
- 42-second first-draft demo video: `upgradeproof-demo.mp4` in this repo. It predates the NetUID/Gamma proof above.

## What is not proven yet

- No outside customer, pilot, LOI, or maintainer-accepted patch yet.
- No live case-intake API yet; the OpenAPI document is a prototype description and the balance document is static.
- Validator sandbox is local hardening, not production container/microVM isolation.
- Weight reveal, miner emission, and axon serving are not proven yet.

## Next gates

1. Weight reveal and miner emission observed on testnet.
2. One real upgrade case end-to-end: Gamma spend → miner patch → FAIL_TO_PASS/PASS_TO_PASS → weights.
3. One maintainer/customer pilot case.
4. Final HackQuest submission before the internal 12 January 2027 target.
