# HackQuest checkpoint copy — UpgradeProof + Gamma

Project name: UpgradeProof + Gamma

Track: Track 1 — Build a Subnet

Tagline: No customer, no emission. Bypass patch, no reward.

Short description:
UpgradeProof + Gamma is a verified dependency-migration subnet prototype. Customers will pay Gamma for real dependency-upgrade cases, such as a Dependabot or Renovate PR whose CI is red after a library upgrade. Miners submit patches. Validators verify attribution committed before Gamma spend, the GammaSpent delta on a finalized block, FAIL_TO_PASS and PASS_TO_PASS tests, and randomized canary call-through to the new library API. Miner reward value is capped below verified customer spend, with the unallocated remainder sent to a burn slot.

Current prototype:
A local prototype that rejected our 16 adversarial patches, tested on 8 upgrade cases from public issues and PRs, 5 with pinned real libraries. The Gamma ledger is simulated. The local hybrid demo shows honest ALLOW, self-dealing BLOCK, copycat late attribution BLOCK, bypass patch BLOCK, and reward capped at 70% of verified spend.

Next milestones:
1. Register and activate a Bittensor testnet subnet and obtain a NetUID.
2. Publish the Gamma service, mint and spend Gamma on our subnet, and read GammaSpent delta on a finalized block.
3. Run one real upgrade case end-to-end with on-chain weights and burn remainder.
4. Engage one outside maintainer or customer pilot case.
5. Submit final repo, demo video, and pitch before the internal target date of 12 January 2027.

Honest status:
No live subnet, NetUID, customer, pilot, or maintainer-accepted patch yet. This checkpoint is a working local prototype and mechanism design, not a live subnet claim.

Team: Solo — Fachruz Rizal
