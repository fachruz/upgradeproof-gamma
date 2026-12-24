# UpgradeProof + Gamma protocol

## Roles

- **Customer:** owns a repo with a red dependency-upgrade PR. Pays Gamma for a verified migration patch.
- **Miner:** submits a patch for a case. Miner hotkey is separate from owner/validator hotkeys.
- **Validator:** verifies attribution, Gamma spend delta, patch evaluation, and acceptance evidence; publishes weights.
- **Subnet owner:** registers/activates the subnet, sets `gamma_enabled`, publishes the Gamma service.
- **Service hotkey:** receives Gamma spend attribution. Gamma spend is destroyed on-chain; it does not transfer payment to the service or miner. Reward value must therefore come from emissions/weights capped below verified spend.

## Case flow

1. **Case intake.** Customer submits repo, dependency old/new versions, failing CI evidence, FAIL_TO_PASS tests, PASS_TO_PASS tests, and patch scope.
2. **Attribution commitment.** Before payment, customer and miner are bound to `case_id + customer hotkey + miner UID + patch hash` with a commitment hash and block height.
3. **Gamma spend.** Customer hotkey spends Gamma to the subnet service hotkey.
4. **Validator reads spend.** Validator reads cumulative `GammaSpent(netuid, service, customer_hotkey)` on a finalized block and computes the delta since commitment.
5. **Patch evaluation.** Validator runs the hardened evaluator in an isolated environment: static policy, FAIL_TO_PASS, hidden checks, PASS_TO_PASS, determinism, randomized canary call-through.
6. **Acceptance evidence.** Strongest evidence is maintainer merge/acceptance. Without it, reward is provisional and lower.
7. **Reward weight.** Miner score is proportional to verified spend and patch quality, capped below spend. Self-dealing, late attribution, patch-hash mismatch, or bypass patch receives zero.

## Scoring sketch

```text
if self_dealing or late_attribution or patch_hash_mismatch or patch_score == 0:
    weight = 0
else:
    verified_value = gamma_spend_delta
    quality = patch_score * acceptance_multiplier
    reward_value = min(0.70 * verified_value, requested_reward) * quality
    miner_share = min(1, reward_value / miner_emission_value)
    burn_share = 1 - miner_share
```

Acceptance multiplier proposal:

- patch passes evaluator only: 0.5
- patch accepted by maintainer/customer: 1.0
- repeat customer with second paid case: retention bonus, still capped below total verified spend

## Anti-gaming invariants

- Attribution must be committed before Gamma spend.
- Customer and miner must not share a coldkey; related-wallet signals reduce or zero the score.
- Reward value is capped below verified external spend, so fake customers lose money by construction.
- Patch must call the new library API; manual reimplementation and dummy calls fail canary checks.
- Hidden tests rotate; feedback is aggregate to reduce oracle leakage.
- Validator execution uses disposable container/microVM isolation in production, pinned dependency images, no network by default, CPU/memory/PID/disk/output quotas.

## Testnet implementation checklist

Read-only research from official Bittensor docs; execution still needs wallet/signing decisions by the owner.

1. Pin `bittensor` SDK version compatible with testnet runtime and Gamma/service commands.
2. Use `-n test` on every `btcli` command.
3. Separate owner, validator, miner, customer, and customer API hotkey roles.
4. Query live subnet registration cost; dry-run; register subnet; record NetUID.
5. Set `gamma_enabled=true`; verify network Gamma and TAO/USD oracle freshness.
6. Query start schedule; run `start-call`; verify subnet active.
7. Register validator and miner neurons; publish endpoints.
8. Publish Gamma service document with `set-service`; query services.
9. Customer mints Gamma to a fresh API hotkey; customer spends Gamma to service hotkey.
10. Validator queries `gamma-spent` on finalized block and computes delta.
11. Validator sets weights from verified case scores.

Unknowns to verify live before execution: exact SDK/runtime version, registration cost/queue, test TAO source and buffer, activation delay, Gamma/oracle status, validator permit/stake threshold, public hosting for service/miner/validator endpoints.

Official docs:

- https://www.bittensor.com/docs/guides/subnets
- https://www.bittensor.com/docs/guides/gamma
- https://www.bittensor.com/docs/guides/services
- https://www.bittensor.com/docs/query/gamma-spent
- https://www.bittensor.com/docs/hyperparameters/gamma-enabled


## Claude triangulation corrections (24 Dec 2026)

- Pay for solving, not customer acquisition; referral attribution is cut.
- Same-coldkey blocking is not Sybil resistance. A second coldkey must lose money after capped reward and alpha-gain assumptions are counted.
- Normalized weights alone cannot cap payout; the unallocated remainder goes to a burn slot.
- Gamma credited by emissions must not count as customer spend.
- Safe claim and kill criteria are recorded in `CLAUDE-TRIANGULATION-VERDICT.md`.
