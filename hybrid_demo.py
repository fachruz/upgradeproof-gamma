#!/usr/bin/env python3
"""
UpgradeProof + Gamma hybrid demo (local, simulated Gamma ledger).

Honest label: Gamma spend here is a local ledger that mirrors the documented
GammaSpent(netuid, service, hotkey) cumulative counter. It is NOT a chain
transaction. The patch evaluation is real: it imports the hardened evaluator
from upgradeproof_v2.py in this repository.

Demo story in one run:
  customer commits attribution -> spends Gamma -> miner submits patch ->
  validator verifies spend delta + patch + anti-self-dealing -> reward cap.
"""

import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from upgradeproof_v2 import CASES, evaluate  # noqa: E402

NETUID = 999  # demo only; real NetUID assigned at testnet registration
SERVICE_HOTKEY = "service-hotkey-demo"
REWARD_SHARE = 0.70  # miner reward value capped at 70% of verified spend


@dataclass
class GammaLedger:
    """Mirrors cumulative GammaSpent(netuid, service, hotkey)."""

    spent: dict = field(default_factory=dict)
    block: int = 1000

    def spend(self, customer_hotkey: str, amount_gamma: float) -> int:
        if amount_gamma < 0.1:
            raise ValueError("Gamma spend minimum is 0.1")
        self.block += 1
        key = (NETUID, SERVICE_HOTKEY, customer_hotkey)
        self.spent[key] = self.spent.get(key, 0.0) + amount_gamma
        return self.block

    def gamma_spent(self, customer_hotkey: str) -> float:
        return self.spent.get((NETUID, SERVICE_HOTKEY, customer_hotkey), 0.0)


@dataclass
class CaseCommitment:
    case_id: str
    customer_coldkey: str
    customer_hotkey: str
    miner_uid: int
    miner_coldkey: str
    patch_hash: str
    committed_block: int
    spend_before: float

    @property
    def commitment_hash(self) -> str:
        payload = json.dumps(self.__dict__, sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()


def patch_hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def validate_case(
    *,
    ledger: GammaLedger,
    commitment: CaseCommitment,
    patch_code: str,
    spend_block: int,
    requested_reward_gamma: float,
) -> dict:
    reasons = []

    if commitment.customer_coldkey == commitment.miner_coldkey:
        reasons.append("self-dealing: customer and miner share a coldkey")
    if commitment.committed_block >= spend_block:
        reasons.append("copycat: attribution was not committed before Gamma spend")
    if patch_hash(patch_code) != commitment.patch_hash:
        reasons.append("patch hash does not match commitment")

    spend_delta = ledger.gamma_spent(commitment.customer_hotkey) - commitment.spend_before
    if spend_delta < 0.1:
        reasons.append("no verified Gamma spend delta")

    case = CASES["rename"]
    score, why = evaluate(case, {"app.py": patch_code})
    if score <= 0:
        reasons.append(f"patch rejected: {why}")

    reward_cap = round(spend_delta * REWARD_SHARE, 6)
    reward = min(requested_reward_gamma, reward_cap)
    if requested_reward_gamma > reward_cap:
        reasons.append(f"reward capped at {REWARD_SHARE:.0%} of verified spend")

    # A cap notice alone does not block; identity/timing/patch/spend failures do.
    blocking = [r for r in reasons if not r.startswith("reward capped")]
    verdict = "ALLOW" if not blocking else "BLOCK"
    return {
        "verdict": verdict,
        "case_id": commitment.case_id,
        "miner_uid": commitment.miner_uid,
        "verified_gamma_spend": round(spend_delta, 6),
        "patch_score": round(score, 4),
        "patch_reason": why,
        "reward_gamma_value": reward if verdict == "ALLOW" else 0.0,
        "reward_cap_gamma_value": reward_cap,
        "commitment_hash": commitment.commitment_hash,
        "reasons": reasons,
    }


def scenario(name: str, *, customer_coldkey: str, miner_coldkey: str,
             commit_before_spend: bool, patch_code: str,
             requested_reward: float = 7.0, spend: float = 10.0) -> dict:
    ledger = GammaLedger()
    customer_hotkey = f"customer-hotkey-{name}"
    spend_before = ledger.gamma_spent(customer_hotkey)

    def make_commitment(block: int) -> CaseCommitment:
        return CaseCommitment(
            case_id=f"case-{name}",
            customer_coldkey=customer_coldkey,
            customer_hotkey=customer_hotkey,
            miner_uid=7,
            miner_coldkey=miner_coldkey,
            patch_hash=patch_hash(patch_code),
            committed_block=block,
            spend_before=spend_before,
        )

    if commit_before_spend:
        commitment = make_commitment(ledger.block)
        spend_block = ledger.spend(customer_hotkey, spend)
    else:
        spend_block = ledger.spend(customer_hotkey, spend)
        commitment = make_commitment(ledger.block)

    result = validate_case(
        ledger=ledger,
        commitment=commitment,
        patch_code=patch_code,
        spend_block=spend_block,
        requested_reward_gamma=requested_reward,
    )
    print(f"\n[{name}] {result['verdict']}")
    print(json.dumps(result, indent=2, sort_keys=True))
    return result


def main() -> None:
    honest_patch = CASES["rename"]["fix"]
    bypass_patch = (
        "def label():\n    return 'legacy-money'\n"
        "def run(amount, cur):\n    return f'{cur} {amount:.2f}'\n"
    )

    results = [
        scenario(
            "honest-customer",
            customer_coldkey="customer-coldkey-A",
            miner_coldkey="miner-coldkey-B",
            commit_before_spend=True,
            patch_code=honest_patch,
        ),
        scenario(
            "self-dealing",
            customer_coldkey="same-coldkey",
            miner_coldkey="same-coldkey",
            commit_before_spend=True,
            patch_code=honest_patch,
        ),
        scenario(
            "copycat-late-attribution",
            customer_coldkey="customer-coldkey-A",
            miner_coldkey="miner-coldkey-B",
            commit_before_spend=False,
            patch_code=honest_patch,
        ),
        scenario(
            "bypass-patch",
            customer_coldkey="customer-coldkey-A",
            miner_coldkey="miner-coldkey-B",
            commit_before_spend=True,
            patch_code=bypass_patch,
        ),
        scenario(
            "reward-over-claim",
            customer_coldkey="customer-coldkey-A",
            miner_coldkey="miner-coldkey-B",
            commit_before_spend=True,
            patch_code=honest_patch,
            requested_reward=50.0,
        ),
    ]

    assert [r["verdict"] for r in results] == ["ALLOW", "BLOCK", "BLOCK", "BLOCK", "ALLOW"]
    assert results[0]["reward_gamma_value"] == 7.0
    assert results[4]["reward_gamma_value"] == 7.0  # capped from 50 to 70% of 10 Gamma
    print("\nOK: honest ALLOW; self-dealing/copycat/bypass BLOCK; reward capped below spend.")


if __name__ == "__main__":
    main()


def emission_weights(verified_spend: float, miner_emission_value: float, r: float = REWARD_SHARE) -> dict:
    """Normalized weights alone cannot cap payout; remainder goes to burn slot."""
    if miner_emission_value <= 0:
        return {"miner_share": 0.0, "burn_share": 1.0}
    miner_share = min(1.0, r * verified_spend / miner_emission_value)
    return {"miner_share": round(miner_share, 6), "burn_share": round(1.0 - miner_share, 6)}


def attacker_pnl(spend: float = 10.0, alpha_gain: float = 0.0) -> dict:
    """Second-coldkey attacker: pays spend, receives capped reward, may gain on alpha."""
    reward = REWARD_SHARE * spend
    return {
        "spend": spend,
        "capped_reward": reward,
        "alpha_gain_assumption": alpha_gain,
        "net": round(reward + alpha_gain - spend, 6),
    }
