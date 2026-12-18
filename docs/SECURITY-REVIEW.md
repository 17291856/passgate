# Security review (self-review, December 2026, two rounds)

This is the author's own review of `contracts/passgate/src/lib.rs` and the attestor, written
during the hackathon. It is not an audit. [SECURITY.md](../SECURITY.md) has the short
version of the guarantees and the reporting policy.

## Assets and actors

- **Asset:** the reward each bounty holds in escrow (any Stellar Asset Contract token).
- **Funder:** posts and funds a bounty, chooses attestors, threshold, deadline and token.
- **Attestors:** hold ed25519 (and optionally ML-DSA-44) keys and the hidden testbench.
- **Solver:** submits RTL to attestors and receives the reward.
- **Anyone else:** can call `claim`, `refund` and `reveal_testbench` and read all state.

## Threats and what stops them

| # | Attacker wants to | How | What stops it | Tested by |
|---|---|---|---|---|
| T1 | take the reward without a passing design | forge or reuse signatures | each counted attestation is checked with `ed25519_verify` against keys stored in the bounty; a bad signature aborts the call | `forged_signature_rejected`, `signature_from_unlisted_key_rejected`, invariants |
| T2 | reach the threshold with one attestor | repeat the same attestor index | a bitmask over indices refuses duplicates; indices are range-checked | `same_attestor_twice_rejected`, `attestor_index_out_of_range_rejected` |
| T3 | redirect a valid claim to themselves | submit someone else's signatures with their own address | the signed message includes the solver address | `attestation_for_other_solver_rejected` |
| T4 | replay a signature | use it on another bounty or another PassGate deployment | the message includes the bounty id and the contract address | `attestation_for_other_bounty_rejected`, `attestation_for_other_contract_rejected` |
| T5 | turn a FAIL into a PASS | submit FAIL signatures | the contract builds the PASS message itself; FAIL signatures do not verify for it | `fail_verdict_cannot_be_used_to_claim`, demo |
| T6 | be paid twice, or refund after payment | call `claim` or `refund` again | status must be Open; it is set before the token transfer | `double_claim_rejected`, `refund_after_payout_rejected`, invariants |
| T7 | (funder) take the money back early | call `refund` before the deadline | `refund` needs ledger time past the deadline; `claim` needs it at or before, so the two never overlap | `refund_before_deadline_rejected`, `claim_after_deadline_rejected`, invariants with deadline-edge ticks |
| T8 | (funder) change the test after seeing a solution | reveal a different testbench | `reveal_testbench` accepts only bytes whose SHA-256 is `tb_commit` | `reveal_wrong_testbench_rejected` |
| T9 | break ed25519 in the future and forge attestations | quantum attack on ed25519 | hybrid bounties also need ML-DSA-44 from the same attestor | `hybrid_*` tests, demo |
| T10 | (solver) run code on an attestor's machine | malicious RTL | the sandbox filters RTL (no system tasks, no strings, no includes) and runs iverilog with time, memory and file limits and a per-run nonce on the result line | `attestor/tests/test_sandbox.py` |
| T11 | (solver) make the design print a fake PASS | print the result line from the RTL | string literals are refused and the expected line carries a fresh nonce | `test_sandbox.py` |
| T12 | confuse off-chain tools with an odd verdict value | ask `attestation_message` for verdict 257 | values other than 0 and 1 are refused (`InvalidVerdict`) | `attestation_message_rejects_unknown_verdict` |
| T13 | (funder) post a bounty that is paid out of other bounties' money | fund it with a token that keeps a fee on transfer, so the escrow gets less than `amount` | `post_bounty` compares the escrow's balance before and after the transfer and refuses a shortfall (`TokenTransferMismatch`, 19) | `fee_on_transfer_token_rejected` |
| T14 | lock a reward forever | claim with the escrow contract itself as solver, so the "payment" stays in the contract and the bounty is closed | `claim` refuses the contract's own address as solver (`InvalidSolver`, 18); the attestor tool refuses to sign for it | `claim_paying_the_escrow_itself_rejected`, `test_refuses_contract_as_solver` |
| T15 | make claims or refunds fail later | let the contract instance expire while only claims, refunds and reveals happen | every state-changing call extends the instance and code TTL, not only `post_bounty` | `refund_claim_and_reveal_keep_the_contract_alive`, `claim_keeps_the_contract_alive` |
| T16 | make a hybrid claim too expensive to fit a transaction | use the maximum 10 attestors, all hybrid | measured: a 10-of-10 hybrid claim costs about 23.8 million CPU instructions, under the 100 million per-transaction limit | `hybrid_ten_of_ten_claim_fits_one_transaction` |

Reentrancy: Soroban does not allow a contract to be re-entered during its own call, and state
is written before every token transfer anyway.

## Known limits (not fixed, by design or for lack of time)

1. **Colluding attestors.** `k` attestors who agree can sign PASS for any RTL. The funder picks
   them; the revealed testbench makes a false PASS provable afterwards by anyone who has the
   RTL, but nothing is slashed on-chain.
2. **The funder picks the attestors.** A funder could name only themselves or friends and
   never sign PASS; the bounty then refunds after the deadline. Solvers should check the
   attestor keys before working on a bounty.
3. **The funder picks the token.** A bounty can hold any token contract, including a worthless
   or badly behaved one. A token that delivers less than `amount` at posting is refused (T13),
   but a token whose issuer can later claw back or freeze balances, or a custom token that
   reports false balances, can still leave a bounty unpaid. Solvers should check `token`
   (for example, that it is the USDC or XLM asset contract they expect).
4. **The RTL is not on-chain.** Only its hash is. Auditing a paid bounty needs the RTL from the
   solver or funder (the demo's RTL is in this repo).
5. **First valid claim wins.** If two solvers both get `k` PASS signatures, whoever claims first
   is paid; attestors decide whom they sign for.
6. **Unsalted commitment.** `tb_commit` is a plain SHA-256. A funder should add a random
   comment line to the hidden testbench before committing (docs/INTEGRATE.md, step 2).
7. **Large testbenches.** The revealed testbench travels in a transaction and an event, so its
   size is bounded by the network's per-transaction limits. A very large testbench would have
   to be published elsewhere, with only its hash checkable on-chain.
8. **Keys are not validated at posting.** A malformed ML-DSA-44 key, or an ed25519 key nobody
   holds, makes the bounty unclaimable; it then refunds after the deadline.
9. **Ledger time.** Deadlines use ledger close time, which validators set within protocol
   limits. A claim sent seconds before the deadline may land after it.
10. **One simulator.** All demo attestors use Icarus Verilog 12, so a simulator bug that lets
    a wrong design pass fools all of them. Real deployments should mix simulators.
11. **The sandbox is a filter, not isolation.** Run attestors in a container or VM without
    network access or other secrets.
12. **Storage lifetime.** Bounty entries and the contract instance are extended to the
    maximum TTL on every write; anything left untouched longer than that is archived and needs
    a restore (with its fee) before use. Since Protocol 23 an archived persistent entry is
    restored automatically when a transaction declares it, so this costs a fee, not funds.

## Changes made because of this review

- `attestation_message` used to cast the verdict to `u8`, so 257 read as PASS. It now refuses
  any value other than 0 or 1 (error 17, `InvalidVerdict`), with a test.
- The README's audit claim now says the RTL is needed to re-run a paid bounty.
- docs/INTEGRATE.md tells funders to salt the hidden testbench.

## Second review (16 December 2026)

A second pass went through the contract entry point by entry point (authorization, replay,
signature handling for ed25519 and ML-DSA-44, input checks, storage and TTL, fees and griefing,
failure modes). Three problems were found and fixed; each fix has a test that fails on the
previous contract and passes on this one (checked by putting the old code back).

| | Problem | Fix | Test |
|---|---|---|---|
| F1 | Only `post_bounty` extended the contract instance's TTL. A contract that then saw only claims, refunds and reveals for months could have its instance archived. | `claim`, `refund` and `reveal_testbench` now extend it too. | `refund_claim_and_reveal_keep_the_contract_alive`, `claim_keeps_the_contract_alive` |
| F2 | `claim` accepted the contract's own address as solver. With `k` attestors signing for it (by mistake or on purpose), the reward would be "paid" to the escrow and stay there with the bounty marked Paid. | Refused with `InvalidSolver` (18). The attestor tool also refuses to sign for the contract address. | `claim_paying_the_escrow_itself_rejected`, `test_refuses_contract_as_solver` |
| F3 | `post_bounty` trusted the token's `transfer` to move exactly `amount`. With a fee-on-transfer token the escrow would hold less than recorded, and the last claim or refund in that token would be paid from other bounties. | The escrow's balance is read before and after the transfer; a difference other than `amount` aborts the post with `TokenTransferMismatch` (19). | `fee_on_transfer_token_rejected` (a mock token that keeps 1%) |

Measured, not changed: a hybrid claim with the maximum 10 attestors and threshold 10 costs
about 23.8 million CPU instructions and 525 KB of memory in the test environment, so the
worst case fits the 100 million instruction limit of one transaction.

Checked and found sound (no change):

- **Replay.** The signed message binds the domain, the contract address, the bounty id, the
  solver, the RTL hash, the verdict and the testbench commitment. Contract addresses differ
  between networks, so a testnet signature does not verify on mainnet.
- **Signatures.** Both `ed25519_verify` and `ml_dsa_44_verify` abort the whole call on a bad
  signature, so a claim cannot pass with some bad signatures ignored. Every counted signer's
  index is range-checked and recorded in a bitmask, so one attestor cannot count twice.
  On hybrid bounties each counted attestor needs both signatures over the same message.
- **Authorization.** Only `post_bounty` needs a signature (the funder's). `claim`, `refund`
  and `reveal_testbench` are open to anyone, because money can only go to the solver named
  in the attestations or back to the funder. Copying a pending claim from the mempool pays
  the same solver.
- **Windows.** `claim` needs ledger time at or before the deadline and `refund` after it, so
  they never overlap; status is set before every transfer.
- **Inputs.** Threshold, attestor count, key sizes, amount and deadline are checked at posting;
  each failure has its own code in the contract's `Error` enum.
- **Griefing.** Every call that writes pays its own fees, so spamming bounties costs the
  spammer. A funder who stores keys nobody holds only locks their own money until the
  deadline (limit 8).

## The web viewer

`web/` only reads. It sends `getLedgerEntries` and nothing else, holds no keys and cannot
sign. What it can get wrong is what it shows, so:

- Everything from the chain is put on the page with `textContent`, never as HTML, and the
  page's Content-Security-Policy allows scripts only from its own folder and network
  requests only to `https:` and `localhost`.
- It shows the contract's code hash and says whether it equals `dist/passgate.wasm`, so a
  look-alike contract at another ID is flagged rather than shown as PassGate.
- Its decoder is a second, independent read path. `make web-check` compares it with the CLI
  field by field, and the offline tests refuse truncated XDR and bad address checksums.
- A viewer is not a verifier: it shows what the contract stores, not whether the attestors
  were right. That is `make verify`.

## How the tests were checked

`contracts/passgate/src/invariants.rs` runs 48 random seeds of 60 actions each and checks after
every step that the escrow holds exactly the sum of open bounties and that every balance
matches a simple model. Four hand-made broken versions of the contract (threshold off by one,
refund at the deadline, claim after the deadline, wrong status check) were each caught; see
[`runs/invariant-mutants.txt`](../runs/invariant-mutants.txt).
