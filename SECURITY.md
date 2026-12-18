# Security

PassGate has not been audited. It is a hackathon project; do not use it with real funds.

## Reporting

Please use GitHub's private vulnerability reporting ("Report a vulnerability" on the
Security tab) rather than a public issue.

## What the contract guarantees

- **Funds move only three ways:** into the contract in `post_bounty` (funder auth),
  to the solver named in a valid `claim`, or back to the funder in `refund` after the
  deadline. Each bounty pays at most once (`NotOpen` on a second claim or refund).
- **A claim needs `k` distinct attestors.** Indices are checked for range and
  duplicates, and each signature is checked with `ed25519_verify` against the key the
  funder stored in the bounty. A bad signature aborts the whole call.
- **Hybrid bounties need both signatures.** If the funder stored ML-DSA-44 keys, every
  counted attestation must also carry an ML-DSA-44 signature over the same message from
  the same attestor's ML-DSA-44 key (`ml_dsa_44_verify`, empty context). A missing one
  fails with `MissingPqSignature`; a wrong one aborts the call. Key lists of the wrong
  length or with duplicates are refused at `post_bounty`.
- **Signatures cannot be moved.** The signed message includes the contract address,
  the bounty id, the solver address, the RTL hash, the verdict and the testbench
  commitment. A signature for one bounty, contract, solver or design does not verify
  for another, and a FAIL signature never verifies as a PASS.
- **The funder cannot cancel early or change the test.** `refund` opens only once the
  ledger time is past the deadline, and `reveal_testbench` accepts only bytes whose
  sha256 equals the commitment made in `post_bounty`.
- **No admin.** There is no owner, pause or upgrade function.

All of the above has unit tests in `contracts/passgate/src/test.rs`. A randomized test
(`src/invariants.rs`) also runs thousands of random actions, including forged and
replayed signatures and calls exactly at the deadline, and checks after every step that
the contract's balance equals the sum of open bounties and that no user gains or loses
money outside a valid claim or refund.

## What it does not guarantee (trust assumptions)

- **The contract does not run the simulation.** If `k` attestors collude, they can sign
  PASS for any RTL, including for a solver they control. The defences are that the
  funder chooses the attestors and the threshold, and that the revealed testbench makes
  a false PASS publicly provable afterwards. There is no on-chain slashing.
- **Attestors see the solver's RTL** before payment. A dishonest attestor could leak it.
  Signatures are bound to the solver's address, so a copier still needs `k` attestors
  to sign for them.
- **The funder may never reveal.** `reveal_testbench` is optional; a missing reveal is
  visible on-chain but not enforced.
- **The solver trusts the testbench.** The commitment fixes it, but nothing checks that
  it matches the spec. The spec hash is stored so a dispute can point to the exact text.
- **All demo attestors use Icarus Verilog.** A simulator bug that makes a wrong design
  pass would fool every attestor at once.
- **Storage lifetime.** Bounty entries and the contract instance are extended to the
  network's maximum TTL on every write. A bounty left untouched for longer than that
  can be archived and must be restored before it is used again.
- **The token.** A token that delivers less than the posted amount is refused at
  posting, but a token whose issuer can claw back or freeze balances later, or a
  custom token that reports false balances, can still leave a bounty unpaid.
- **Deadlines use ledger time**, which validators set within protocol limits.

## The attestor sandbox

The RTL is untrusted. Before simulating, `attestor/passgate_attestor/sandbox.py`:

- rejects RTL over 256 KiB, any string literal, any system task or function other than
  `$clog2`, `$signed`, `$unsigned` and `$bits`, and any compiler directive other than
  `` `timescale `` and `` `default_nettype ``, so the design cannot print, open files,
  read plusargs or include other files;
- runs `iverilog` and `vvp` in a fresh temporary directory, with a minimal `PATH`, a
  30 s compile and 60 s run timeout, and CPU 60 s, memory 1 GiB and file size 16 MiB
  limits;
- accepts PASS only if the testbench prints `PASSGATE_RESULT <nonce> PASS` with a nonce
  that is fresh for every run, so the design cannot print a fake result line.

This is a filter, not an isolation boundary. Run an attestor in a container or VM with
no network access and no secrets other than its signing key, and keep that key in an
environment variable (`PASSGATE_ATTESTOR_SECRET`, plus `PASSGATE_ATTESTOR_PQ_SEED`
for the ML-DSA-44 key), never in the repository.

## Keys in this repository

There are none. The demo generates every account and attestor key in memory for one run
and prints only public keys, contract IDs and transaction hashes. `.gitignore` blocks
`*.key`, `*.secret`, `.env*`, `.stellar/`, `identity*` and `secrets/`.
