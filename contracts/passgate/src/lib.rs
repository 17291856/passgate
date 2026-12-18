//! PassGate: a test-gated bounty escrow for Soroban.
//!
//! A funder locks tokens in a bounty together with a commitment (SHA-256) to a
//! hidden testbench and a list of attestor public keys. A solver gets paid only
//! when at least `threshold` attestors have signed that the solver's design
//! (identified by its SHA-256) passed that exact testbench. After the deadline
//! an unclaimed bounty can be refunded to the funder. Once a bounty is closed,
//! anyone holding the testbench can publish it on-chain; the contract checks it
//! against the commitment, so anyone can re-run the simulation and audit the
//! attestors.
//!
//! Optionally the funder also stores an ML-DSA-44 (FIPS 204, post-quantum)
//! public key for every attestor. Such a bounty is hybrid: each attestation
//! must then carry both an ed25519 and an ML-DSA-44 signature over the same
//! message, verified with Protocol 30's `ml_dsa_44_verify`, so it stays safe
//! as long as either signature scheme does.
//!
//! All state-changing entry points except `post_bounty` are permissionless:
//! money only ever moves to the solver named in the signed attestation or back
//! to the funder, so a relayer can submit on anyone's behalf.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, token,
    xdr::ToXdr, Address, Bytes, BytesN, Env, Vec,
};

/// Domain separator at the start of every attestation message.
pub const DOMAIN: &[u8] = b"PASSGATE/v1";
/// Verdict byte for a passing run. Only passing attestations release funds.
pub const VERDICT_PASS: u8 = 1;
/// Verdict byte for a failing run (attestors may sign these for the record).
pub const VERDICT_FAIL: u8 = 0;
/// Upper bound on attestors per bounty (keeps `claim` cheap and bounded).
pub const MAX_ATTESTORS: u32 = 10;
/// Encoded ML-DSA-44 public key and signature sizes (FIPS 204).
pub const ML_DSA_44_PK: usize = 1312;
pub const ML_DSA_44_SIG: usize = 2420;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    BountyNotFound = 1,
    NotOpen = 2,
    DeadlinePassed = 3,
    DeadlineNotReached = 4,
    InvalidAmount = 5,
    InvalidThreshold = 6,
    InvalidDeadline = 7,
    DuplicateAttestor = 8,
    AttestorIndexOutOfRange = 9,
    ThresholdNotMet = 10,
    TestbenchMismatch = 11,
    StillOpen = 12,
    AlreadyRevealed = 13,
    TooManyAttestors = 14,
    /// `pq_attestors` must be empty or have one key per attestor.
    PqKeyCountMismatch = 15,
    /// A hybrid bounty needs an ML-DSA-44 signature in every attestation.
    MissingPqSignature = 16,
    /// `attestation_message` takes verdict 0 (FAIL) or 1 (PASS) only.
    InvalidVerdict = 17,
    InvalidSolver = 18,
    TokenTransferMismatch = 19,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Status {
    Open = 0,
    Paid = 1,
    Refunded = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bounty {
    pub funder: Address,
    pub token: Address,
    pub amount: i128,
    /// SHA-256 of the public task description (spec, ports, public testbench).
    pub spec_hash: BytesN<32>,
    /// SHA-256 of the hidden testbench file.
    pub tb_commit: BytesN<32>,
    /// Raw ed25519 public keys of the attestors the funder trusts.
    pub attestors: Vec<BytesN<32>>,
    /// ML-DSA-44 public keys, same order as `attestors`, or empty for an
    /// ed25519-only bounty.
    pub pq_attestors: Vec<BytesN<ML_DSA_44_PK>>,
    pub threshold: u32,
    /// Ledger timestamp (seconds) after which the bounty can only be refunded.
    pub deadline: u64,
    pub status: Status,
    pub solver: Option<Address>,
    pub rtl_hash: Option<BytesN<32>>,
    pub tb_revealed: bool,
}

/// One attestor's signature over the attestation message.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    /// Position of the attestor in `Bounty::attestors`.
    pub index: u32,
    pub signature: BytesN<64>,
    /// ML-DSA-44 signature over the same message (empty context). Required
    /// when the bounty has `pq_attestors`, ignored otherwise.
    pub pq_signature: Option<BytesN<ML_DSA_44_SIG>>,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    NextId,
    Bounty(u64),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BountyPosted {
    #[topic]
    pub bounty_id: u64,
    pub funder: Address,
    pub token: Address,
    pub amount: i128,
    pub spec_hash: BytesN<32>,
    pub tb_commit: BytesN<32>,
    pub threshold: u32,
    pub deadline: u64,
    pub post_quantum: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claimed {
    #[topic]
    pub bounty_id: u64,
    pub solver: Address,
    pub rtl_hash: BytesN<32>,
    pub amount: i128,
    pub signatures: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Refunded {
    #[topic]
    pub bounty_id: u64,
    pub funder: Address,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestbenchRevealed {
    #[topic]
    pub bounty_id: u64,
    pub testbench: Bytes,
}

#[contract]
pub struct PassGate;

#[contractimpl]
impl PassGate {
    /// Lock `amount` of `token` from `funder` in a new bounty. Returns its id.
    /// Pass an empty `pq_attestors` for an ed25519-only bounty, or one
    /// ML-DSA-44 key per attestor for a hybrid (post-quantum) bounty.
    #[allow(clippy::too_many_arguments)]
    pub fn post_bounty(
        env: Env,
        funder: Address,
        token: Address,
        amount: i128,
        spec_hash: BytesN<32>,
        tb_commit: BytesN<32>,
        attestors: Vec<BytesN<32>>,
        pq_attestors: Vec<BytesN<ML_DSA_44_PK>>,
        threshold: u32,
        deadline: u64,
    ) -> u64 {
        funder.require_auth();
        if amount <= 0 {
            panic_with_error!(&env, Error::InvalidAmount);
        }
        let n = attestors.len();
        if n > MAX_ATTESTORS {
            panic_with_error!(&env, Error::TooManyAttestors);
        }
        if threshold == 0 || threshold > n {
            panic_with_error!(&env, Error::InvalidThreshold);
        }
        if deadline <= env.ledger().timestamp() {
            panic_with_error!(&env, Error::InvalidDeadline);
        }
        for i in 0..n {
            for j in (i + 1)..n {
                if attestors.get_unchecked(i) == attestors.get_unchecked(j) {
                    panic_with_error!(&env, Error::DuplicateAttestor);
                }
            }
        }
        let m = pq_attestors.len();
        if m != 0 && m != n {
            panic_with_error!(&env, Error::PqKeyCountMismatch);
        }
        for i in 0..m {
            for j in (i + 1)..m {
                if pq_attestors.get_unchecked(i) == pq_attestors.get_unchecked(j) {
                    panic_with_error!(&env, Error::DuplicateAttestor);
                }
            }
        }

        // Check the escrow really received `amount`: a token that charges a
        // fee or rebases on transfer would otherwise let this bounty be paid
        // out of other bounties' funds in the same token.
        let tc = token::Client::new(&env, &token);
        let here = env.current_contract_address();
        let before = tc.balance(&here);
        tc.transfer(&funder, &here, &amount);
        if tc.balance(&here) - before != amount {
            panic_with_error!(&env, Error::TokenTransferMismatch);
        }

        let id: u64 = env.storage().instance().get(&DataKey::NextId).unwrap_or(0);
        env.storage().instance().set(&DataKey::NextId, &(id + 1));
        bump_instance(&env);

        let bounty = Bounty {
            funder: funder.clone(),
            token: token.clone(),
            amount,
            spec_hash: spec_hash.clone(),
            tb_commit: tb_commit.clone(),
            attestors,
            pq_attestors,
            threshold,
            deadline,
            status: Status::Open,
            solver: None,
            rtl_hash: None,
            tb_revealed: false,
        };
        save(&env, id, &bounty);

        BountyPosted {
            bounty_id: id,
            funder,
            token,
            amount,
            spec_hash,
            tb_commit,
            threshold,
            deadline,
            post_quantum: m != 0,
        }
        .publish(&env);
        id
    }

    /// Pay the bounty to `solver` if at least `threshold` distinct attestors
    /// signed a PASS verdict for (`solver`, `rtl_hash`) on this bounty.
    /// For a hybrid bounty each attestation also needs a valid ML-DSA-44
    /// signature from the same attestor. Any invalid signature aborts the call.
    pub fn claim(
        env: Env,
        bounty_id: u64,
        solver: Address,
        rtl_hash: BytesN<32>,
        attestations: Vec<Attestation>,
    ) {
        let mut b = load(&env, bounty_id);
        if b.status != Status::Open {
            panic_with_error!(&env, Error::NotOpen);
        }
        if env.ledger().timestamp() > b.deadline {
            panic_with_error!(&env, Error::DeadlinePassed);
        }
        // Paying the escrow itself would lock the tokens for good.
        if solver == env.current_contract_address() {
            panic_with_error!(&env, Error::InvalidSolver);
        }

        let msg = build_message(
            &env,
            &env.current_contract_address(),
            bounty_id,
            &solver,
            &rtl_hash,
            VERDICT_PASS,
            &b.tb_commit,
        );
        let hybrid = !b.pq_attestors.is_empty();
        let no_context = Bytes::new(&env);
        let mut seen: u32 = 0; // bitmask over attestor indices (MAX_ATTESTORS <= 32)
        let mut count: u32 = 0;
        for a in attestations.iter() {
            if a.index >= b.attestors.len() {
                panic_with_error!(&env, Error::AttestorIndexOutOfRange);
            }
            let bit = 1u32 << a.index;
            if seen & bit != 0 {
                panic_with_error!(&env, Error::DuplicateAttestor);
            }
            seen |= bit;
            let pk = b.attestors.get_unchecked(a.index);
            env.crypto().ed25519_verify(&pk, &msg, &a.signature);
            if hybrid {
                let Some(pq_sig) = a.pq_signature else {
                    panic_with_error!(&env, Error::MissingPqSignature);
                };
                let pq_pk = b.pq_attestors.get_unchecked(a.index);
                env.crypto()
                    .ml_dsa_44_verify(&pq_pk, &msg, &pq_sig, &no_context);
            }
            count += 1;
        }
        if count < b.threshold {
            panic_with_error!(&env, Error::ThresholdNotMet);
        }

        // Effects before the token transfer.
        b.status = Status::Paid;
        b.solver = Some(solver.clone());
        b.rtl_hash = Some(rtl_hash.clone());
        save(&env, bounty_id, &b);
        bump_instance(&env);

        token::Client::new(&env, &b.token).transfer(
            &env.current_contract_address(),
            &solver,
            &b.amount,
        );

        Claimed {
            bounty_id,
            solver,
            rtl_hash,
            amount: b.amount,
            signatures: count,
        }
        .publish(&env);
    }

    /// Return an unclaimed bounty to its funder once the deadline has passed.
    pub fn refund(env: Env, bounty_id: u64) {
        let mut b = load(&env, bounty_id);
        if b.status != Status::Open {
            panic_with_error!(&env, Error::NotOpen);
        }
        if env.ledger().timestamp() <= b.deadline {
            panic_with_error!(&env, Error::DeadlineNotReached);
        }
        b.status = Status::Refunded;
        save(&env, bounty_id, &b);
        bump_instance(&env);

        token::Client::new(&env, &b.token).transfer(
            &env.current_contract_address(),
            &b.funder,
            &b.amount,
        );
        Refunded {
            bounty_id,
            funder: b.funder,
            amount: b.amount,
        }
        .publish(&env);
    }

    /// Publish the hidden testbench of a closed bounty. The contract checks it
    /// against the commitment and emits it in an event, so anyone can re-run
    /// the simulation and compare with what the attestors signed.
    pub fn reveal_testbench(env: Env, bounty_id: u64, testbench: Bytes) {
        let mut b = load(&env, bounty_id);
        if b.status == Status::Open {
            panic_with_error!(&env, Error::StillOpen);
        }
        if b.tb_revealed {
            panic_with_error!(&env, Error::AlreadyRevealed);
        }
        let digest: BytesN<32> = env.crypto().sha256(&testbench).into();
        if digest != b.tb_commit {
            panic_with_error!(&env, Error::TestbenchMismatch);
        }
        b.tb_revealed = true;
        save(&env, bounty_id, &b);
        bump_instance(&env);
        TestbenchRevealed {
            bounty_id,
            testbench,
        }
        .publish(&env);
    }

    pub fn get_bounty(env: Env, bounty_id: u64) -> Bounty {
        load(&env, bounty_id)
    }

    /// Number of bounties posted so far (ids are 0..count).
    pub fn bounty_count(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::NextId).unwrap_or(0)
    }

    /// The exact bytes an attestor signs. Exposed so off-chain tools can check
    /// that they build the same message as the contract.
    pub fn attestation_message(
        env: Env,
        bounty_id: u64,
        solver: Address,
        rtl_hash: BytesN<32>,
        verdict: u32,
    ) -> Bytes {
        if verdict > 1 {
            panic_with_error!(&env, Error::InvalidVerdict);
        }
        let b = load(&env, bounty_id);
        build_message(
            &env,
            &env.current_contract_address(),
            bounty_id,
            &solver,
            &rtl_hash,
            verdict as u8,
            &b.tb_commit,
        )
    }
}

/// DOMAIN || contract (ScVal XDR) || bounty_id (u64 BE) || solver (ScVal XDR)
/// || rtl_hash (32) || verdict (1) || tb_commit (32)
pub fn build_message(
    env: &Env,
    contract: &Address,
    bounty_id: u64,
    solver: &Address,
    rtl_hash: &BytesN<32>,
    verdict: u8,
    tb_commit: &BytesN<32>,
) -> Bytes {
    let mut m = Bytes::from_slice(env, DOMAIN);
    m.append(&contract.clone().to_xdr(env));
    m.extend_from_array(&bounty_id.to_be_bytes());
    m.append(&solver.clone().to_xdr(env));
    m.append(&Bytes::from(rtl_hash.clone()));
    m.push_back(verdict);
    m.append(&Bytes::from(tb_commit.clone()));
    m
}

fn load(env: &Env, id: u64) -> Bounty {
    match env.storage().persistent().get(&DataKey::Bounty(id)) {
        Some(b) => b,
        None => panic_with_error!(env, Error::BountyNotFound),
    }
}

fn save(env: &Env, id: u64, b: &Bounty) {
    let key = DataKey::Bounty(id);
    env.storage().persistent().set(&key, b);
    let max = env.storage().max_ttl();
    env.storage().persistent().extend_ttl(&key, max / 2, max);
}

/// Extends the contract instance and its code, so a contract that only sees
/// claims, refunds and reveals for a while is not archived.
fn bump_instance(env: &Env) {
    let max = env.storage().max_ttl();
    env.storage().instance().extend_ttl(max / 2, max);
}

#[cfg(test)]
mod invariants;
#[cfg(test)]
mod test;
