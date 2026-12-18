extern crate std;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec, Address, Bytes, BytesN, Env, String,
};

const START: u64 = 1_000_000;
const DEADLINE: u64 = START + 3_600;
const AMOUNT: i128 = 100_0000000; // 100 tokens with 7 decimals

struct Setup<'a> {
    env: Env,
    client: PassGateClient<'a>,
    token: TokenClient<'a>,
    funder: Address,
    solver: Address,
    keys: std::vec::Vec<SigningKey>,
    tb: Bytes,
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn setup(n_attestors: u8) -> Setup<'static> {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = START);

    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin);
    let funder = Address::generate(&env);
    let solver = Address::generate(&env);
    StellarAssetClient::new(&env, &sac.address()).mint(&funder, &(AMOUNT * 10));

    let id = env.register(PassGate, ());
    let client = PassGateClient::new(&env, &id);
    let token = TokenClient::new(&env, &sac.address());
    let keys = (1..=n_attestors).map(signing_key).collect();
    let tb = Bytes::from_slice(
        &env,
        b"module tb; initial $display(\"PASSGATE_RESULT: PASS\"); endmodule\n",
    );
    Setup {
        env,
        client,
        token,
        funder,
        solver,
        keys,
        tb,
    }
}

fn pubkeys(s: &Setup) -> Vec<BytesN<32>> {
    let mut v = Vec::new(&s.env);
    for k in &s.keys {
        v.push_back(BytesN::from_array(&s.env, &k.verifying_key().to_bytes()));
    }
    v
}

fn commit(s: &Setup) -> BytesN<32> {
    s.env.crypto().sha256(&s.tb).into()
}

fn post(s: &Setup, threshold: u32) -> u64 {
    s.client.post_bounty(
        &s.funder,
        &s.token.address,
        &AMOUNT,
        &BytesN::from_array(&s.env, &[9; 32]),
        &commit(s),
        &pubkeys(s),
        &Vec::new(&s.env),
        &threshold,
        &DEADLINE,
    )
}

fn rtl() -> [u8; 32] {
    [0xab; 32]
}

fn sign(s: &Setup, key: usize, bounty: u64, solver: &Address, verdict: u32) -> Attestation {
    let msg = s.client.attestation_message(
        &bounty,
        solver,
        &BytesN::from_array(&s.env, &rtl()),
        &verdict,
    );
    let raw: std::vec::Vec<u8> = msg.iter().collect();
    let sig = s.keys[key].sign(&raw).to_bytes();
    Attestation {
        index: key as u32,
        signature: BytesN::from_array(&s.env, &sig),
        pq_signature: None,
    }
}

fn claim(s: &Setup, bounty: u64, atts: Vec<Attestation>) {
    s.client.claim(
        &bounty,
        &s.solver,
        &BytesN::from_array(&s.env, &rtl()),
        &atts,
    );
}

#[test]
fn post_locks_funds() {
    let s = setup(1);
    let id = post(&s, 1);
    assert_eq!(id, 0);
    assert_eq!(s.client.bounty_count(), 1);
    assert_eq!(s.token.balance(&s.client.address), AMOUNT);
    assert_eq!(s.token.balance(&s.funder), AMOUNT * 9);
    let b = s.client.get_bounty(&id);
    assert_eq!(b.status, Status::Open);
    assert_eq!(b.tb_commit, commit(&s));
}

#[test]
fn passing_attestation_pays_solver() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, VERDICT_PASS as u32);
    claim(&s, id, vec![&s.env, att]);
    assert_eq!(s.token.balance(&s.solver), AMOUNT);
    assert_eq!(s.token.balance(&s.client.address), 0);
    let b = s.client.get_bounty(&id);
    assert_eq!(b.status, Status::Paid);
    assert_eq!(b.solver, Some(s.solver.clone()));
    assert_eq!(b.rtl_hash, Some(BytesN::from_array(&s.env, &rtl())));
}

#[test]
fn two_of_three_threshold() {
    let s = setup(3);
    let id = post(&s, 2);
    let a0 = sign(&s, 0, id, &s.solver, 1);
    let a2 = sign(&s, 2, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, a0, a2]);
    assert_eq!(s.token.balance(&s.solver), AMOUNT);
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")]
fn below_threshold_rejected() {
    let s = setup(3);
    let id = post(&s, 2);
    let a0 = sign(&s, 0, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, a0]);
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")]
fn same_attestor_twice_rejected() {
    let s = setup(3);
    let id = post(&s, 2);
    let a0 = sign(&s, 0, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, a0.clone(), a0]);
}

#[test]
#[should_panic]
fn fail_verdict_cannot_be_used_to_claim() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, VERDICT_FAIL as u32);
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic]
fn forged_signature_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let mut att = sign(&s, 0, id, &s.solver, 1);
    let mut raw = att.signature.to_array();
    raw[0] ^= 1;
    att.signature = BytesN::from_array(&s.env, &raw);
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic]
fn signature_from_unlisted_key_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let msg = s
        .client
        .attestation_message(&id, &s.solver, &BytesN::from_array(&s.env, &rtl()), &1);
    let raw: std::vec::Vec<u8> = msg.iter().collect();
    let sig = signing_key(99).sign(&raw).to_bytes();
    let att = Attestation {
        index: 0,
        signature: BytesN::from_array(&s.env, &sig),
        pq_signature: None,
    };
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic]
fn attestation_for_other_solver_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let thief = Address::generate(&s.env);
    // Signed for the real solver, submitted with the thief as recipient.
    let att = sign(&s, 0, id, &s.solver, 1);
    s.client.claim(
        &id,
        &thief,
        &BytesN::from_array(&s.env, &rtl()),
        &vec![&s.env, att],
    );
}

#[test]
#[should_panic]
fn attestation_for_other_bounty_rejected() {
    let s = setup(1);
    let id0 = post(&s, 1);
    let id1 = post(&s, 1);
    let att = sign(&s, 0, id0, &s.solver, 1);
    claim(&s, id1, vec![&s.env, att]);
}

#[test]
#[should_panic]
fn attestation_for_other_contract_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    // Same bounty id and solver, but signed for a second PassGate deployment.
    let other = PassGateClient::new(&s.env, &s.env.register(PassGate, ()));
    let other_id = other.post_bounty(
        &s.funder,
        &s.token.address,
        &AMOUNT,
        &BytesN::from_array(&s.env, &[9; 32]),
        &commit(&s),
        &pubkeys(&s),
        &Vec::new(&s.env),
        &1,
        &DEADLINE,
    );
    assert_eq!(other_id, id);
    let msg = other.attestation_message(&id, &s.solver, &BytesN::from_array(&s.env, &rtl()), &1);
    let raw: std::vec::Vec<u8> = msg.iter().collect();
    let sig = s.keys[0].sign(&raw).to_bytes();
    let att = Attestation {
        index: 0,
        signature: BytesN::from_array(&s.env, &sig),
        pq_signature: None,
    };
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic(expected = "Error(Contract, #2)")]
fn double_claim_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, att.clone()]);
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn claim_after_deadline_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, 1);
    s.env.ledger().with_mut(|l| l.timestamp = DEADLINE + 1);
    claim(&s, id, vec![&s.env, att]);
}

#[test]
#[should_panic(expected = "Error(Contract, #9)")]
fn attestor_index_out_of_range_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let mut att = sign(&s, 0, id, &s.solver, 1);
    att.index = 5;
    claim(&s, id, vec![&s.env, att]);
}

#[test]
fn refund_after_deadline() {
    let s = setup(1);
    let id = post(&s, 1);
    s.env.ledger().with_mut(|l| l.timestamp = DEADLINE + 1);
    s.client.refund(&id);
    assert_eq!(s.token.balance(&s.funder), AMOUNT * 10);
    assert_eq!(s.client.get_bounty(&id).status, Status::Refunded);
}

#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn refund_before_deadline_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    s.client.refund(&id);
}

#[test]
#[should_panic(expected = "Error(Contract, #2)")]
fn refund_after_payout_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, att]);
    s.env.ledger().with_mut(|l| l.timestamp = DEADLINE + 1);
    s.client.refund(&id);
}

#[test]
fn reveal_after_close() {
    let s = setup(1);
    let id = post(&s, 1);
    let att = sign(&s, 0, id, &s.solver, 1);
    claim(&s, id, vec![&s.env, att]);
    s.client.reveal_testbench(&id, &s.tb);
    assert!(s.client.get_bounty(&id).tb_revealed);
}

#[test]
#[should_panic(expected = "Error(Contract, #12)")]
fn reveal_while_open_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    s.client.reveal_testbench(&id, &s.tb);
}

#[test]
#[should_panic(expected = "Error(Contract, #11)")]
fn reveal_wrong_testbench_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    s.env.ledger().with_mut(|l| l.timestamp = DEADLINE + 1);
    s.client.refund(&id);
    s.client
        .reveal_testbench(&id, &Bytes::from_slice(&s.env, b"module tb; endmodule\n"));
}

#[test]
#[should_panic(expected = "Error(Contract, #13)")]
fn reveal_twice_rejected() {
    let s = setup(1);
    let id = post(&s, 1);
    s.env.ledger().with_mut(|l| l.timestamp = DEADLINE + 1);
    s.client.refund(&id);
    s.client.reveal_testbench(&id, &s.tb);
    s.client.reveal_testbench(&id, &s.tb);
}

#[test]
#[should_panic(expected = "Error(Contract, #6)")]
fn threshold_above_attestor_count_rejected() {
    let s = setup(2);
    post(&s, 3);
}

#[test]
#[should_panic(expected = "Error(Contract, #6)")]
fn zero_threshold_rejected() {
    let s = setup(2);
    post(&s, 0);
}

#[test]
#[should_panic(expected = "Error(Contract, #5)")]
fn zero_amount_rejected() {
    let s = setup(1);
    s.client.post_bounty(
        &s.funder,
        &s.token.address,
        &0,
        &BytesN::from_array(&s.env, &[9; 32]),
        &commit(&s),
        &pubkeys(&s),
        &Vec::new(&s.env),
        &1,
        &DEADLINE,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #7)")]
fn past_deadline_rejected() {
    let s = setup(1);
    s.client.post_bounty(
        &s.funder,
        &s.token.address,
        &AMOUNT,
        &BytesN::from_array(&s.env, &[9; 32]),
        &commit(&s),
        &pubkeys(&s),
        &Vec::new(&s.env),
        &1,
        &START,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #8)")]
fn duplicate_attestor_keys_rejected() {
    let s = setup(1);
    let pk = pubkeys(&s).get_unchecked(0);
    s.client.post_bounty(
        &s.funder,
        &s.token.address,
        &AMOUNT,
        &BytesN::from_array(&s.env, &[9; 32]),
        &commit(&s),
        &vec![&s.env, pk.clone(), pk],
        &Vec::new(&s.env),
        &1,
        &DEADLINE,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #14)")]
fn too_many_attestors_rejected() {
    let s = setup(11);
    post(&s, 1);
}

#[test]
#[should_panic(expected = "Error(Contract, #1)")]
fn unknown_bounty() {
    let s = setup(1);
    s.client.get_bounty(&7);
}

#[test]
fn bounties_are_independent() {
    let s = setup(1);
    let a = post(&s, 1);
    let b = post(&s, 1);
    let att = sign(&s, 0, a, &s.solver, 1);
    claim(&s, a, vec![&s.env, att]);
    assert_eq!(s.client.get_bounty(&a).status, Status::Paid);
    assert_eq!(s.client.get_bounty(&b).status, Status::Open);
    assert_eq!(s.token.balance(&s.client.address), AMOUNT);
}

/// Fixed test vector for the attestation message. `attestor/tests` checks the
/// Python implementation against the same hex string.
#[test]
#[should_panic(expected = "Error(Contract, #17)")]
fn attestation_message_rejects_unknown_verdict() {
    // 257 would truncate to 1 (PASS) if the verdict were cast blindly.
    let s = setup(1);
    let id = post(&s, 1);
    s.client
        .attestation_message(&id, &s.solver, &BytesN::from_array(&s.env, &rtl()), &257);
}

#[test]
fn message_layout_vector() {
    let env = Env::default();
    let contract = Address::from_str(
        &env,
        "CAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6N4O",
    );
    let solver = Address::from_str(
        &env,
        "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI",
    );
    let msg = build_message(
        &env,
        &contract,
        42,
        &solver,
        &BytesN::from_array(&env, &[0x11; 32]),
        VERDICT_PASS,
        &BytesN::from_array(&env, &[0x22; 32]),
    );
    let raw: std::vec::Vec<u8> = msg.iter().collect();
    let hex: std::string::String = raw.iter().map(|b| std::format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        include_str!("../../../attestor/tests/message_vector.hex").trim()
    );
    let _ = String::from_str(&env, "");
}

// ---------------------------------------------------------------------------
// Hybrid (ed25519 + ML-DSA-44) bounties
// ---------------------------------------------------------------------------

mod hybrid {
    use super::*;
    use ml_dsa::{ExpandedSigningKey, MlDsa44};

    fn pq_key(seed: u8) -> ExpandedSigningKey<MlDsa44> {
        ExpandedSigningKey::<MlDsa44>::from_seed(&[seed; 32].into())
    }

    fn pq_pubkeys(s: &Setup) -> Vec<BytesN<ML_DSA_44_PK>> {
        let mut v = Vec::new(&s.env);
        for i in 0..s.keys.len() {
            let vk = pq_key(100 + i as u8).verifying_key().encode();
            v.push_back(BytesN::from_array(&s.env, &vk.into()));
        }
        v
    }

    fn post_hybrid(s: &Setup, threshold: u32) -> u64 {
        s.client.post_bounty(
            &s.funder,
            &s.token.address,
            &AMOUNT,
            &BytesN::from_array(&s.env, &[9; 32]),
            &commit(s),
            &pubkeys(s),
            &pq_pubkeys(s),
            &threshold,
            &DEADLINE,
        )
    }

    /// ed25519 signature from attestor `key`, plus an ML-DSA-44 signature
    /// over the same message from attestor `pq_signer`.
    fn sign_hybrid(
        s: &Setup,
        key: usize,
        pq_signer: usize,
        bounty: u64,
        verdict: u32,
    ) -> Attestation {
        let mut att = sign(s, key, bounty, &s.solver, verdict);
        let msg = s.client.attestation_message(
            &bounty,
            &s.solver,
            &BytesN::from_array(&s.env, &rtl()),
            &verdict,
        );
        let raw: std::vec::Vec<u8> = msg.iter().collect();
        let sig = pq_key(100 + pq_signer as u8)
            .sign_deterministic(&raw, &[])
            .unwrap()
            .encode();
        att.pq_signature = Some(BytesN::from_array(&s.env, &sig.into()));
        att
    }

    #[test]
    fn pq_keygen_matches_python_cryptography() {
        // Same 32-byte seed in Python `cryptography` 51
        // (MLDSA44PrivateKey.from_seed_bytes) gives this public key hash,
        // so keys made by the attestor tool and by these tests agree.
        let env = Env::default();
        let vk = pq_key(100).verifying_key().encode();
        let hash = env.crypto().sha256(&Bytes::from_slice(&env, &vk));
        let hex: std::string::String = hash
            .to_array()
            .iter()
            .map(|b| std::format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "59ccd03f205c8e651d490f769101a9317bfe5b989078efecefbe4943d957d6c7"
        );
    }

    #[test]
    fn hybrid_claim_pays_and_is_affordable() {
        let s = setup(3);
        let id = post_hybrid(&s, 2);
        let b = s.client.get_bounty(&id);
        assert_eq!(b.pq_attestors.len(), 3);
        let atts = vec![
            &s.env,
            sign_hybrid(&s, 0, 0, id, 1),
            sign_hybrid(&s, 2, 2, id, 1),
        ];
        s.env.cost_estimate().budget().reset_default();
        claim(&s, id, atts);
        let cpu = s.env.cost_estimate().budget().cpu_instruction_cost();
        // Two ed25519 + two ML-DSA-44 checks stay far below the 100M
        // instruction limit of a Soroban transaction.
        std::println!("hybrid 2-of-3 claim: {cpu} CPU instructions");
        assert!(cpu < 20_000_000, "claim used {cpu} CPU instructions");
        assert_eq!(s.client.get_bounty(&id).status, Status::Paid);
        assert_eq!(s.token.balance(&s.solver), AMOUNT);
    }

    #[test]
    fn hybrid_ten_of_ten_claim_fits_one_transaction() {
        // Worst case the contract allows: 10 attestors, all must sign, each
        // with ed25519 and ML-DSA-44. Must stay under Soroban's per-transaction
        // limit of 100M CPU instructions (second review, 2026-12-16).
        let s = setup(MAX_ATTESTORS as u8);
        let id = post_hybrid(&s, MAX_ATTESTORS);
        let mut atts = Vec::new(&s.env);
        for i in 0..MAX_ATTESTORS as usize {
            atts.push_back(sign_hybrid(&s, i, i, id, 1));
        }
        s.env.cost_estimate().budget().reset_unlimited();
        claim(&s, id, atts);
        let cpu = s.env.cost_estimate().budget().cpu_instruction_cost();
        let mem = s.env.cost_estimate().budget().memory_bytes_cost();
        std::println!("hybrid 10-of-10 claim: {cpu} CPU instructions, {mem} bytes");
        assert!(cpu < 100_000_000, "claim used {cpu} CPU instructions");
        assert_eq!(s.client.get_bounty(&id).status, Status::Paid);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #16)")]
    fn hybrid_needs_pq_signature() {
        let s = setup(2);
        let id = post_hybrid(&s, 1);
        // Valid ed25519 signature alone is not enough on a hybrid bounty.
        claim(&s, id, vec![&s.env, sign(&s, 0, id, &s.solver, 1)]);
    }

    #[test]
    #[should_panic]
    fn hybrid_pq_signature_from_other_attestor_rejected() {
        let s = setup(2);
        let id = post_hybrid(&s, 1);
        // ed25519 from attestor 0, ML-DSA from attestor 1: must not count.
        claim(&s, id, vec![&s.env, sign_hybrid(&s, 0, 1, id, 1)]);
    }

    #[test]
    #[should_panic]
    fn hybrid_pq_signature_over_fail_verdict_rejected() {
        let s = setup(1);
        let id = post_hybrid(&s, 1);
        let mut att = sign_hybrid(&s, 0, 0, id, 1);
        att.pq_signature = sign_hybrid(&s, 0, 0, id, 0).pq_signature;
        claim(&s, id, vec![&s.env, att]);
    }

    #[test]
    fn hybrid_unpaid_attestations_leave_funds_locked() {
        let s = setup(2);
        let id = post_hybrid(&s, 2);
        let r = s.client.try_claim(
            &id,
            &s.solver,
            &BytesN::from_array(&s.env, &rtl()),
            &vec![&s.env, sign_hybrid(&s, 0, 0, id, 1)],
        );
        assert!(r.is_err());
        assert_eq!(s.client.get_bounty(&id).status, Status::Open);
        assert_eq!(s.token.balance(&s.client.address), AMOUNT);
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #15)")]
    fn pq_key_count_must_match() {
        let s = setup(2);
        let mut pq = pq_pubkeys(&s);
        pq.pop_back();
        s.client.post_bounty(
            &s.funder,
            &s.token.address,
            &AMOUNT,
            &BytesN::from_array(&s.env, &[9; 32]),
            &commit(&s),
            &pubkeys(&s),
            &pq,
            &1,
            &DEADLINE,
        );
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #8)")]
    fn duplicate_pq_keys_rejected() {
        let s = setup(2);
        let k = pq_pubkeys(&s).get_unchecked(0);
        s.client.post_bounty(
            &s.funder,
            &s.token.address,
            &AMOUNT,
            &BytesN::from_array(&s.env, &[9; 32]),
            &commit(&s),
            &pubkeys(&s),
            &vec![&s.env, k.clone(), k],
            &1,
            &DEADLINE,
        );
    }

    #[test]
    fn ed25519_only_bounty_ignores_pq_field() {
        let s = setup(1);
        let id = post(&s, 1);
        let mut att = sign(&s, 0, id, &s.solver, 1);
        att.pq_signature = Some(BytesN::from_array(&s.env, &[0; ML_DSA_44_SIG]));
        claim(&s, id, vec![&s.env, att]);
        assert_eq!(s.client.get_bounty(&id).status, Status::Paid);
    }
}

/// Second security review (2026-12-16): one test per finding.
mod review2 {
    use super::*;
    use soroban_sdk::testutils::storage::Instance as _;

    /// A token that keeps 1% of every transfer, like fee-on-transfer tokens.
    mod fee_token {
        use soroban_sdk::{contract, contractimpl, Address, Env};

        #[contract]
        pub struct FeeToken;

        fn bal(env: &Env, id: &Address) -> i128 {
            env.storage().persistent().get(id).unwrap_or(0)
        }

        #[contractimpl]
        impl FeeToken {
            pub fn mint(env: Env, to: Address, amount: i128) {
                let b = bal(&env, &to);
                env.storage().persistent().set(&to, &(b + amount));
            }
            pub fn balance(env: Env, id: Address) -> i128 {
                bal(&env, &id)
            }
            pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
                from.require_auth();
                let fee = amount / 100;
                let f = bal(&env, &from);
                env.storage().persistent().set(&from, &(f - amount));
                let t = bal(&env, &to);
                env.storage().persistent().set(&to, &(t + amount - fee));
            }
        }
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #19)")]
    fn fee_on_transfer_token_rejected() {
        let s = setup(1);
        let fee_token = s.env.register(fee_token::FeeToken, ());
        fee_token::FeeTokenClient::new(&s.env, &fee_token).mint(&s.funder, &AMOUNT);
        s.client.post_bounty(
            &s.funder,
            &fee_token,
            &AMOUNT,
            &BytesN::from_array(&s.env, &[9; 32]),
            &commit(&s),
            &pubkeys(&s),
            &Vec::new(&s.env),
            &1,
            &DEADLINE,
        );
    }

    #[test]
    #[should_panic(expected = "Error(Contract, #18)")]
    fn claim_paying_the_escrow_itself_rejected() {
        // Even with valid PASS signatures for solver = the contract, the
        // contract refuses: the tokens would stay locked under status Paid.
        let s = setup(1);
        let id = post(&s, 1);
        let me = s.client.address.clone();
        let att = sign(&s, 0, id, &me, 1);
        s.client.claim(
            &id,
            &me,
            &BytesN::from_array(&s.env, &rtl()),
            &vec![&s.env, att],
        );
    }

    fn instance_ttl(s: &Setup) -> u32 {
        s.env
            .as_contract(&s.client.address, || s.env.storage().instance().get_ttl())
    }

    fn age_ledgers(s: &Setup, ledgers: u32) {
        s.env.ledger().with_mut(|l| {
            l.sequence_number += ledgers;
            l.timestamp = DEADLINE + 1;
        });
    }

    #[test]
    fn refund_claim_and_reveal_keep_the_contract_alive() {
        let s = setup(1);
        let first = post(&s, 1);
        let full = instance_ttl(&s);
        let max = s
            .env
            .as_contract(&s.client.address, || s.env.storage().max_ttl());

        // Below the extend threshold, a refund extends the instance again.
        age_ledgers(&s, max / 2 + 10);
        assert!(instance_ttl(&s) < max / 2);
        s.client.refund(&first);
        assert_eq!(instance_ttl(&s), full);

        // Same for a reveal.
        age_ledgers(&s, max / 2 + 10);
        assert!(instance_ttl(&s) < max / 2);
        s.client.reveal_testbench(&first, &s.tb);
        assert_eq!(instance_ttl(&s), full);
    }

    #[test]
    fn claim_keeps_the_contract_alive() {
        let s = setup(1);
        let id = post(&s, 1);
        let full = instance_ttl(&s);
        let max = s
            .env
            .as_contract(&s.client.address, || s.env.storage().max_ttl());
        // Age the ledger but stay before the deadline.
        s.env
            .ledger()
            .with_mut(|l| l.sequence_number += max / 2 + 10);
        assert!(instance_ttl(&s) < max / 2);
        let att = sign(&s, 0, id, &s.solver, 1);
        claim(&s, id, vec![&s.env, att]);
        assert_eq!(instance_ttl(&s), full);
    }
}
