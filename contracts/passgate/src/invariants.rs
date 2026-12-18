//! Randomized invariant tests.
//!
//! Each run applies a random sequence of posts, claims (valid and invalid),
//! refunds, reveals and clock moves, and after every step compares the
//! contract with a simple model:
//! - tokens held by the contract == sum of the amounts of open bounties;
//! - every account's balance == what the model says it should hold;
//! - a call succeeds exactly when the model says it should, and a bounty
//!   pays out at most once, to the solver named in valid PASS attestations.
extern crate std;

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::StdRng, Rng, SeedableRng};
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger},
    token::{StellarAssetClient, TokenClient},
    Address, Bytes, BytesN, Env, Vec,
};
use std::vec::Vec as StdVec;

const RUNS: u64 = 48;
const STEPS: usize = 60;
const START: u64 = 1_000_000;
const KEYS: usize = 6;
const FUNDS: i128 = 1_000_000_000;

#[derive(Clone, Copy, PartialEq, Debug)]
enum M {
    Open,
    Paid,
    Refunded,
}

struct ModelBounty {
    funder: usize,
    amount: i128,
    keys: StdVec<usize>, // indices into `keys`
    threshold: u32,
    deadline: u64,
    status: M,
    paid_to: Option<usize>,
    revealed: bool,
    tb: usize, // which testbench was committed
}

struct World<'a> {
    env: Env,
    client: PassGateClient<'a>,
    token: TokenClient<'a>,
    users: StdVec<Address>, // 0..2 funders, 2..4 solvers
    keys: StdVec<SigningKey>,
    tbs: StdVec<Bytes>,
    bal: StdVec<i128>,
    bounties: StdVec<ModelBounty>,
    now: u64,
}

fn world() -> World<'static> {
    // No snapshot files: thousands of random calls would only add noise.
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();
    env.cost_estimate().budget().reset_unlimited();
    env.ledger().with_mut(|l| l.timestamp = START);
    let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
    let users: StdVec<Address> = (0..4).map(|_| Address::generate(&env)).collect();
    let mint = StellarAssetClient::new(&env, &sac.address());
    for u in &users {
        mint.mint(u, &FUNDS);
    }
    let id = env.register(PassGate, ());
    let client = PassGateClient::new(&env, &id);
    let token = TokenClient::new(&env, &sac.address());
    let keys = (0..KEYS)
        .map(|i| SigningKey::from_bytes(&[i as u8 + 40; 32]))
        .collect();
    let tbs = (0..2u8)
        .map(|i| Bytes::from_slice(&env, &[b't', b'b', i]))
        .collect();
    World {
        env,
        client,
        token,
        users,
        keys,
        tbs,
        bal: std::vec![FUNDS; 4],
        bounties: StdVec::new(),
        now: START,
    }
}

impl World<'_> {
    fn sha(&self, tb: usize) -> BytesN<32> {
        self.env.crypto().sha256(&self.tbs[tb]).into()
    }

    fn check(&self) {
        let locked: i128 = self
            .bounties
            .iter()
            .filter(|b| b.status == M::Open)
            .map(|b| b.amount)
            .sum();
        assert_eq!(self.token.balance(&self.client.address), locked, "escrow");
        for (i, u) in self.users.iter().enumerate() {
            assert_eq!(self.token.balance(u), self.bal[i], "balance of user {i}");
        }
        assert_eq!(self.client.bounty_count(), self.bounties.len() as u64);
        for (id, m) in self.bounties.iter().enumerate() {
            let b = self.client.get_bounty(&(id as u64));
            let st = match b.status {
                Status::Open => M::Open,
                Status::Paid => M::Paid,
                Status::Refunded => M::Refunded,
            };
            assert_eq!(st, m.status, "status of bounty {id}");
            assert_eq!(b.tb_revealed, m.revealed);
            assert_eq!(b.solver, m.paid_to.map(|s| self.users[s].clone()));
        }
    }

    fn post(&mut self, rng: &mut StdRng) {
        let funder = rng.gen_range(0..2);
        let amount = rng.gen_range(0..2_000i128); // 0 is invalid
        let n = rng.gen_range(1..=KEYS);
        let mut keys: StdVec<usize> = (0..KEYS).collect();
        for i in (1..keys.len()).rev() {
            keys.swap(i, rng.gen_range(0..=i));
        }
        keys.truncate(n);
        if rng.gen_bool(0.1) {
            keys.push(keys[0]); // duplicate key: invalid
        }
        let threshold = rng.gen_range(0..=n as u32 + 1); // 0 and n+1 are invalid
        let deadline = if rng.gen_bool(0.1) {
            self.now // not in the future: invalid
        } else {
            self.now + rng.gen_range(1..600)
        };
        let tb = rng.gen_range(0..2);
        let mut pks = Vec::new(&self.env);
        for &k in &keys {
            pks.push_back(BytesN::from_array(
                &self.env,
                &self.keys[k].verifying_key().to_bytes(),
            ));
        }
        let ok = amount > 0
            && threshold >= 1
            && threshold as usize <= keys.len()
            && deadline > self.now
            && keys.len() == n;
        let res = self.client.try_post_bounty(
            &self.users[funder],
            &self.token.address,
            &amount,
            &BytesN::from_array(&self.env, &[7; 32]),
            &self.sha(tb),
            &pks,
            &Vec::new(&self.env),
            &threshold,
            &deadline,
        );
        assert_eq!(res.is_ok(), ok, "post_bounty");
        if ok {
            assert_eq!(res.unwrap().unwrap(), self.bounties.len() as u64);
            self.bal[funder] -= amount;
            self.bounties.push(ModelBounty {
                funder,
                amount,
                keys,
                threshold,
                deadline,
                status: M::Open,
                paid_to: None,
                revealed: false,
                tb,
            });
        }
    }

    fn claim(&mut self, rng: &mut StdRng) {
        if self.bounties.is_empty() {
            return;
        }
        let id = rng.gen_range(0..self.bounties.len() + 1); // may not exist
        let solver = rng.gen_range(2..4);
        let rtl = BytesN::from_array(&self.env, &[rng.gen(); 32]);
        let Some(m) = self.bounties.get(id) else {
            let r = self.client.try_claim(
                &(id as u64),
                &self.users[solver],
                &rtl,
                &Vec::new(&self.env),
            );
            assert!(r.is_err(), "claim on missing bounty");
            return;
        };
        let n = m.keys.len();
        let k = rng.gen_range(0..=n);
        let mut idx: StdVec<u32> = (0..n as u32).collect();
        for i in (1..idx.len()).rev() {
            idx.swap(i, rng.gen_range(0..=i));
        }
        idx.truncate(k);
        // Corruptions, each making the claim invalid.
        let corrupt = rng.gen_range(0..8);
        let mut valid = true;
        if corrupt == 0 && !idx.is_empty() {
            idx.push(idx[0]); // duplicate index
            valid = false;
        }
        if corrupt == 1 {
            idx.push(n as u32); // out of range
            valid = false;
        }
        let pass = self.client.attestation_message(
            &(id as u64),
            &self.users[solver],
            &rtl,
            &(VERDICT_PASS as u32),
        );
        let fail = self.client.attestation_message(
            &(id as u64),
            &self.users[solver],
            &rtl,
            &(VERDICT_FAIL as u32),
        );
        let other = self.client.attestation_message(
            &(id as u64),
            &self.users[5 - solver],
            &rtl,
            &(VERDICT_PASS as u32),
        );
        let bad_sig = !idx.is_empty() && (2..=4).contains(&corrupt);
        let victim = if idx.is_empty() {
            0
        } else {
            rng.gen_range(0..idx.len())
        };
        let mut atts = Vec::new(&self.env);
        for (j, &i) in idx.iter().enumerate() {
            let key = if (i as usize) < n {
                m.keys[i as usize]
            } else {
                0
            };
            let msg = if bad_sig && j == victim {
                match corrupt {
                    2 => &fail,  // FAIL verdict
                    3 => &other, // signed for the other solver
                    _ => &pass,
                }
            } else {
                &pass
            };
            let signer = if bad_sig && j == victim && corrupt == 4 {
                &self.keys[(key + 1) % KEYS] // wrong key
            } else {
                &self.keys[key]
            };
            let raw: StdVec<u8> = msg.iter().collect();
            atts.push_back(Attestation {
                index: i,
                signature: BytesN::from_array(&self.env, &signer.sign(&raw).to_bytes()),
                pq_signature: None,
            });
        }
        if bad_sig {
            valid = false;
        }
        let ok = valid
            && m.status == M::Open
            && self.now <= m.deadline
            && idx.len() as u32 >= m.threshold;
        let r = self
            .client
            .try_claim(&(id as u64), &self.users[solver], &rtl, &atts);
        assert_eq!(r.is_ok(), ok, "claim (corrupt={corrupt}, k={k})");
        if ok {
            let m = &mut self.bounties[id];
            m.status = M::Paid;
            m.paid_to = Some(solver);
            self.bal[solver] += m.amount;
        }
    }

    fn refund(&mut self, rng: &mut StdRng) {
        if self.bounties.is_empty() {
            return;
        }
        let id = rng.gen_range(0..self.bounties.len());
        let m = &self.bounties[id];
        let ok = m.status == M::Open && self.now > m.deadline;
        assert_eq!(self.client.try_refund(&(id as u64)).is_ok(), ok, "refund");
        if ok {
            let m = &mut self.bounties[id];
            m.status = M::Refunded;
            self.bal[m.funder] += m.amount;
        }
    }

    fn reveal(&mut self, rng: &mut StdRng) {
        if self.bounties.is_empty() {
            return;
        }
        let id = rng.gen_range(0..self.bounties.len());
        let tb = rng.gen_range(0..2);
        let m = &self.bounties[id];
        let ok = m.status != M::Open && !m.revealed && tb == m.tb;
        let r = self
            .client
            .try_reveal_testbench(&(id as u64), &self.tbs[tb]);
        assert_eq!(r.is_ok(), ok, "reveal");
        if ok {
            self.bounties[id].revealed = true;
        }
    }

    fn tick(&mut self, rng: &mut StdRng) {
        // Often land exactly on a deadline or one second past it: the edges.
        let edges: StdVec<u64> = self
            .bounties
            .iter()
            .flat_map(|b| [b.deadline, b.deadline + 1])
            .filter(|&t| t >= self.now)
            .collect();
        if !edges.is_empty() && rng.gen_bool(0.5) {
            self.now = edges[rng.gen_range(0..edges.len())];
        } else {
            self.now += rng.gen_range(0..200);
        }
        let now = self.now;
        self.env.ledger().with_mut(|l| l.timestamp = now);
    }
}

#[test]
fn random_sequences_keep_funds_consistent() {
    let mut paid = 0;
    let mut refunded = 0;
    for seed in 0..RUNS {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut w = world();
        for _ in 0..STEPS {
            match rng.gen_range(0..10) {
                0..=2 => w.post(&mut rng),
                3..=5 => w.claim(&mut rng),
                6 => w.refund(&mut rng),
                7 => w.reveal(&mut rng),
                _ => w.tick(&mut rng),
            }
            w.check();
        }
        paid += w.bounties.iter().filter(|b| b.status == M::Paid).count();
        refunded += w
            .bounties
            .iter()
            .filter(|b| b.status == M::Refunded)
            .count();
    }
    // Make sure the random walk actually reaches both outcomes.
    assert!(paid > 20, "only {paid} payouts");
    assert!(refunded > 20, "only {refunded} refunds");
    std::println!("payouts {paid}, refunds {refunded}");
}
