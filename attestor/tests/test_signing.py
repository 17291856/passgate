import json
from pathlib import Path

import pytest
from passgate_attestor import pq
from passgate_attestor.__main__ import main
from passgate_attestor.message import sha256
from passgate_attestor.pq import PqKey
from passgate_attestor.signing import Attestation, attest
from stellar_sdk import Keypair

ROOT = Path(__file__).resolve().parents[2]
B = json.loads((ROOT / "examples" / "bounties.json").read_text())["fifo"]
CONTRACT = "CAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6N4O"
SOLVER = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI"


def _att(which, kp=None):
    kp = kp or Keypair.random()
    rtl = (ROOT / B["solutions"][which]).read_bytes()
    tb = (ROOT / B["hidden_tb"]).read_bytes()
    return kp, attest(kp, CONTRACT, 3, SOLVER, rtl, tb)


def test_fixed_gets_signed_pass():
    kp, a = _att("fixed")
    assert a.verdict == "PASS"
    assert a.verify()
    assert a.attestor_pubkey == kp.raw_public_key().hex()


def test_buggy_gets_signed_fail():
    _, a = _att("buggy")
    assert a.verdict == "FAIL"
    assert a.verify()


def test_flipping_verdict_breaks_signature():
    _, a = _att("buggy")
    a.verdict = "PASS"
    assert not a.verify()


def test_json_roundtrip():
    _, a = _att("fixed")
    assert Attestation.from_json(a.to_json()) == a


def test_refuses_wrong_commitment():
    kp = Keypair.random()
    rtl = (ROOT / B["solutions"]["fixed"]).read_bytes()
    tb = (ROOT / B["hidden_tb"]).read_bytes()
    with pytest.raises(ValueError):
        attest(kp, CONTRACT, 0, SOLVER, rtl, tb, tb_commit=sha256(b"other"))


def test_refuses_contract_as_solver():
    kp = Keypair.random()
    rtl = (ROOT / B["solutions"]["fixed"]).read_bytes()
    tb = (ROOT / B["hidden_tb"]).read_bytes()
    with pytest.raises(ValueError, match="contract itself"):
        attest(kp, CONTRACT, 0, CONTRACT, rtl, tb)


def test_cli_attest_and_reverify(tmp_path, monkeypatch, capsys):
    kp = Keypair.random()
    monkeypatch.setenv("PASSGATE_ATTESTOR_SECRET", kp.secret)
    out = tmp_path / "att.json"
    rtl = str(ROOT / B["solutions"]["fixed"])
    tb = str(ROOT / B["hidden_tb"])
    args = ["attest", "--contract", CONTRACT, "--bounty", "0", "--solver", SOLVER]
    assert main(args + ["--rtl", rtl, "--tb", tb, "--out", str(out)]) == 0
    assert kp.secret not in capsys.readouterr().out
    assert main(["verify", str(out)]) == 0
    assert main(["reverify", str(out), "--rtl", rtl, "--tb", tb]) == 0
    # Re-verifying against the buggy design must report a mismatch.
    buggy = str(ROOT / B["solutions"]["buggy"])
    assert main(["reverify", str(out), "--rtl", buggy, "--tb", tb]) == 1


# --- hybrid (ed25519 + ML-DSA-44) ------------------------------------------

SEED = bytes([100]) * 32
# sha256 of the ML-DSA-44 public key for SEED. The contract tests check the
# Rust `ml-dsa` crate against the same value (pq_keygen_matches_python_cryptography).
PQ_PK_SHA256 = "59ccd03f205c8e651d490f769101a9317bfe5b989078efecefbe4943d957d6c7"


def _hybrid(which="fixed"):
    kp = Keypair.random()
    rtl = (ROOT / B["solutions"][which]).read_bytes()
    tb = (ROOT / B["hidden_tb"]).read_bytes()
    return attest(kp, CONTRACT, 3, SOLVER, rtl, tb, pq_key=PqKey.from_seed(SEED))


def test_pq_key_from_seed_is_stable():
    pk = PqKey.from_seed(SEED).public_key()
    assert len(pk) == pq.PUBLIC_KEY_BYTES
    assert sha256(pk).hex() == PQ_PK_SHA256


def test_hybrid_attestation_has_both_signatures():
    a = _hybrid()
    assert a.verdict == "PASS"
    assert len(bytes.fromhex(a.pq_signature)) == pq.SIGNATURE_BYTES
    assert a.verify()
    assert Attestation.from_json(a.to_json()) == a


def test_hybrid_flipped_verdict_breaks_both():
    a = _hybrid("buggy")
    assert a.verify()
    a.verdict = "PASS"
    assert not a.verify()


def test_hybrid_bad_pq_signature_rejected():
    a = _hybrid()
    sig = bytearray(bytes.fromhex(a.pq_signature))
    sig[100] ^= 1
    a.pq_signature = sig.hex()
    assert not a.verify()


def test_hybrid_missing_half_rejected():
    a = _hybrid()
    a.pq_signature = ""
    assert not a.verify()


def test_old_json_without_pq_fields_still_loads():
    _, a = _att("fixed")
    d = json.loads(a.to_json())
    del d["pq_pubkey"], d["pq_signature"]
    b = Attestation(**d)
    assert b.verify()


def test_cli_hybrid_attest(tmp_path, monkeypatch, capsys):
    kp = Keypair.random()
    monkeypatch.setenv("PASSGATE_ATTESTOR_SECRET", kp.secret)
    monkeypatch.setenv("PASSGATE_ATTESTOR_PQ_SEED", SEED.hex())
    assert main(["pq-pubkey"]) == 0
    printed = capsys.readouterr().out.strip()
    assert sha256(bytes.fromhex(printed)).hex() == PQ_PK_SHA256
    out = tmp_path / "att.json"
    rtl = str(ROOT / B["solutions"]["fixed"])
    tb = str(ROOT / B["hidden_tb"])
    args = ["attest", "--contract", CONTRACT, "--bounty", "0", "--solver", SOLVER]
    assert main(args + ["--rtl", rtl, "--tb", tb, "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert SEED.hex() not in text and kp.secret not in text
    assert json.loads(out.read_text())["pq_pubkey"] == printed
    assert main(["verify", str(out)]) == 0


def test_cli_pubkey_and_claim_args(tmp_path, monkeypatch, capsys):
    keys = [Keypair.random() for _ in range(3)]
    rtl = str(ROOT / B["solutions"]["fixed"])
    tb = str(ROOT / B["hidden_tb"])
    files = []
    for i in (2, 0):  # out of order on purpose
        monkeypatch.setenv("PASSGATE_ATTESTOR_SECRET", keys[i].secret)
        capsys.readouterr()
        assert main(["pubkey"]) == 0
        assert capsys.readouterr().out.strip() == keys[i].raw_public_key().hex()
        out = tmp_path / f"a{i}.json"
        args = ["attest", "--contract", CONTRACT, "--bounty", "0", "--solver", SOLVER]
        assert main(args + ["--rtl", rtl, "--tb", tb, "--out", str(out)]) == 0
        files.append(str(out))
    capsys.readouterr()
    order = ",".join(k.raw_public_key().hex() for k in keys)
    assert main(["claim-args", "--attestors", order, *files]) == 0
    got = json.loads(capsys.readouterr().out)
    assert [a["index"] for a in got] == [0, 2]
    assert all(a["pq_signature"] is None and len(a["signature"]) == 128 for a in got)
    # A FAIL attestation is refused.
    bad = tmp_path / "fail.json"
    monkeypatch.setenv("PASSGATE_ATTESTOR_SECRET", keys[1].secret)
    buggy = str(ROOT / B["solutions"]["buggy"])
    args = ["attest", "--contract", CONTRACT, "--bounty", "0", "--solver", SOLVER]
    assert main(args + ["--rtl", buggy, "--tb", tb, "--out", str(bad)]) == 0
    assert main(["claim-args", "--attestors", order, str(bad)]) == 1
