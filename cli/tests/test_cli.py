import json
import os

import pytest
from passgate_cli import verify
from passgate_cli.chain import explain, is_contract_id
from passgate_cli.client import Bounty
from stellar_sdk import Keypair, scval
from stellar_sdk import xdr as stellar_xdr

CID = "CDMLFMKMMD7MWZP3FKUBZPVHTUEDLSX4BYGYKH4GCESXYHS3IHQ4EIG4"


def test_explain_contract_errors():
    assert explain("HostError: Error(Contract, #10)\nmore").endswith("= ThresholdNotMet")
    assert explain("HostError: Error(Contract, #4)").endswith("= DeadlineNotReached")
    assert explain("HostError: Error(Crypto, InvalidInput)").endswith("= signature does not verify")
    assert explain("something else") == "something else"


def test_is_contract_id():
    assert is_contract_id(CID)
    assert not is_contract_id(Keypair.random().public_key)


def _bounty_scval(solver: str | None) -> stellar_xdr.SCVal:
    funder = Keypair.random().public_key
    return scval.to_map(
        {
            scval.to_symbol("amount"): scval.to_int128(500_000_000),
            scval.to_symbol("attestors"): scval.to_vec([scval.to_bytes(b"\x01" * 32)]),
            scval.to_symbol("deadline"): scval.to_uint64(1_800_000_000),
            scval.to_symbol("funder"): scval.to_address(funder),
            scval.to_symbol("rtl_hash"): scval.to_bytes(b"\x02" * 32)
            if solver
            else scval.to_void(),
            scval.to_symbol("solver"): scval.to_address(solver) if solver else scval.to_void(),
            scval.to_symbol("spec_hash"): scval.to_bytes(b"\x03" * 32),
            scval.to_symbol("status"): scval.to_uint32(1 if solver else 0),
            scval.to_symbol("tb_commit"): scval.to_bytes(b"\x04" * 32),
            scval.to_symbol("tb_revealed"): scval.to_bool(False),
            scval.to_symbol("threshold"): scval.to_uint32(1),
            scval.to_symbol("token"): scval.to_address(CID),
        }
    )


def test_bounty_decode_open_and_paid():
    b = Bounty.from_native(0, scval.to_native(_bounty_scval(None)))
    assert b.status == "Open" and b.solver is None and b.rtl_hash is None
    assert b.amount == 500_000_000 and b.token == CID and b.attestors == ["01" * 32]
    solver = Keypair.random().public_key
    b = Bounty.from_native(1, scval.to_native(_bounty_scval(solver)))
    assert b.status == "Paid" and b.solver == solver and b.rtl_hash == "02" * 32


def test_shipped_testnet_record_is_placeholder_or_complete():
    path = verify.ROOT / "deployments" / "testnet.json"
    dep = json.loads(path.read_text())
    if "[[FILL" in json.dumps(dep):
        assert verify.run("testnet") is False  # refuses before touching the network
    else:
        assert is_contract_id(dep["contract_id"])
        assert (verify.ROOT / dep["run_file"]).exists()


@pytest.mark.skipif(
    os.environ.get("PASSGATE_E2E") != "local",
    reason="needs a local quickstart chain (set PASSGATE_E2E=local)",
)
def test_end_to_end_local():
    from passgate_cli import demo

    record = demo.run("local", None)
    assert record["final_status"] == {
        "fifo": "Paid",
        "crc8": "Paid",
        "uart_rx": "Paid",
        "refund-demo": "Refunded",
    }
