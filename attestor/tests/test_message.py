from pathlib import Path

import pytest
from passgate_attestor.message import build_message

CONTRACT = "CAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB6N4O"
SOLVER = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI"


def test_matches_contract_vector():
    # The same hex string is asserted by `message_layout_vector` in the Rust tests.
    vector = (Path(__file__).parent / "message_vector.hex").read_text().strip()
    msg = build_message(CONTRACT, 42, SOLVER, b"\x11" * 32, 1, b"\x22" * 32)
    assert msg.hex() == vector


def test_layout():
    msg = build_message(CONTRACT, 1, SOLVER, b"\x00" * 32, 0, b"\x00" * 32)
    assert msg.startswith(b"PASSGATE/v1")
    assert len(msg) == 11 + 40 + 8 + 44 + 32 + 1 + 32


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rtl_hash": b"\x00" * 31},
        {"tb_commit": b"\x00" * 33},
        {"verdict": 2},
    ],
)
def test_rejects_bad_input(kwargs):
    args = {"rtl_hash": b"\x00" * 32, "verdict": 1, "tb_commit": b"\x00" * 32}
    args.update(kwargs)
    with pytest.raises(ValueError):
        build_message(CONTRACT, 0, SOLVER, args["rtl_hash"], args["verdict"], args["tb_commit"])
