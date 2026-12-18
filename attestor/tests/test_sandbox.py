import json
from pathlib import Path

import pytest
from passgate_attestor.sandbox import RtlRejected, check_rtl, run_testbench

ROOT = Path(__file__).resolve().parents[2]
BOUNTIES = json.loads((ROOT / "examples" / "bounties.json").read_text())


def _read(rel):
    return (ROOT / rel).read_bytes()


@pytest.mark.parametrize("name", sorted(BOUNTIES))
def test_fixed_passes_hidden(name):
    b = BOUNTIES[name]
    res = run_testbench(_read(b["solutions"]["fixed"]), _read(b["hidden_tb"]))
    assert res.verdict, res.log


@pytest.mark.parametrize("name", sorted(BOUNTIES))
def test_buggy_fails_hidden(name):
    b = BOUNTIES[name]
    res = run_testbench(_read(b["solutions"]["buggy"]), _read(b["hidden_tb"]))
    assert not res.verdict
    assert res.reason == "testbench reported FAIL"


@pytest.mark.parametrize("name", sorted(BOUNTIES))
@pytest.mark.parametrize("which", ["buggy", "fixed"])
def test_public_tb_passes_both(name, which):
    # The public testbench cannot tell the two apart; that is why hidden tests exist.
    b = BOUNTIES[name]
    assert run_testbench(_read(b["solutions"][which]), _read(b["public_tb"])).verdict


FIFO = BOUNTIES["fifo"]


def test_rtl_cannot_print_fake_result():
    evil = b"""
module sync_fifo(input clk, input rst, input wr_en, input [7:0] din, input rd_en,
                 output [7:0] dout, output full, output empty);
  initial $display("PASSGATE_RESULT x PASS");
endmodule
"""
    res = run_testbench(evil, _read(FIFO["hidden_tb"]))
    assert not res.verdict
    assert res.reason.startswith("rejected")


def test_rtl_cannot_read_nonce():
    with pytest.raises(RtlRejected):
        check_rtl("module m; reg [63:0] n; initial if ($value$plusargs(n)) ; endmodule")


@pytest.mark.parametrize(
    "src",
    [
        "module m; initial $system(); endmodule",
        "module m; integer f; initial f = $fopen(0); endmodule",
        "`include x\nmodule m; endmodule",
        "module m; initial $finish; endmodule",
    ],
)
def test_disallowed_constructs(src):
    with pytest.raises(RtlRejected):
        check_rtl(src)


def test_allowed_constructs():
    check_rtl(
        "`timescale 1ns/1ps\n`default_nettype none\n"
        "module m #(parameter N=8)(input wire [N-1:0] a, output wire [$clog2(N):0] b);\n"
        "  // $display in a comment is fine\n"
        "  assign b = $unsigned(a[0]);\nendmodule\n"
    )


def test_comment_cannot_hide_code():
    # A block comment is stripped before scanning, code after it is still checked.
    with pytest.raises(RtlRejected):
        check_rtl("module m; /* x */ initial $display(1); endmodule")


def test_compile_error_fails():
    res = run_testbench(b"module sync_fifo(; endmodule", _read(FIFO["hidden_tb"]))
    assert not res.verdict
    assert res.reason == "compile error"


def test_hang_is_stopped():
    spin = b"""
module sync_fifo(input clk, input rst, input wr_en, input [7:0] din, input rd_en,
                 output reg [7:0] dout, output full, output empty);
  assign full = 0; assign empty = 1;
  always @(posedge clk) forever dout = dout + 1;
endmodule
"""
    res = run_testbench(spin, _read(FIFO["hidden_tb"]), run_timeout=3)
    assert not res.verdict


def test_non_utf8_rejected():
    res = run_testbench(b"\xff\xfe", _read(FIFO["hidden_tb"]))
    assert not res.verdict
