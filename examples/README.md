# Example bounties

Three small RTL bug-fix bounties. Each has a spec, a public testbench the solver
can run, a hidden testbench the funder commits to on-chain, and two candidate
solutions: one that passes the public testbench but is still wrong (`buggy.v`),
and a correct one (`fixed.v`).

| Bounty | Bug in `buggy.v` | Public TB | Hidden TB |
|---|---|---|---|
| `fifo` | `full` at 3 entries instead of 4 | buggy passes | buggy fails |
| `crc8` | polynomial 0x05 instead of 0x07 | buggy passes | buggy fails (check value "123456789" = 0xF4) |
| `uart_rx` | top data bit masked to 0 | buggy passes | buggy fails |

That gap is the point: a public test alone would have paid for the buggy design.

In this repository the hidden testbenches are checked in so the demo is
reproducible. In real use the funder keeps the hidden testbench private, shares
it only with the attestors, and publishes it with `reveal_testbench` after the
bounty closes.

Run one by hand:

```bash
iverilog -g2012 -o /tmp/sim.vvp examples/fifo/hidden_tb.v examples/fifo/solutions/fixed.v
vvp -n /tmp/sim.vvp +nonce=demo
```
