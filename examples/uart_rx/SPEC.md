# Bounty: UART receiver, 8N1

Module `uart_rx`, parameter `CLKS_PER_BIT` (default 16), synchronous active-high reset.
Idle line is high. Frame: start bit (0), 8 data bits LSB first, stop bit (1).
Sample each bit in the middle of its bit period.

| Port | Dir | Width | Meaning |
|---|---|---|---|
| clk | in | 1 | clock |
| rst | in | 1 | synchronous reset |
| rx | in | 1 | serial input |
| data | out | 8 | last received byte |
| valid | out | 1 | one-cycle pulse when a frame with a good stop bit is received |

The reported issue: received bytes are wrong whenever the top bit is set.
