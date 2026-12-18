# Bounty: synchronous FIFO, 4 entries x 8 bits

Module `sync_fifo` (`sync_fifo.v`), single clock, synchronous active-high reset.

| Port | Dir | Width | Meaning |
|---|---|---|---|
| clk | in | 1 | clock |
| rst | in | 1 | synchronous reset, empties the FIFO |
| wr_en | in | 1 | write `din` on the rising edge if not full |
| din | in | 8 | write data |
| rd_en | in | 1 | pop the oldest entry into `dout` on the rising edge if not empty |
| dout | out | 8 | registered read data |
| full | out | 1 | high when 4 entries are stored |
| empty | out | 1 | high when 0 entries are stored |

Simultaneous read and write on a non-empty, non-full FIFO keeps the count unchanged.
The reported issue: `full` goes high one entry early, so the FIFO only ever holds 3 words.
