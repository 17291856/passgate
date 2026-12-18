# Bounty: byte-wise CRC-8 (SMBus) engine

Module `crc8`, single clock, synchronous active-high reset.
CRC-8 with polynomial x^8 + x^2 + x + 1 (0x07), init 0x00, MSB first, no reflection,
no final XOR (the "CRC-8/SMBUS" parameters; check value for ASCII "123456789" is 0xF4).

| Port | Dir | Width | Meaning |
|---|---|---|---|
| clk | in | 1 | clock |
| rst | in | 1 | synchronous reset, crc <= 0 |
| valid | in | 1 | fold `data` into the CRC on this rising edge |
| data | in | 8 | input byte |
| crc | out | 8 | current CRC register |

The reported issue: the CRC does not match other implementations for most inputs.
