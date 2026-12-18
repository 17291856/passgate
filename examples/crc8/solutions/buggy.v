// Submitted fix attempt: polynomial taps are wrong (uses 0x05, misses the x^1 term).
module crc8 (
    input  wire       clk,
    input  wire       rst,
    input  wire       valid,
    input  wire [7:0] data,
    output reg  [7:0] crc
);
    localparam [7:0] POLY = 8'h05;
    function [7:0] next_crc(input [7:0] c, input [7:0] d);
        integer i;
        reg [7:0] r;
        begin
            r = c ^ d;
            for (i = 0; i < 8; i = i + 1)
                r = r[7] ? ((r << 1) ^ POLY) : (r << 1);
            next_crc = r;
        end
    endfunction
    always @(posedge clk) begin
        if (rst) crc <= 8'h00;
        else if (valid) crc <= next_crc(crc, data);
    end
endmodule
