// Public testbench: reset value and an all-zero byte.
`timescale 1ns/1ps
module tb;
    reg clk = 0, rst = 1, valid = 0;
    reg [7:0] data = 0;
    wire [7:0] crc;
    reg [8*32-1:0] nonce;
    integer errors = 0;
    crc8 dut (.clk(clk), .rst(rst), .valid(valid), .data(data), .crc(crc));
    always #5 clk = ~clk;
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        @(negedge clk); rst = 0;
        if (crc !== 8'h00) errors = errors + 1;
        valid = 1; data = 8'h00; @(negedge clk); valid = 0;
        if (crc !== 8'h00) errors = errors + 1;
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
endmodule
