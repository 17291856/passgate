// Hidden testbench: top-bit-set bytes, back-to-back frames, a framing error,
// a start-bit glitch and about +/-3% baud mismatch (CLKS_PER_BIT = 32).
`timescale 1ns/1ps
module tb;
    localparam integer CPB = 32;
    reg clk = 0, rst = 1, rx = 1;
    wire [7:0] data;
    wire valid;
    reg [8*32-1:0] nonce;
    integer errors = 0, got = 0, i, k, period;
    reg [7:0] expected [0:15];
    integer n_expected = 0;
    uart_rx #(.CLKS_PER_BIT(CPB)) dut (.clk(clk), .rst(rst), .rx(rx), .data(data), .valid(valid));
    always #5 clk = ~clk;
    always @(posedge clk) if (valid) begin
        if (got >= n_expected || data !== expected[got]) begin
            errors = errors + 1;
            $display("unexpected byte %h (index %0d)", data, got);
        end
        got = got + 1;
    end
    task frame(input [7:0] b, input stop, input integer bitlen);
        begin
            rx = 0; repeat (bitlen) @(negedge clk);
            for (i = 0; i < 8; i = i + 1) begin rx = b[i]; repeat (bitlen) @(negedge clk); end
            rx = stop; repeat (bitlen) @(negedge clk);
            rx = 1;
        end
    endtask
    task good(input [7:0] b, input integer bitlen);
        begin expected[n_expected] = b; n_expected = n_expected + 1; frame(b, 1'b1, bitlen); end
    endtask
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        repeat (3) @(negedge clk); rst = 0; repeat (4) @(negedge clk);
        good(8'hA5, CPB);
        good(8'hFF, CPB);                       // back to back, no idle gap
        good(8'h00, CPB);
        good(8'h80, CPB);
        repeat (2 * CPB) @(negedge clk);
        frame(8'h3C, 1'b0, CPB);                // framing error: must not produce valid
        repeat (3 * CPB) @(negedge clk);
        rx = 0; repeat (3) @(negedge clk); rx = 1;   // short glitch, not a start bit
        repeat (3 * CPB) @(negedge clk);
        good(8'hC3, CPB - 1);                   // sender about 3% fast
        repeat (2 * CPB) @(negedge clk);
        good(8'h7E, CPB + 1);                   // sender about 3% slow
        repeat (2 * CPB) @(negedge clk);
        for (k = 0; k < 6; k = k + 1) good(8'h1F * k + 8'h90, CPB);
        repeat (2 * CPB) @(negedge clk);
        if (got != n_expected) begin
            errors = errors + 1;
            $display("received %0d of %0d bytes", got, n_expected);
        end
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
    initial begin #2000000; $display("PASSGATE_RESULT %0s FAIL timeout", nonce); $finish; end
endmodule
