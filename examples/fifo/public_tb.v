// Public testbench: one write, one read. Solvers can run this themselves.
`timescale 1ns/1ps
module tb;
    reg clk = 0, rst = 1, wr_en = 0, rd_en = 0;
    reg [7:0] din = 0;
    wire [7:0] dout;
    wire full, empty;
    reg [8*32-1:0] nonce;
    integer errors = 0;
    sync_fifo dut (.clk(clk), .rst(rst), .wr_en(wr_en), .din(din), .rd_en(rd_en),
                   .dout(dout), .full(full), .empty(empty));
    always #5 clk = ~clk;
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        @(negedge clk); rst = 0;
        if (!empty) errors = errors + 1;
        wr_en = 1; din = 8'h5a; @(negedge clk); wr_en = 0;
        if (empty) errors = errors + 1;
        rd_en = 1; @(negedge clk); rd_en = 0;
        if (dout !== 8'h5a) errors = errors + 1;
        if (!empty) errors = errors + 1;
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
endmodule
