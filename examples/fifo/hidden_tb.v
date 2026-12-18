// Hidden testbench: fill to capacity, overflow, ordering, simultaneous read/write.
`timescale 1ns/1ps
module tb;
    reg clk = 0, rst = 1, wr_en = 0, rd_en = 0;
    reg [7:0] din = 0;
    wire [7:0] dout;
    wire full, empty;
    reg [8*32-1:0] nonce;
    integer errors = 0, i;
    sync_fifo dut (.clk(clk), .rst(rst), .wr_en(wr_en), .din(din), .rd_en(rd_en),
                   .dout(dout), .full(full), .empty(empty));
    always #5 clk = ~clk;
    task check(input cond, input [8*24-1:0] what);
        begin
            if (!cond) begin errors = errors + 1; $display("check failed: %0s", what); end
        end
    endtask
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        @(negedge clk); rst = 0;
        check(empty && !full, "empty after reset");
        for (i = 0; i < 4; i = i + 1) begin
            check(!full, "not full before 4");
            wr_en = 1; din = 8'h10 + i; @(negedge clk);
        end
        wr_en = 0;
        check(full, "full at 4");
        wr_en = 1; din = 8'hee; @(negedge clk); wr_en = 0;   // overflow is ignored
        for (i = 0; i < 4; i = i + 1) begin
            rd_en = 1; @(negedge clk);
            check(dout === 8'h10 + i, "fifo order");
        end
        rd_en = 0;
        check(empty, "empty after 4 reads");
        rd_en = 1; @(negedge clk); rd_en = 0;                  // underflow is ignored
        check(dout === 8'h13, "underflow keeps dout");
        wr_en = 1; din = 8'h01; @(negedge clk);
        wr_en = 1; din = 8'h02; @(negedge clk);
        wr_en = 1; rd_en = 1; din = 8'h03; @(negedge clk);     // count stays at 2
        wr_en = 0; rd_en = 0;
        check(dout === 8'h01, "read during write");
        check(!empty && !full, "count 2");
        rd_en = 1; @(negedge clk); check(dout === 8'h02, "second");
        @(negedge clk); check(dout === 8'h03, "third");
        rd_en = 0;
        check(empty, "drained");
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
    initial begin #100000; $display("PASSGATE_RESULT %0s FAIL timeout", nonce); $finish; end
endmodule
