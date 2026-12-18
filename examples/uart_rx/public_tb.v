// Public testbench: one frame carrying 0x55.
`timescale 1ns/1ps
module tb;
    localparam integer CPB = 16;
    reg clk = 0, rst = 1, rx = 1;
    wire [7:0] data;
    wire valid;
    reg [8*32-1:0] nonce;
    integer errors = 0, got = 0, i;
    reg [7:0] last;
    uart_rx #(.CLKS_PER_BIT(CPB)) dut (.clk(clk), .rst(rst), .rx(rx), .data(data), .valid(valid));
    always #5 clk = ~clk;
    always @(posedge clk) if (valid) begin got = got + 1; last = data; end
    task send(input [7:0] b);
        begin
            rx = 0; repeat (CPB) @(negedge clk);
            for (i = 0; i < 8; i = i + 1) begin rx = b[i]; repeat (CPB) @(negedge clk); end
            rx = 1; repeat (CPB) @(negedge clk);
        end
    endtask
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        repeat (3) @(negedge clk); rst = 0; repeat (4) @(negedge clk);
        send(8'h55);
        repeat (CPB) @(negedge clk);
        if (got != 1 || last !== 8'h55) errors = errors + 1;
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
endmodule
