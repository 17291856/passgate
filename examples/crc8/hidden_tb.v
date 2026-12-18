// Hidden testbench: standard check value plus 200 pseudo-random bytes against
// a bit-serial reference model written independently of the DUT.
`timescale 1ns/1ps
module tb;
    reg clk = 0, rst = 1, valid = 0;
    reg [7:0] data = 0;
    wire [7:0] crc;
    reg [8*32-1:0] nonce;
    reg [7:0] model;
    reg [8*9-1:0] check_str;
    integer errors = 0, i, b;
    reg [31:0] lfsr = 32'h1234_5678;
    crc8 dut (.clk(clk), .rst(rst), .valid(valid), .data(data), .crc(crc));
    always #5 clk = ~clk;
    task model_byte(input [7:0] d);
        reg fb;
        begin
            for (b = 7; b >= 0; b = b - 1) begin
                fb = model[7] ^ d[b];
                model = {model[6:0], 1'b0};
                if (fb) model = model ^ 8'h07;
            end
        end
    endtask
    task send(input [7:0] d);
        begin
            valid = 1; data = d; @(negedge clk); valid = 0;
            model_byte(d);
            if (crc !== model) begin
                errors = errors + 1;
                if (errors < 5) $display("mismatch: data=%h crc=%h model=%h", d, crc, model);
            end
        end
    endtask
    initial begin
        if (!$value$plusargs("nonce=%s", nonce)) nonce = "local";
        model = 8'h00;
        @(negedge clk); rst = 0;
        check_str = "123456789";
        for (i = 8; i >= 0; i = i - 1) send(check_str[i*8 +: 8]);
        if (crc !== 8'hF4) begin errors = errors + 1; $display("check value %h != f4", crc); end
        rst = 1; @(negedge clk); rst = 0; model = 8'h00;
        for (i = 0; i < 200; i = i + 1) begin
            lfsr = {lfsr[30:0], lfsr[31] ^ lfsr[21] ^ lfsr[1] ^ lfsr[0]};
            send(lfsr[7:0]);
            if (lfsr[9]) @(negedge clk);              // idle cycles must hold the CRC
        end
        if (errors == 0) $display("PASSGATE_RESULT %0s PASS", nonce);
        else $display("PASSGATE_RESULT %0s FAIL errors=%0d", nonce, errors);
        $finish;
    end
    initial begin #1000000; $display("PASSGATE_RESULT %0s FAIL timeout", nonce); $finish; end
endmodule
