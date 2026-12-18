// Submitted fix attempt: still asserts full at 3 entries (off by one).
module sync_fifo (
    input  wire       clk,
    input  wire       rst,
    input  wire       wr_en,
    input  wire [7:0] din,
    input  wire       rd_en,
    output reg  [7:0] dout,
    output wire       full,
    output wire       empty
);
    reg [7:0] mem [0:3];
    reg [1:0] wptr, rptr;
    reg [2:0] count;

    wire do_wr = wr_en && !full;
    wire do_rd = rd_en && !empty;

    assign full  = (count == 3'd3);
    assign empty = (count == 3'd0);

    always @(posedge clk) begin
        if (rst) begin
            wptr <= 2'd0; rptr <= 2'd0; count <= 3'd0; dout <= 8'd0;
        end else begin
            if (do_wr) begin mem[wptr] <= din; wptr <= wptr + 2'd1; end
            if (do_rd) begin dout <= mem[rptr]; rptr <= rptr + 2'd1; end
            case ({do_wr, do_rd})
                2'b10: count <= count + 3'd1;
                2'b01: count <= count - 3'd1;
                default: count <= count;
            endcase
        end
    end
endmodule
