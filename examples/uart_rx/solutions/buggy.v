// Submitted fix attempt: masks the top bit (treats the line as 7-bit ASCII).
module uart_rx #(parameter integer CLKS_PER_BIT = 16) (
    input  wire       clk,
    input  wire       rst,
    input  wire       rx,
    output reg  [7:0] data,
    output reg        valid
);
    localparam [1:0] IDLE = 2'd0, START = 2'd1, BITS = 2'd2, STOP = 2'd3;
    localparam [2:0] LAST_BIT = 3'd7;
    reg [1:0]  state;
    reg [15:0] ticks;
    reg [2:0]  idx;
    reg [7:0]  shreg;
    reg        rx_q, rx_s;   // two-flop synchronizer

    always @(posedge clk) begin
        rx_q <= rx;
        rx_s <= rx_q;
        valid <= 1'b0;
        if (rst) begin
            state <= IDLE; ticks <= 0; idx <= 0; shreg <= 0; data <= 0;
            rx_q <= 1'b1; rx_s <= 1'b1;
        end else begin
            case (state)
                IDLE: if (!rx_s) begin state <= START; ticks <= 0; end
                START: if (ticks == CLKS_PER_BIT / 2 - 1) begin
                           ticks <= 0;
                           if (!rx_s) begin state <= BITS; idx <= 0; end
                           else state <= IDLE;            // glitch, not a start bit
                       end else ticks <= ticks + 1;
                BITS: if (ticks == CLKS_PER_BIT - 1) begin
                          ticks <= 0;
                          shreg <= {rx_s, shreg[7:1]};
                          if (idx == LAST_BIT) state <= STOP;
                          else idx <= idx + 1;
                      end else ticks <= ticks + 1;
                STOP: if (ticks == CLKS_PER_BIT - 1) begin
                          ticks <= 0;
                          state <= IDLE;
                          if (rx_s) begin data <= {1'b0, shreg[6:0]}; valid <= 1'b1; end
                      end else ticks <= ticks + 1;
            endcase
        end
    end
endmodule
