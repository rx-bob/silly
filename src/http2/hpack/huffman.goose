namespace hpack;

import.huffman_nodes;

fn decode_huffman(input: u8[:], output: u8[..16384]&) -> HpackResult {
    var node_index: i64 = 0;
    var tail: u32 = 0;
    var tail_bits: i64 = 0;
    for byte in input {
        for shift in 8 {
            let bit = (byte >> (7 - shift)) & 1;
            tail = ((tail << 1) | bit) & 0x7f;
            tail_bits += 1;
            let packed = HUFFMAN_NODES[node_index];
            if bit == 0 {
                node_index = packed & 1023;
            } else {
                node_index = (packed >> 10) & 1023;
            }
            if node_index > 512 {
                return HpackResult.HuffmanError;
            }
            let symbol = (HUFFMAN_NODES[node_index] >> 20) & 511;
            if symbol > 0 {
                if symbol == 257 {
                    return HpackResult.HuffmanError;
                }
                if output.len == 16384 {
                    return HpackResult.OutputLimit;
                }
                output.push((symbol - 1) as u8);
                node_index = 0;
                tail = 0;
                tail_bits = 0;
            }
        }
    }
    if tail_bits > 7 || tail != ((1 << tail_bits) - 1) {
        return HpackResult.HuffmanError;
    }
    return HpackResult.Ok;
}
