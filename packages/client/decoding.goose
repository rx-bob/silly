namespace silly_client;

import silly from "../..";

fn response_name_equal(left: u8[:], right: u8[:]) -> bool {
    return silly::header_name_equal(left, right);
}

fn decoded_response_field(name: u8[:], decoded: bool, bodyless: bool, transfer_coded: bool = false) -> bool {
    if response_name_equal(name, "Transfer-Encoding") || response_name_equal(name, "Trailer") {
        return false;
    }
    if bodyless {
        return true;
    }
    if response_name_equal(name, "Content-Length") {
        return !decoded && !transfer_coded;
    }
    return !decoded || !response_name_equal(name, "Content-Encoding");
}
