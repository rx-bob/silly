namespace silly;

struct BodyOptions {
    content_type: const u8[:] = "",
    charset: const u8[:] = "",
    content_disposition: const u8[:] = "",
}

struct Attachment {
    filename: const u8[:],
    content_type: const u8[:] = "application/octet-stream",
    charset: const u8[:] = "",
}
