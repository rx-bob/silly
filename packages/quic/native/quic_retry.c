#include "quic_internal.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <string.h>

int silly_quic_decode_addr(QuicConstBytes addr, QuicSockAddr *out) {
    if (!addr.data || addr.len < QUIC_ADDR_BUF_SIZE || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    uint8_t fam = addr.data[0];
    uint16_t port = (uint16_t)(((uint16_t)addr.data[1] << 8) | addr.data[2]);
    if (fam == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&out->ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, addr.data + 4, 4);
        out->len = sizeof(struct sockaddr_in);
        return 0;
    }
    if (fam == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&out->ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, addr.data + 4, 16);
        out->len = sizeof(struct sockaddr_in6);
        return 0;
    }
    return -1;
}

static int to_ngtcp2_cid(QuicConstBytes in, ngtcp2_cid *out) {
    if (in.len < 0 || in.len > NGTCP2_MAX_CIDLEN) {
        return -1;
    }
    if (in.len > 0 && !in.data) {
        return -1;
    }
    ngtcp2_cid_init(out, in.data, (size_t)in.len);
    return 0;
}

int64_t silly_quic_now_ns(void) {
    return (int64_t)silly_quic_timestamp();
}

int64_t silly_quic_rand_bytes(QuicBytes out) {
    if (!out.data || out.len <= 0 || out.len > 0x7fffffff) {
        return QUIC_ERR_INVAL;
    }
    if (RAND_bytes(out.data, (int)out.len) != 1) {
        return QUIC_ERR_SYS;
    }
    return QUIC_OK;
}

int64_t silly_quic_decode_initial_hd(QuicConstBytes pkt, QuicI64Slice out_meta,
                                     QuicBytes out_dcid, QuicBytes out_scid,
                                     QuicBytes out_token) {
    if (!pkt.data || pkt.len <= 0 || !out_meta.data || out_meta.len < 5) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_pkt_hd hd;
    ngtcp2_ssize n = ngtcp2_pkt_decode_hd_long(&hd, pkt.data, (size_t)pkt.len);
    if (n < 0 || hd.type != NGTCP2_PKT_INITIAL) {
        return QUIC_ERR_INVAL;
    }
    if (ngtcp2_accept(&hd, pkt.data, (size_t)pkt.len) != 0) {
        return QUIC_ERR_INVAL;
    }
    if ((int64_t)hd.dcid.datalen > out_dcid.len ||
        (int64_t)hd.scid.datalen > out_scid.len ||
        (int64_t)hd.tokenlen > out_token.len) {
        return QUIC_ERR_INVAL;
    }
    if (hd.dcid.datalen > 0 && out_dcid.data) {
        memcpy(out_dcid.data, hd.dcid.data, hd.dcid.datalen);
    }
    if (hd.scid.datalen > 0 && out_scid.data) {
        memcpy(out_scid.data, hd.scid.data, hd.scid.datalen);
    }
    if (hd.tokenlen > 0 && hd.token && out_token.data) {
        memcpy(out_token.data, hd.token, hd.tokenlen);
    }
    out_meta.data[0] = (int64_t)hd.version;
    out_meta.data[1] = pkt.len;
    out_meta.data[2] = (int64_t)hd.dcid.datalen;
    out_meta.data[3] = (int64_t)hd.scid.datalen;
    out_meta.data[4] = (int64_t)hd.tokenlen;
    return QUIC_OK;
}

int64_t silly_quic_generate_retry_token(QuicConstBytes secret,
                                        QuicConstBytes peer,
                                        QuicConstBytes retry_scid,
                                        QuicConstBytes odcid,
                                        QuicI64Slice meta_i64,
                                        QuicBytes out_token) {
    if (!secret.data || secret.len <= 0 || !meta_i64.data ||
        meta_i64.len < 2 || !out_token.data ||
        out_token.len < (int64_t)NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    ngtcp2_cid r_scid;
    ngtcp2_cid o_cid;
    if (silly_quic_decode_addr(peer, &peer_sa) != 0 ||
        to_ngtcp2_cid(retry_scid, &r_scid) != 0 ||
        to_ngtcp2_cid(odcid, &o_cid) != 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_ssize n = ngtcp2_crypto_generate_retry_token2(
        out_token.data, secret.data, (size_t)secret.len,
        (uint32_t)meta_i64.data[0], (const ngtcp2_sockaddr *)&peer_sa.ss,
        (ngtcp2_socklen)peer_sa.len, &r_scid, &o_cid,
        (ngtcp2_tstamp)meta_i64.data[1]);
    if (n < 0) {
        return QUIC_ERR_SYS;
    }
    return (int64_t)n;
}

int64_t silly_quic_verify_retry_token(QuicConstBytes secret,
                                      QuicConstBytes peer, QuicConstBytes dcid,
                                      QuicConstBytes token,
                                      QuicI64Slice meta_i64,
                                      QuicBytes out_odcid) {
    if (!secret.data || secret.len <= 0 || !token.data || token.len <= 0 ||
        !meta_i64.data || meta_i64.len < 3 || !out_odcid.data ||
        out_odcid.len < NGTCP2_MAX_CIDLEN) {
        return QUIC_ERR_INVAL;
    }
    QuicSockAddr peer_sa;
    ngtcp2_cid d_cid;
    ngtcp2_cid o_cid;
    if (silly_quic_decode_addr(peer, &peer_sa) != 0 ||
        to_ngtcp2_cid(dcid, &d_cid) != 0) {
        return QUIC_ERR_INVAL;
    }
    int rv = ngtcp2_crypto_verify_retry_token2(
        &o_cid, token.data, (size_t)token.len, secret.data, (size_t)secret.len,
        (uint32_t)meta_i64.data[0], (const ngtcp2_sockaddr *)&peer_sa.ss,
        (ngtcp2_socklen)peer_sa.len, &d_cid, (ngtcp2_duration)meta_i64.data[1],
        (ngtcp2_tstamp)meta_i64.data[2]);
    if (rv != 0) {
        return (int64_t)rv;
    }
    memset(out_odcid.data, 0, (size_t)out_odcid.len);
    if (o_cid.datalen > 0) {
        memcpy(out_odcid.data, o_cid.data, o_cid.datalen);
    }
    return (int64_t)o_cid.datalen;
}

int64_t silly_quic_write_retry(int64_t version, QuicConstBytes dcid,
                               QuicConstBytes scid, QuicConstBytes odcid,
                               QuicConstBytes token, QuicBytes out_pkt) {
    if (!token.data || token.len <= 0 || !out_pkt.data || out_pkt.len <= 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_cid d_cid;
    ngtcp2_cid s_cid;
    ngtcp2_cid o_cid;
    if (to_ngtcp2_cid(dcid, &d_cid) != 0 ||
        to_ngtcp2_cid(scid, &s_cid) != 0 ||
        to_ngtcp2_cid(odcid, &o_cid) != 0) {
        return QUIC_ERR_INVAL;
    }
    ngtcp2_ssize n = ngtcp2_crypto_write_retry(
        out_pkt.data, (size_t)out_pkt.len, (uint32_t)version, &d_cid, &s_cid,
        &o_cid, token.data, (size_t)token.len);
    if (n < 0) {
        return QUIC_ERR_SYS;
    }
    return (int64_t)n;
}
