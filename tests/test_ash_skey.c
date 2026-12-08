#include "ash_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#else
#include <arpa/inet.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static int g_checks = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        ++g_checks;                                                               \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            return 1;                                                             \
        }                                                                         \
    } while (0)

static ash_sock_t open_udp(void) {
    ash_sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
#ifdef _WIN32
    DWORD tv = 1500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 1, 500000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(s, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    return s;
}

static struct sockaddr_in loop_sa(uint16_t port) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    return sa;
}

static int test_crypto_wire(void) {
    _Static_assert((unsigned)ASH_RDV1_BAD_KEY == 0x25u, "ASH_RDV1_BAD_KEY == 0x25u");
    _Static_assert((unsigned)ASH_RDV1_BAD_KEY == 37u, "ASH_RDV1_BAD_KEY == 37u");
    _Static_assert((unsigned)ASH_MAX_FRAME_PAYLOAD == 2048u, "ASH_MAX_FRAME_PAYLOAD == 2048u");

    uint8_t seed[32], pub[32], sec[64];
    CHECK(ash_skey_generate_seed(seed, pub));
    ash_ed25519_keypair(seed, pub, sec);

    char b64[ASH_SKEY_B64_MAX];
    ash_skey_encode_pub(pub, b64);
    CHECK(strlen(b64) == 43u);
    for (size_t i = 0u; i < 43u; ++i) {
        char c = b64[i];
        bool alnum = ((c >= 'A') && (c <= 'Z')) ||
                     ((c >= 'a') && (c <= 'z')) ||
                     ((c >= '0') && (c <= '9'));
        CHECK(alnum);
    }

    uint8_t parsed_pub[32];
    CHECK(ash_skey_parse_pub(b64, parsed_pub));
    CHECK(memcmp(parsed_pub, pub, 32u) == 0);

    char b64_pad[ASH_SKEY_B64_MAX];
    CHECK(ash_base64_encode(pub, 32u, true, b64_pad, sizeof(b64_pad)) == 44u);
    CHECK(b64_pad[43] == '=');
    CHECK(ash_skey_parse_pub(b64_pad, parsed_pub));
    CHECK(memcmp(parsed_pub, pub, 32u) == 0);

    CHECK(!ash_skey_parse_pub("short", parsed_pub));
    CHECK(!ash_skey_parse_pub("", parsed_pub));

    /* Test 0xE1 + 0xE2 + 0xE3 on REG and verify tag */
    const uint8_t nonce[ASH_SKEY_NONCE_LEN] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u };
    const uint8_t own_nonce[ASH_OWN_NONCE_LEN] = { 9u, 8u, 7u, 6u, 5u, 4u, 3u, 2u };
    ash_rdv1_msg_t reg;
    memset(&reg, 0, sizeof(reg));
    reg.type       = (uint8_t)ASH_RDV1_REG;
    reg.host_flags = (uint8_t)ASH_HF_DTLS_READY;
    reg.ncand      = 1u;
    CHECK(ash_ep_parse("10.1.2.3:44100", 0u, &reg.cand[0]));
    memcpy(reg.name, "512345678", 10u);
    CHECK(ash_rdv1_own_sign(&reg, own_nonce, pub, sec));

    uint8_t wire[512];
    size_t wn = ash_rdv1_build_signed_req(wire, sizeof(wire), &reg, pub, nonce);
    CHECK(wn > ASH_SKEY_EXT_REQ_BYTES + ASH_OWN_EXT_BYTES);

    ash_rdv1_msg_t dec;
    CHECK(ash_rdv1_parse(wire, wn, &dec));
    CHECK(dec.has_own == 1u);
    CHECK(dec.has_skey_req == 1u);
    CHECK(dec.skey_prefix_len == wn - ASH_SKEY_EXT_REQ_BYTES);
    CHECK(wire[dec.skey_prefix_len] == ASH_SKEY_REQ_EXT);
    CHECK(ash_rdv1_own_verify(&dec));

    uint8_t tag[ASH_SKEY_TAG_LEN];
    ash_skey_compute_tag(pub, wire, dec.skey_prefix_len, dec.skey_nonce, tag);
    CHECK(memcmp(tag, dec.skey_tag, ASH_SKEY_TAG_LEN) == 0);

    /* Tamper prefix fails tag */
    wire[4] ^= 0x01u;
    ash_skey_compute_tag(pub, wire, dec.skey_prefix_len, dec.skey_nonce, tag);
    CHECK(memcmp(tag, dec.skey_tag, ASH_SKEY_TAG_LEN) != 0);
    wire[4] ^= 0x01u;

    /* Test 0xE4 response signing and verification */
    ash_rdv1_msg_t ok;
    memset(&ok, 0, sizeof(ok));
    ok.type    = (uint8_t)ASH_RDV1_REG_OK;
    ok.ncand   = 1u;
    ok.cand[0] = reg.cand[0];
    size_t rn = ash_rdv1_build_signed_rsp(wire, sizeof(wire), &ok, sec, nonce);
    CHECK(rn > ASH_SKEY_EXT_RSP_BYTES);
    CHECK(ash_rdv1_parse(wire, rn, &dec));
    CHECK(dec.has_skey_rsp == 1u);
    CHECK(ash_skey_verify(pub, dec.skey_nonce, wire, dec.skey_prefix_len, dec.skey_sig));
    wire[2] ^= 0x80u;
    CHECK(!ash_skey_verify(pub, dec.skey_nonce, wire, dec.skey_prefix_len, dec.skey_sig));

    /* BAD_KEY roundtrip (6 bytes) */
    ash_rdv1_msg_t bk;
    memset(&bk, 0, sizeof(bk));
    bk.type = (uint8_t)ASH_RDV1_BAD_KEY;
    bk.req  = 0xAABBCCDDu;
    size_t bn = ash_rdv1_build(wire, sizeof(wire), &bk);
    CHECK(bn == 6u);
    CHECK(wire[1] == 0x25u);
    CHECK(ash_rdv1_parse(wire, bn, &dec));
    CHECK(dec.type == (uint8_t)ASH_RDV1_BAD_KEY);
    CHECK(dec.req == 0xAABBCCDDu);

    /* Key file create + reload (+ POSIX 0600 mode) */
    char path[256];
#ifdef _WIN32
    snprintf(path, sizeof(path), "ash_test_skey_%d.key", _getpid());
#else
    snprintf(path, sizeof(path), "/tmp/ash_test_skey_%d.key", (int)getpid());
#endif
    (void)remove(path);
    uint8_t fseed1[32], fpub1[32], fseed2[32], fpub2[32];
    bool created = false;
    CHECK(ash_skey_load_or_create_file(path, true, fseed1, fpub1, &created));
    CHECK(created);
#ifndef _WIN32
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
#endif
    CHECK(ash_skey_load_or_create_file(path, true, fseed2, fpub2, &created));
    CHECK(!created);
    CHECK(memcmp(fseed1, fseed2, 32u) == 0);
    CHECK(memcmp(fpub1, fpub2, 32u) == 0);
    (void)remove(path);

    ash_secure_zero(seed, sizeof(seed));
    ash_secure_zero(sec, sizeof(sec));
    return 0;
}

static int test_server_e2e(void) {
    uint8_t srv_seed[32], srv_pub[32], srv_sec[64];
    CHECK(ash_skey_generate_seed(srv_seed, srv_pub));
    ash_ed25519_keypair(srv_seed, srv_pub, srv_sec);

    uint8_t wrong_seed[32], wrong_pub[32], wrong_sec[64];
    CHECK(ash_skey_generate_seed(wrong_seed, wrong_pub));
    ash_ed25519_keypair(wrong_seed, wrong_pub, wrong_sec);

    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip            = "127.0.0.1";
    cfg.udp_port           = 0u;
    cfg.has_server_key     = true;
    cfg.require_server_key = true;
    memcpy(cfg.server_seed, srv_seed, 32u);

    ash_server_t *srv = ash_server_create(&cfg);
    CHECK(srv != NULL);
    CHECK(ash_server_start(srv));
    uint8_t active_pub[32];
    CHECK(ash_server_get_pubkey(srv, active_pub));
    CHECK(memcmp(active_pub, srv_pub, 32u) == 0);

    const struct sockaddr_in sa = loop_sa(ash_server_udp_port(srv));
    ash_sock_t hs = open_udp();
    ash_sock_t cs = open_udp();
    CHECK((hs != ASH_INVALID_SOCK) && (cs != ASH_INVALID_SOCK));

    uint8_t pkt[512], rx[512];
    ash_rdv1_msg_t msg, got;
    int r = 0;

    /* 1. Unsigned NAT_TEST rejected with BAD_KEY */
    memset(&msg, 0, sizeof(msg));
    msg.type = (uint8_t)ASH_RDV1_NAT_TEST;
    msg.req  = 11u;
    size_t n = ash_rdv1_build(pkt, sizeof(pkt), &msg);
    CHECK(sendto(cs, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == (int)n);
    r = (int)recvfrom(cs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r == 6);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_BAD_KEY);
    CHECK(got.req == 11u);

    /* 2. Wrong server key rejected with BAD_KEY */
    const uint8_t c_nonce[8] = { 0xA1u, 0xA2u, 0xA3u, 0xA4u, 0xA5u, 0xA6u, 0xA7u, 0xA8u };
    n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &msg, wrong_pub, c_nonce);
    CHECK(sendto(cs, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == (int)n);
    r = (int)recvfrom(cs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r == 6);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_BAD_KEY);

    /* 2b. REG (no F1_REQ field) with wrong server key echoes skey_nonce[0..3] in BAD_KEY.req */
    const uint8_t h_nonce[8] = { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u };
    memset(&msg, 0, sizeof(msg));
    msg.type       = (uint8_t)ASH_RDV1_REG;
    msg.host_flags = (uint8_t)ASH_HF_DTLS_READY;
    msg.ncand      = 1u;
    CHECK(ash_ep_parse("127.0.0.1:44100", 0u, &msg.cand[0]));
    memcpy(msg.name, "pin-host", 9u);
    n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &msg, wrong_pub, h_nonce);
    CHECK(sendto(hs, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == (int)n);
    r = (int)recvfrom(hs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r == 6);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_BAD_KEY);
    CHECK(got.req == ash_get_be32(h_nonce));

    /* 3. Signed REG (non-number name) -> signed REG_OK, Lookup -> signed CONN + signed INCOMING */
    n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &msg, srv_pub, h_nonce);
    CHECK(sendto(hs, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == (int)n);
    r = (int)recvfrom(hs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r > 0);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_REG_OK);
    CHECK(got.has_skey_rsp == 1u);
    CHECK(memcmp(got.skey_nonce, h_nonce, 8u) == 0);
    CHECK(ash_skey_verify(srv_pub, h_nonce, rx, got.skey_prefix_len, got.skey_sig));

    memset(&msg, 0, sizeof(msg));
    msg.type  = (uint8_t)ASH_RDV1_LOOKUP;
    msg.req   = 42u;
    msg.ncand = 1u;
    CHECK(ash_ep_parse("127.0.0.1:44101", 0u, &msg.cand[0]));
    memcpy(msg.name, "pin-host", 9u);
    n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &msg, srv_pub, c_nonce);
    CHECK(sendto(cs, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) == (int)n);

    r = (int)recvfrom(cs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r > 0);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_CONN);
    CHECK(got.has_skey_rsp == 1u);
    CHECK(memcmp(got.skey_nonce, c_nonce, 8u) == 0);
    CHECK(ash_skey_verify(srv_pub, c_nonce, rx, got.skey_prefix_len, got.skey_sig));

    r = (int)recvfrom(hs, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r > 0);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_INCOMING);
    CHECK(got.has_skey_rsp == 1u);
    CHECK(memcmp(got.skey_nonce, h_nonce, 8u) == 0);
    CHECK(ash_skey_verify(srv_pub, h_nonce, rx, got.skey_prefix_len, got.skey_sig));

    ash_sock_close(cs);
    ash_sock_close(hs);
    ash_server_destroy(srv);

    /* 4. Relay-only mode (--mode relay) answers NAT_TEST with 0xE3/0xE4 and rejects unsigned/bad key */
    ash_server_cfg_t rcfg;
    ash_server_cfg_defaults(&rcfg);
    rcfg.mode               = ASH_MODE_RELAY;
    rcfg.bind_ip            = "127.0.0.1";
    rcfg.udp_port           = 0u;
    rcfg.has_server_key     = true;
    rcfg.require_server_key = true;
    memcpy(rcfg.server_seed, srv_seed, 32u);
    ash_server_t *rsrv = ash_server_create(&rcfg);
    CHECK(rsrv != NULL);
    CHECK(ash_server_start(rsrv));

    const struct sockaddr_in rsa = loop_sa(ash_server_udp_port(rsrv));
    ash_sock_t rsock = open_udp();
    CHECK(rsock != ASH_INVALID_SOCK);

    memset(&msg, 0, sizeof(msg));
    msg.type = (uint8_t)ASH_RDV1_NAT_TEST;
    msg.req  = 99u;
    n = ash_rdv1_build(pkt, sizeof(pkt), &msg);
    CHECK(sendto(rsock, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&rsa, (socklen_t)sizeof(rsa)) == (int)n);
    r = (int)recvfrom(rsock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r == 6);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_BAD_KEY);

    n = ash_rdv1_build_signed_req(pkt, sizeof(pkt), &msg, srv_pub, c_nonce);
    CHECK(sendto(rsock, (const char *)pkt, (ash_io_len_t)n, 0,
                 (const struct sockaddr *)&rsa, (socklen_t)sizeof(rsa)) == (int)n);
    r = (int)recvfrom(rsock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, NULL, NULL);
    CHECK(r > 0);
    CHECK(ash_rdv1_parse(rx, (size_t)r, &got));
    CHECK(got.type == (uint8_t)ASH_RDV1_NAT_OK);
    CHECK(got.has_skey_rsp == 1u);
    CHECK(ash_skey_verify(srv_pub, c_nonce, rx, got.skey_prefix_len, got.skey_sig));

    ash_sock_close(rsock);
    ash_server_destroy(rsrv);
    ash_secure_zero(srv_seed, sizeof(srv_seed));
    ash_secure_zero(srv_sec, sizeof(srv_sec));
    ash_secure_zero(wrong_seed, sizeof(wrong_seed));
    ash_secure_zero(wrong_sec, sizeof(wrong_sec));
    return 0;
}

int main(void) {
    if (!ash_net_init()) return 1;
    int rc = test_crypto_wire();
    if (rc == 0) rc = test_server_e2e();
    ash_net_cleanup();
    if (rc == 0) printf("test_ash_skey: %d checks passed\n", g_checks);
    return rc;
}
