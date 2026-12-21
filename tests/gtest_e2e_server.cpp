#include <gtest/gtest.h>

#include "ash_server.h"

#include <chrono>
#include <cstring>
#include <string>
#include <thread>

namespace {

ash_sock_t open_blocking_udp(uint16_t *out_port) {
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
    std::memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(s, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    if (out_port != nullptr) *out_port = ash_sock_bound_port(s);
    return s;
}

ash_sock_t connect_blocking_tcp(uint16_t port) {
    ash_sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == ASH_INVALID_SOCK) return ASH_INVALID_SOCK;
#ifdef _WIN32
    DWORD tv = 1500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 1, 500000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    struct sockaddr_in sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    if (connect(s, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
        ash_sock_close(s);
        return ASH_INVALID_SOCK;
    }
    return s;
}

bool send_all_tcp(ash_sock_t s, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
#ifdef _WIN32
        int n = send(s, (const char *)(buf + off), (int)(len - off), 0);
#else
        int n = (int)send(s, buf + off, len - off, 0);
#endif
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

bool recv_exact_tcp(ash_sock_t s, uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
#ifdef _WIN32
        int n = recv(s, (char *)(buf + off), (int)(len - off), 0);
#else
        int n = (int)recv(s, buf + off, len - off, 0);
#endif
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

class ServerEnv : public ::testing::Test {
protected:
    void SetUp() override { ASSERT_TRUE(ash_net_init()); }
    void TearDown() override { ash_net_cleanup(); }
};

}  // namespace

TEST_F(ServerEnv, V1AshDeskClientDropInSignalingRelayAndNatRebind) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip   = "127.0.0.1";
    cfg.udp_port  = 0u;
    cfg.free_kbps = 12000u;

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));

    struct sockaddr_in srv_sa;
    std::memset(&srv_sa, 0, sizeof(srv_sa));
    srv_sa.sin_family      = AF_INET;
    srv_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv_sa.sin_port        = htons(ash_server_udp_port(srv));

    uint16_t h_port = 0u, c_port = 0u;
    ash_sock_t h_sock = open_blocking_udp(&h_port);
    ash_sock_t c_sock = open_blocking_udp(&c_port);
    ASSERT_NE(h_sock, ASH_INVALID_SOCK);
    ASSERT_NE(c_sock, ASH_INVALID_SOCK);

    /* 1. Host sends adp_rdv v1 RDV_REG */
    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK;
    std::strcpy(reg.name, "ashdesk-v1-host");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.50.10:44100", 0u, &reg.cand[0]));

    uint8_t buf[512], rx[512];
    size_t n = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_EQ((int)sendto(h_sock, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);

    int r = (int)recvfrom(h_sock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_rdv1_msg_t reg_ok;
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &reg_ok));
    EXPECT_EQ(reg_ok.type, ASH_RDV1_REG_OK);
    ASSERT_EQ(reg_ok.ncand, 1u);
    EXPECT_EQ(reg_ok.cand[0].port, h_port);

    /* 2. Client sends adp_rdv v1 RDV_LOOKUP */
    ash_rdv1_msg_t lk;
    std::memset(&lk, 0, sizeof(lk));
    lk.type = ASH_RDV1_LOOKUP;
    lk.req  = 0xAABBCCDDu;
    std::strcpy(lk.name, "ashdesk-v1-host");
    n = ash_rdv1_build(buf, sizeof(buf), &lk);
    ASSERT_EQ((int)sendto(c_sock, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);

    r = (int)recvfrom(c_sock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_rdv1_msg_t conn_msg;
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &conn_msg));
    EXPECT_EQ(conn_msg.type, ASH_RDV1_CONN);
    EXPECT_EQ(conn_msg.req, 0xAABBCCDDu);
    EXPECT_EQ(conn_msg.relay_max_kbps, 12000u);
    EXPECT_EQ(conn_msg.host_flags, reg.host_flags);
    ASSERT_EQ(conn_msg.ncand, 2u);
    EXPECT_EQ(conn_msg.cand[0].port, h_port);

    r = (int)recvfrom(h_sock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_rdv1_msg_t inc_msg;
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &inc_msg));
    EXPECT_EQ(inc_msg.type, ASH_RDV1_INCOMING);
    EXPECT_EQ(inc_msg.sess, conn_msg.sess);

    /* 3. Client changes NAT source port (simulating 4G/Wi-Fi switch) & sends Relay packet */
    uint16_t c_new_port = 0u;
    ash_sock_t c_rebound = open_blocking_udp(&c_new_port);
    ASSERT_NE(c_rebound, ASH_INVALID_SOCK);

    const char *msg_c2h = "DTLS-CLIENT-HELLO-REBOUND";
    n = ash_relay_wrap(buf, sizeof(buf), conn_msg.sess, conn_msg.tok,
                       (const uint8_t *)msg_c2h, std::strlen(msg_c2h));
    ASSERT_EQ((int)sendto(c_rebound, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);

    r = (int)recvfrom(h_sock, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, (int)n);
    uint32_t rx_sess = 0u, rx_tok = 99u;
    size_t pl = ash_relay_unwrap(rx, (size_t)r, &rx_sess, &rx_tok);
    EXPECT_EQ(rx_sess, conn_msg.sess);
    EXPECT_EQ(rx_tok, 0u); /* Token zeroed by Relay! */
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, msg_c2h, pl), 0);

    /* Host replies -> Relay must deliver to c_rebound (the new port!), NOT old c_sock! */
    const char *msg_h2c = "DTLS-SERVER-HELLO-REPLY";
    n = ash_relay_wrap(buf, sizeof(buf), inc_msg.sess, inc_msg.tok,
                       (const uint8_t *)msg_h2c, std::strlen(msg_h2c));
    ASSERT_EQ((int)sendto(h_sock, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);

    r = (int)recvfrom(c_rebound, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, (int)n);
    pl = ash_relay_unwrap(rx, (size_t)r, &rx_sess, &rx_tok);
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, msg_h2c, pl), 0);

    ash_sock_close(c_rebound);
    ash_sock_close(c_sock);
    ash_sock_close(h_sock);
    ash_server_destroy(srv);
}

/* Presence (AshDesk M1): online + host flags, or NOTFOUND; never creates a session or notifies the host; malformed -> silence. */
TEST_F(ServerEnv, V1PresenceAnswersWithoutWakingTheHost) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    struct sockaddr_in srv_sa;
    std::memset(&srv_sa, 0, sizeof(srv_sa));
    srv_sa.sin_family      = AF_INET;
    srv_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv_sa.sin_port        = htons(ash_server_udp_port(srv));
    ash_sock_t h_sock = open_blocking_udp(nullptr);
    ash_sock_t c_sock = open_blocking_udp(nullptr);
    ASSERT_NE(h_sock, ASH_INVALID_SOCK);
    ASSERT_NE(c_sock, ASH_INVALID_SOCK);
    uint8_t buf[512], rx[512];
    const auto send_to_server = [&](ash_sock_t s, const ash_rdv1_msg_t &m) {
        size_t len = ash_rdv1_build(buf, sizeof(buf), &m);
        return len > 0u && (int)sendto(s, (const char *)buf, (ash_io_len_t)len, 0, (const struct sockaddr *)&srv_sa, sizeof(srv_sa)) == (int)len;
    };
    const auto receive = [&](ash_sock_t s, ash_rdv1_msg_t *m) {
        int r = (int)recvfrom(s, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
        return r > 0 && ash_rdv1_parse(rx, (size_t)r, m) ? r : 0;
    };

    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK | ASH_HF_BUSY;
    std::strcpy(reg.name, "presence-host");
    ASSERT_TRUE(send_to_server(h_sock, reg));
    ash_rdv1_msg_t got;
    ASSERT_GT(receive(h_sock, &got), 0);
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);

    ash_rdv1_msg_t q;
    std::memset(&q, 0, sizeof(q));
    q.type = ASH_RDV1_PRESENCE;
    q.req  = 0x12345678u;
    std::strcpy(q.name, "presence-host");
    const size_t q_len = ash_rdv1_build(buf, sizeof(buf), &q);
    ASSERT_TRUE(send_to_server(c_sock, q));
    const int ok_len = receive(c_sock, &got);
    ASSERT_GT(ok_len, 0);
    EXPECT_EQ(got.type, ASH_RDV1_PRESENCE_OK);
    EXPECT_EQ(got.req, q.req);
    EXPECT_EQ(got.host_flags, reg.host_flags);
    EXPECT_LT((size_t)ok_len, q_len);

    std::strcpy(q.name, "nobody");
    q.req = 0x0BADu;
    ASSERT_TRUE(send_to_server(c_sock, q));
    const int nf_len = receive(c_sock, &got);
    ASSERT_GT(nf_len, 0);
    EXPECT_EQ(got.type, ASH_RDV1_NOTFOUND);
    EXPECT_EQ(got.req, 0x0BADu);

    /* Truncated presence (name length says 5, 1 byte present): no reply */
    const uint8_t broken[] = { ASH_SIG_MAGIC, ASH_RDV1_PRESENCE, 0, 0, 0, 1, 5, 'x' };
    ASSERT_EQ((int)sendto(c_sock, (const char *)broken, (ash_io_len_t)sizeof(broken), 0, (const struct sockaddr *)&srv_sa, sizeof(srv_sa)),
              (int)sizeof(broken));
#ifdef _WIN32
    DWORD short_wait = 300;
    setsockopt(c_sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&short_wait, sizeof(short_wait));
    setsockopt(h_sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&short_wait, sizeof(short_wait));
#else
    struct timeval short_wait = { 0, 300000 };
    setsockopt(c_sock, SOL_SOCKET, SO_RCVTIMEO, &short_wait, sizeof(short_wait));
    setsockopt(h_sock, SOL_SOCKET, SO_RCVTIMEO, &short_wait, sizeof(short_wait));
#endif
    EXPECT_EQ(receive(c_sock, &got), 0);
    /* Presence never reaches the host (no INCOMING, unlike LOOKUP) */
    EXPECT_EQ(receive(h_sock, &got), 0);

    ash_sock_close(c_sock);
    ash_sock_close(h_sock);
    ash_server_destroy(srv);
}

namespace {

struct sockaddr_in loopback_to(uint16_t port) {
    struct sockaddr_in sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = htons(port);
    return sa;
}

void set_wait_ms(ash_sock_t s, unsigned ms) {
#ifdef _WIN32
    DWORD tv = ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { (time_t)(ms / 1000u), (suseconds_t)((ms % 1000u) * 1000u) };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

bool send_v1(ash_sock_t s, const struct sockaddr_in &to, const ash_rdv1_msg_t &m) {
    uint8_t buf[512];
    size_t len = ash_rdv1_build(buf, sizeof(buf), &m);
    return (len > 0u) &&
           ((int)sendto(s, (const char *)buf, (ash_io_len_t)len, 0, (const struct sockaddr *)&to, sizeof(to)) == (int)len);
}

/* Source port of the next datagram that parses as v1; 0 when nothing (parseable) arrives in time */
uint16_t recv_v1(ash_sock_t s, ash_rdv1_msg_t *m) {
    uint8_t rx[512];
    struct sockaddr_in src;
    socklen_t sl = (socklen_t)sizeof(src);
    int r = (int)recvfrom(s, (char *)rx, (ash_io_len_t)sizeof(rx), 0, (struct sockaddr *)&src, &sl);
    return ((r > 0) && ash_rdv1_parse(rx, (size_t)r, m)) ? ntohs(src.sin_port) : 0u;
}

ash_rdv1_msg_t nat_test(uint32_t req, uint32_t sess, uint32_t tok) {
    ash_rdv1_msg_t t;
    std::memset(&t, 0, sizeof(t));
    t.type = ASH_RDV1_NAT_TEST;
    t.req  = req;
    t.sess = sess;
    t.tok  = tok;
    return t;
}

}  // namespace

/* NAT test as AshDesk's adrd_rdv answers it: NAT_OK on the port the test came to; a probe-port test carrying a live
 * session's token also tells the other side the tester's two mappings, from the main port. */
TEST_F(ServerEnv, V1NatTestAnswersOnBothPortsAndTellsTheOtherSide) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const uint16_t main_port  = ash_server_udp_port(srv);
    const uint16_t probe_port = ash_server_probe_port(srv);
    ASSERT_NE(probe_port, 0u);
    const struct sockaddr_in main_sa  = loopback_to(main_port);
    const struct sockaddr_in probe_sa = loopback_to(probe_port);

    /* A second socket per side stands in for the other mapping a NAT gives packets to the probe port */
    uint16_t h_port = 0u, h_alt_port = 0u, c_port = 0u, c_alt_port = 0u;
    ash_sock_t h_sock = open_blocking_udp(&h_port);
    ash_sock_t h_alt  = open_blocking_udp(&h_alt_port);
    ash_sock_t c_sock = open_blocking_udp(&c_port);
    ash_sock_t c_alt  = open_blocking_udp(&c_alt_port);
    ASSERT_NE(h_sock, ASH_INVALID_SOCK);
    ASSERT_NE(h_alt, ASH_INVALID_SOCK);
    ASSERT_NE(c_sock, ASH_INVALID_SOCK);
    ASSERT_NE(c_alt, ASH_INVALID_SOCK);

    ash_rdv1_msg_t m, got;
    std::memset(&m, 0, sizeof(m));
    m.type = ASH_RDV1_REG;
    std::strcpy(m.name, "nat-host");
    ASSERT_TRUE(send_v1(h_sock, main_sa, m));
    ASSERT_EQ(recv_v1(h_sock, &got), main_port);
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    std::memset(&m, 0, sizeof(m));
    m.type = ASH_RDV1_LOOKUP;
    m.req  = 7u;
    std::strcpy(m.name, "nat-host");
    ASSERT_TRUE(send_v1(c_sock, main_sa, m));
    ash_rdv1_msg_t conn, inc;
    ASSERT_EQ(recv_v1(c_sock, &conn), main_port);
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_EQ(recv_v1(h_sock, &inc), main_port);
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);
    ASSERT_EQ(inc.sess, conn.sess);

    /* Host's probe-port test: NAT_OK back on the probe port, NAT_PEER to the client from the main port */
    ASSERT_TRUE(send_v1(h_alt, probe_sa, nat_test(2u, inc.sess, inc.tok)));
    ASSERT_EQ(recv_v1(h_alt, &got), probe_port);
    EXPECT_EQ(got.type, ASH_RDV1_NAT_OK);
    EXPECT_EQ(got.req, 2u);
    ASSERT_EQ(got.ncand, 1u);
    EXPECT_EQ(got.cand[0].port, h_alt_port);
    ASSERT_EQ(recv_v1(c_sock, &got), main_port);
    EXPECT_EQ(got.type, ASH_RDV1_NAT_PEER);
    EXPECT_EQ(got.sess, inc.sess);
    ASSERT_EQ(got.ncand, 2u);
    EXPECT_EQ(got.cand[0].port, h_port);
    EXPECT_EQ(got.cand[1].port, h_alt_port);

    /* The client's test reaches the host the same way */
    ASSERT_TRUE(send_v1(c_alt, probe_sa, nat_test(2u, conn.sess, conn.tok)));
    ASSERT_EQ(recv_v1(c_alt, &got), probe_port);
    EXPECT_EQ(got.type, ASH_RDV1_NAT_OK);
    EXPECT_EQ(got.cand[0].port, c_alt_port);
    ASSERT_EQ(recv_v1(h_sock, &got), main_port);
    EXPECT_EQ(got.type, ASH_RDV1_NAT_PEER);
    ASSERT_EQ(got.ncand, 2u);
    EXPECT_EQ(got.cand[0].port, c_port);
    EXPECT_EQ(got.cand[1].port, c_alt_port);

    /* Main-port test: NAT_OK from the main port, and no NAT_PEER */
    ASSERT_TRUE(send_v1(h_sock, main_sa, nat_test(1u, inc.sess, inc.tok)));
    ASSERT_EQ(recv_v1(h_sock, &got), main_port);
    EXPECT_EQ(got.type, ASH_RDV1_NAT_OK);
    EXPECT_EQ(got.req, 1u);
    EXPECT_EQ(got.cand[0].port, h_port);
    set_wait_ms(c_sock, 300u);
    set_wait_ms(h_sock, 300u);
    EXPECT_EQ(recv_v1(c_sock, &got), 0u);

    /* Probe-port tests that prove nothing about a session (foreign token, no session, unknown session): NAT_OK only */
    const uint32_t foreign[3][2] = { { inc.sess, inc.tok ^ 1u }, { 0u, 0u }, { inc.sess ^ 0x40u, inc.tok } };
    for (const auto &st : foreign) {
        ASSERT_TRUE(send_v1(h_alt, probe_sa, nat_test(2u, st[0], st[1])));
        ASSERT_EQ(recv_v1(h_alt, &got), probe_port);
        EXPECT_EQ(got.type, ASH_RDV1_NAT_OK);
        EXPECT_EQ(recv_v1(c_sock, &got), 0u);
        EXPECT_EQ(recv_v1(h_sock, &got), 0u);
    }

    ash_sock_close(c_alt);
    ash_sock_close(c_sock);
    ash_sock_close(h_alt);
    ash_sock_close(h_sock);
    ash_server_destroy(srv);
}

/* Well-formed v1 the server answers or ignores is never a strike (AshDesk sends a NAT test every punch round); bytes
 * that do not parse still are, and 16 of them block the source, signaling included. */
TEST_F(ServerEnv, V1RepliesAndNatTestsAreNotStrikesButGarbageStillIs) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const struct sockaddr_in main_sa = loopback_to(ash_server_udp_port(srv));
    ash_sock_t c_sock = open_blocking_udp(nullptr);
    ASSERT_NE(c_sock, ASH_INVALID_SOCK);

    ash_rdv1_msg_t got;
    const auto still_served = [&]() {
        ash_rdv1_msg_t q;
        std::memset(&q, 0, sizeof(q));
        q.type = ASH_RDV1_PRESENCE;
        q.req  = 0xBEEFu;
        std::strcpy(q.name, "nobody");
        if (!send_v1(c_sock, main_sa, q)) return false;
        while (recv_v1(c_sock, &got) != 0u) {
            if ((got.type == ASH_RDV1_NOTFOUND) && (got.req == q.req)) return true;
        }
        return false;
    };

    /* More NAT tests than the 16-strike limit: every one answered, source still served */
    for (int i = 0; i < 20; ++i) ASSERT_TRUE(send_v1(c_sock, main_sa, nat_test(1u, 0u, 0u)));
    int answered = 0;
    while ((answered < 20) && (recv_v1(c_sock, &got) != 0u) && (got.type == ASH_RDV1_NAT_OK)) ++answered;
    EXPECT_EQ(answered, 20);
    EXPECT_TRUE(still_served());

    /* Reply types echoed back at the server: ignored, not strikes */
    ash_rdv1_msg_t echo;
    std::memset(&echo, 0, sizeof(echo));
    echo.type  = ASH_RDV1_REG_OK;
    echo.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("127.0.0.1:9", 0u, &echo.cand[0]));
    for (int i = 0; i < 20; ++i) ASSERT_TRUE(send_v1(c_sock, main_sa, echo));
    EXPECT_TRUE(still_served());

    /* Truncated NAT tests do not parse: the 16th strike blocks 127.0.0.1, so even a valid query goes unanswered */
    const uint8_t cut[] = { ASH_SIG_MAGIC, ASH_RDV1_NAT_TEST, 0, 0, 0, 1 };
    for (int i = 0; i < 20; ++i) {
        ASSERT_EQ((int)sendto(c_sock, (const char *)cut, (ash_io_len_t)sizeof(cut), 0, (const struct sockaddr *)&main_sa,
                              sizeof(main_sa)),
                  (int)sizeof(cut));
    }
    set_wait_ms(c_sock, 300u);
    EXPECT_FALSE(still_served());

    ash_sock_close(c_sock);
    ash_server_destroy(srv);
}

/* AshDesk number ownership over the wire (docs/号码连接设计.md §4.2), as AshDesk's adrd_rdv does it: a plain REG for a
 * 9-digit name is answered with REG_CHAL; the signed REG registers; keepalives need no proof; a second key gets
 * REG_TAKEN; a replayed proof from another address only earns a fresh challenge; LOOKUP and PRESENCE see the host. */
TEST_F(ServerEnv, V1NumberIsProvedWithASignedRegistrationAndASecondKeyIsTurnedAway) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    cfg.ip_new_numbers_per_day = 2u;  /* All sockets below are one source (127.0.0.1) */
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const struct sockaddr_in main_sa = loopback_to(ash_server_udp_port(srv));
    uint16_t host_port = 0u;
    ash_sock_t host   = open_blocking_udp(&host_port);
    ash_sock_t thief  = open_blocking_udp(nullptr);
    ash_sock_t client = open_blocking_udp(nullptr);
    ASSERT_NE(host, ASH_INVALID_SOCK);
    ASSERT_NE(thief, ASH_INVALID_SOCK);
    ASSERT_NE(client, ASH_INVALID_SOCK);

    uint8_t seed_a[32], pub_a[32], sec_a[64];
    uint8_t seed_b[32], pub_b[32], sec_b[64];
    std::memset(seed_a, 0x11, sizeof(seed_a));
    std::memset(seed_b, 0x22, sizeof(seed_b));
    ash_ed25519_keypair(seed_a, pub_a, sec_a);
    ash_ed25519_keypair(seed_b, pub_b, sec_b);

    ash_rdv1_msg_t plain, got;
    std::memset(&plain, 0, sizeof(plain));
    plain.type       = ASH_RDV1_REG;
    plain.host_flags = ASH_HF_DTLS_READY | ASH_HF_PASSWORD;
    std::strcpy(plain.name, "300000001");

    /* 1. Plain REG: challenged, not registered */
    ASSERT_TRUE(send_v1(host, main_sa, plain));
    ASSERT_NE(recv_v1(host, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_CHAL);

    /* 2. Signed REG: registered at the address the server saw */
    ash_rdv1_msg_t proof = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&proof, got.own_nonce, pub_a, sec_a));
    ASSERT_TRUE(send_v1(host, main_sa, proof));
    ASSERT_NE(recv_v1(host, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    ASSERT_EQ(got.ncand, 1u);
    EXPECT_EQ(got.cand[0].port, host_port);

    /* 3. Keepalive without proof */
    ASSERT_TRUE(send_v1(host, main_sa, plain));
    ASSERT_NE(recv_v1(host, &got), 0u);
    EXPECT_EQ(got.type, ASH_RDV1_REG_OK);

    /* 4. Another machine, another key: challenged like anyone, then turned away by name */
    ASSERT_TRUE(send_v1(thief, main_sa, plain));
    ASSERT_NE(recv_v1(thief, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_CHAL);
    ash_rdv1_msg_t theft = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&theft, got.own_nonce, pub_b, sec_b));
    ASSERT_TRUE(send_v1(thief, main_sa, theft));
    ASSERT_NE(recv_v1(thief, &got), 0u);
    EXPECT_EQ(got.type, ASH_RDV1_REG_TAKEN);
    EXPECT_STREQ(got.name, "300000001");

    /* 5. The owner's proof replayed from the thief's address: its nonce was issued elsewhere */
    ASSERT_TRUE(send_v1(thief, main_sa, proof));
    ASSERT_NE(recv_v1(thief, &got), 0u);
    EXPECT_EQ(got.type, ASH_RDV1_REG_CHAL);

    /* 6. The number still resolves to the owner; AshDesk's "accepts passwords" flag (0x10) passes through */
    ash_rdv1_msg_t query;
    std::memset(&query, 0, sizeof(query));
    query.type = ASH_RDV1_PRESENCE;
    query.req  = 0x0A0Bu;
    std::strcpy(query.name, "300000001");
    ASSERT_TRUE(send_v1(client, main_sa, query));
    ASSERT_NE(recv_v1(client, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_PRESENCE_OK);
    EXPECT_EQ(got.host_flags, ASH_HF_DTLS_READY | ASH_HF_PASSWORD);
    query.type = ASH_RDV1_LOOKUP;
    query.req  = 0x0C0Du;
    ASSERT_TRUE(send_v1(client, main_sa, query));
    ASSERT_NE(recv_v1(client, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_CONN);
    ASSERT_GE(got.ncand, 1u);
    EXPECT_EQ(got.cand[0].port, host_port);
    EXPECT_EQ(got.host_flags, ASH_HF_DTLS_READY | ASH_HF_PASSWORD);
    ASSERT_NE(recv_v1(host, &got), 0u);
    EXPECT_EQ(got.type, ASH_RDV1_INCOMING);

    /* 7. A right nonce with a broken signature is a strike, and a plain name still registers without any of this */
    ASSERT_TRUE(send_v1(thief, main_sa, plain));
    ASSERT_NE(recv_v1(thief, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_CHAL);
    theft = plain;
    ASSERT_TRUE(ash_rdv1_own_sign(&theft, got.own_nonce, pub_b, sec_b));
    theft.own_sig[0] ^= 1u;
    ASSERT_TRUE(send_v1(thief, main_sa, theft));
    set_wait_ms(thief, 300u);
    EXPECT_EQ(recv_v1(thief, &got), 0u);
    ash_rdv1_msg_t named = plain;
    std::strcpy(named.name, "office-pc");
    ASSERT_TRUE(send_v1(client, main_sa, named));
    ASSERT_NE(recv_v1(client, &got), 0u);
    EXPECT_EQ(got.type, ASH_RDV1_REG_OK);

    /* 8. This source may claim two new numbers a day: the second one registers, the third gets no answer; the
     * number it already owns still proves and registers from a new socket */
    const auto claim = [&](ash_sock_t sock, const char *number, const uint8_t *pub, const uint8_t *sec) {
        ash_rdv1_msg_t m = plain;
        std::strcpy(m.name, number);
        if (!send_v1(sock, main_sa, m) || (recv_v1(sock, &got) == 0u) || (got.type != ASH_RDV1_REG_CHAL)) return 0;
        if (!ash_rdv1_own_sign(&m, got.own_nonce, pub, sec) || !send_v1(sock, main_sa, m)) return 0;
        return (recv_v1(sock, &got) != 0u) ? (int)got.type : -1;
    };
    EXPECT_EQ(claim(thief, "300000002", pub_b, sec_b), (int)ASH_RDV1_REG_OK);
    EXPECT_EQ(claim(thief, "300000003", pub_b, sec_b), -1);
    ash_sock_t moved = open_blocking_udp(nullptr);
    ASSERT_NE(moved, ASH_INVALID_SOCK);
    EXPECT_EQ(claim(moved, "300000001", pub_a, sec_a), (int)ASH_RDV1_REG_OK);
    ash_sock_close(moved);

    ash_sock_close(host);
    ash_sock_close(thief);
    ash_sock_close(client);
    ash_server_destroy(srv);
}

/* TCP 443 leg of a v1 relay session (AshDesk --rdv-tcp): a keyframe-sized burst from the UDP host must reach a client that is
 * not reading yet, because the relay cannot slow a UDP sender down and the TCP leg's kernel buffer has to hold it. Far beyond
 * the buffer whole frames are dropped, and the stream stays correctly framed and in order. */
TEST_F(ServerEnv, V1TcpLegAbsorbsAKeyframeBurstAndDropsWholeFramesBeyondIt) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    cfg.tcp_port = 65535u;   /* ephemeral TCP port */
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const struct sockaddr_in main_sa = loopback_to(ash_server_udp_port(srv));

    ash_sock_t h_sock = open_blocking_udp(nullptr);
    ASSERT_NE(h_sock, ASH_INVALID_SOCK);
    ash_rdv1_msg_t m, got;
    std::memset(&m, 0, sizeof(m));
    m.type = ASH_RDV1_REG;
    std::strcpy(m.name, "tcp-host");
    ASSERT_TRUE(send_v1(h_sock, main_sa, m));
    ASSERT_NE(recv_v1(h_sock, &got), 0u);

    /* A small receive window, so the server's send buffer is what has to hold the burst */
    ash_sock_t c_tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ASSERT_NE(c_tcp, ASH_INVALID_SOCK);
    int rcvbuf = 16 * 1024;
    setsockopt(c_tcp, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));
    set_wait_ms(c_tcp, 1000u);
    const struct sockaddr_in tcp_sa = loopback_to(ash_server_tcp_port(srv));
    ASSERT_EQ(connect(c_tcp, (const struct sockaddr *)&tcp_sa, sizeof(tcp_sa)), 0);
    const auto send_frame = [&](const uint8_t *p, size_t n) {
        uint8_t f[2u + 512u];
        f[0] = (uint8_t)(n >> 8u);
        f[1] = (uint8_t)(n & 0xFFu);
        std::memcpy(f + 2, p, n);
        return send_all_tcp(c_tcp, f, n + 2u);
    };
    const auto recv_frame = [&](uint8_t *p, size_t cap) -> size_t {
        uint8_t hl[2];
        if (!recv_exact_tcp(c_tcp, hl, 2u)) return 0u;
        const size_t n = ((size_t)hl[0] << 8u) | hl[1];
        return ((n > 0u) && (n <= cap) && recv_exact_tcp(c_tcp, p, n)) ? n : 0u;
    };

    std::memset(&m, 0, sizeof(m));
    m.type = ASH_RDV1_LOOKUP;
    m.req  = 9u;
    std::strcpy(m.name, "tcp-host");
    uint8_t buf[2048];
    size_t n = ash_rdv1_build(buf, sizeof(buf), &m);
    ASSERT_TRUE(send_frame(buf, n));
    ash_rdv1_msg_t conn, inc;
    n = recv_frame(buf, sizeof(buf));
    ASSERT_TRUE((n > 0u) && ash_rdv1_parse(buf, n, &conn));
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_NE(recv_v1(h_sock, &inc), 0u);
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);

    /* Host sends `count` relay packets of 1200 B (sequence number first) as fast as it can; the client reads only afterwards */
    uint32_t seq = 0u;
    const auto burst_then_read = [&](uint32_t count, uint32_t *got_frames, bool *in_order) {
        uint8_t payload[1200];
        std::memset(payload, 0x5A, sizeof(payload));
        for (uint32_t i = 0u; i < count; ++i) {
            ++seq;
            std::memcpy(payload, &seq, sizeof(seq));
            size_t pl = ash_relay_wrap(buf, sizeof(buf), inc.sess, inc.tok, payload, sizeof(payload));
            (void)sendto(h_sock, (const char *)buf, (ash_io_len_t)pl, 0, (const struct sockaddr *)&main_sa, sizeof(main_sa));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        *got_frames = 0u;
        *in_order   = true;
        uint32_t last = 0u;
        for (size_t fl; (fl = recv_frame(buf, sizeof(buf))) > 0u;) {
            uint32_t s = 0u;
            if ((fl != ASH_RELAY_HDR_BYTES + sizeof(payload)) || (ash_relay_unwrap(buf, fl, nullptr, nullptr) == 0u)) {
                *in_order = false;
                break;
            }
            std::memcpy(&s, buf + ASH_RELAY_HDR_BYTES, sizeof(s));
            if (s <= last) *in_order = false;
            last = s;
            ++*got_frames;
        }
    };

    uint32_t frames = 0u;
    bool ordered = false;
    burst_then_read(256u, &frames, &ordered);   /* ~310 KB, a 1080p keyframe */
    EXPECT_EQ(frames, 256u);
    EXPECT_TRUE(ordered);
    burst_then_read(6000u, &frames, &ordered);  /* ~7 MB: more than the buffers hold */
    EXPECT_GT(frames, 0u);
    EXPECT_LT(frames, 6000u);
    EXPECT_TRUE(ordered);

    ash_sock_close(c_tcp);
    ash_sock_close(h_sock);
    ash_server_destroy(srv);
}

TEST_F(ServerEnv, DistributedIdAndRelayClusterPlusTcp443FirewallBridgeAndMetrics) {
    uint8_t cluster_secret[32], license_secret[32];
    std::memset(cluster_secret, 0xAB, sizeof(cluster_secret));
    std::memset(license_secret, 0xCD, sizeof(license_secret));

    /* 1. Start standalone ID / Rendezvous Server (with strict cookie challenge + /metrics) */
    ash_server_cfg_t id_cfg;
    ash_server_cfg_defaults(&id_cfg);
    id_cfg.mode          = ASH_MODE_ID;
    id_cfg.bind_ip       = "127.0.0.1";
    id_cfg.udp_port      = 0u;
    id_cfg.metrics_port  = 65535u;
    id_cfg.cookie_policy = ASH_COOKIE_ALWAYS;
    std::memcpy(id_cfg.cluster_secret, cluster_secret, 32u);
    std::memcpy(id_cfg.license_secret, license_secret, 32u);

    ash_server_t *id_srv = ash_server_create(&id_cfg);
    ASSERT_NE(id_srv, nullptr);
    ASSERT_TRUE(ash_server_start(id_srv));

    /* 2. Start standalone Edge Relay Server (UDP + TCP 443 fallback) reporting heartbeats to ID Server */
    ash_server_cfg_t rl_cfg;
    ash_server_cfg_defaults(&rl_cfg);
    rl_cfg.mode          = ASH_MODE_RELAY;
    rl_cfg.bind_ip       = "127.0.0.1";
    rl_cfg.udp_port      = 0u;
    rl_cfg.tcp_port      = 65535u;
    rl_cfg.node_id       = 77u;
    rl_cfg.node_tier_max = ASH_TIER_VIP;
    std::memcpy(rl_cfg.cluster_secret, cluster_secret, 32u);
    rl_cfg.upstream_id_ep.fam   = 4u;
    rl_cfg.upstream_id_ep.proto = 17u;
    rl_cfg.upstream_id_ep.port  = ash_server_udp_port(id_srv);
    rl_cfg.upstream_id_ep.ip[0] = 127u; rl_cfg.upstream_id_ep.ip[3] = 1u;

    /* Set public loopback IP; ports will be filled automatically from bound ports in heartbeat */
    rl_cfg.public_udp_ep.fam = 4u; rl_cfg.public_udp_ep.proto = 17u;
    rl_cfg.public_udp_ep.ip[0] = 127u; rl_cfg.public_udp_ep.ip[3] = 1u;
    rl_cfg.public_tcp_ep.fam = 4u; rl_cfg.public_tcp_ep.proto = 6u;
    rl_cfg.public_tcp_ep.ip[0] = 127u; rl_cfg.public_tcp_ep.ip[3] = 1u;

    ash_server_t *rl_srv = ash_server_create(&rl_cfg);
    ASSERT_NE(rl_srv, nullptr);
    ASSERT_TRUE(ash_server_start(rl_srv));

    /* Wait up to 300 ms for Edge Relay Node heartbeat to register on ID Server */
    char mtext[2048];
    for (int w = 0; w < 15; ++w) {
        ash_server_format_metrics(id_srv, mtext, sizeof(mtext));
        if (std::strstr(mtext, "ash_healthy_relay_nodes 1") != nullptr) break;
        ash_sleep_ms(30u);
    }
    ash_server_format_metrics(id_srv, mtext, sizeof(mtext));
    EXPECT_NE(std::strstr(mtext, "ash_healthy_relay_nodes 1"), nullptr);

    struct sockaddr_in id_sa, rl_sa;
    std::memset(&id_sa, 0, sizeof(id_sa));
    id_sa.sin_family = AF_INET; id_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    id_sa.sin_port = htons(ash_server_udp_port(id_srv));

    std::memset(&rl_sa, 0, sizeof(rl_sa));
    rl_sa.sin_family = AF_INET; rl_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rl_sa.sin_port = htons(ash_server_udp_port(rl_srv));

    /* 3. Host authenticates with Ed25519 over UDP (including Stateless Cookie Challenge!) */
    ash_sock_t h_udp = open_blocking_udp(nullptr);
    ASSERT_NE(h_udp, ASH_INVALID_SOCK);

    uint8_t seed[32], pub[32], sec[64];
    std::memset(seed, 0x24, sizeof(seed));
    ash_ed25519_keypair(seed, pub, sec);

    ash_msg_reg_v2_t reg2;
    std::memset(&reg2, 0, sizeof(reg2));
    reg2.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK;
    reg2.ts_ms      = ash_wall_ms();
    std::strcpy(reg2.name, "corp-render-01");
    ash_reg_v2_sign(&reg2, sec);

    uint8_t pkt[512], rx[512];
    size_t n = ash_build_reg_v2(pkt, sizeof(pkt), &reg2);
    ASSERT_EQ((int)sendto(h_udp, (const char *)pkt, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)n);

    /* First attempt without cookie receives ASH_MSG_COOKIE_CHALLENGE */
    int r = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_msg_challenge_t ch;
    ASSERT_TRUE(ash_parse_challenge(rx, (size_t)r, &ch));

    /* Re-sign with stateless cookie -> ASH_STATUS_OK */
    std::memcpy(reg2.cookie, ch.cookie, ASH_COOKIE_LEN);
    reg2.ts_ms += 1ULL;
    ash_reg_v2_sign(&reg2, sec);
    n = ash_build_reg_v2(pkt, sizeof(pkt), &reg2);
    ASSERT_EQ((int)sendto(h_udp, (const char *)pkt, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)n);

    r = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_msg_reg_ok_v2_t reg_ok;
    ASSERT_TRUE(ash_parse_reg_ok_v2(rx, (size_t)r, &reg_ok));
    EXPECT_EQ(reg_ok.status, ASH_STATUS_OK);

    /* 4. Client with VIP License looks up Host and gets routed to Edge Relay Server! */
    ash_sock_t c_udp_sig = open_blocking_udp(nullptr);
    ASSERT_NE(c_udp_sig, ASH_INVALID_SOCK);

    ash_license_claims_t vip_claims;
    vip_claims.tier         = ASH_TIER_VIP;
    vip_claims.pool_id      = 0u;
    vip_claims.max_kbps     = 88000u;
    vip_claims.expire_ms    = 0ULL;
    vip_claims.subject_hash = 0u;

    ash_msg_lookup_v2_t lk2;
    std::memset(&lk2, 0, sizeof(lk2));
    lk2.prefer_tcp  = 1u; /* Corporate firewall blocks media UDP */
    lk2.req         = 0x77889900u;
    std::strcpy(lk2.name, "corp-render-01");
    lk2.has_license = true;
    ash_license_sign(license_secret, &vip_claims, lk2.license);

    n = ash_build_lookup_v2(pkt, sizeof(pkt), &lk2);
    ASSERT_EQ((int)sendto(c_udp_sig, (const char *)pkt, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)n);
    r = (int)recvfrom(c_udp_sig, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_TRUE(ash_parse_challenge(rx, (size_t)r, &ch));

    std::memcpy(lk2.cookie, ch.cookie, ASH_COOKIE_LEN);
    n = ash_build_lookup_v2(pkt, sizeof(pkt), &lk2);
    ASSERT_EQ((int)sendto(c_udp_sig, (const char *)pkt, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)n);

    r = (int)recvfrom(c_udp_sig, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_msg_conn_v2_t conn_c;
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)r, &conn_c));
    EXPECT_EQ(conn_c.tier, ASH_TIER_VIP);
    EXPECT_EQ(conn_c.relay_max_kbps, 88000u);
    EXPECT_EQ(conn_c.relay_udp.port, ash_server_udp_port(rl_srv));
    EXPECT_EQ(conn_c.relay_tcp.port, ash_server_tcp_port(rl_srv));

    r = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ash_msg_conn_v2_t inc_h;
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)r, &inc_h));
    EXPECT_EQ(inc_h.sess, conn_c.sess);

    /* 5. Client connects to Edge Relay's TCP 443 fallback using TLS 0x17 Camouflage Framing,
     *    while Host stays on UDP -> Heterogeneous TCP <-> UDP Bridge! */
    ash_sock_t c_tcp = connect_blocking_tcp(conn_c.relay_tcp.port);
    ASSERT_NE(c_tcp, ASH_INVALID_SOCK);

    ash_msg_relay_bind_t bind_c;
    bind_c.role = 2u;
    std::memcpy(bind_c.ticket, conn_c.relay_ticket, ASH_TICKET_BYTES);
    uint8_t raw_bind[64], tls_frame[256];
    size_t blen = ash_build_relay_bind(raw_bind, sizeof(raw_bind), &bind_c);
    size_t tlen = ash_tcp_frame_encode(ASH_TCP_FRAME_TLS_APP, raw_bind, blen, tls_frame, sizeof(tls_frame));
    ASSERT_TRUE(send_all_tcp(c_tcp, tls_frame, tlen));

    /* Receive TLS-framed ASH_MSG_RELAY_BIND_OK (5B TLS header + 15B payload) */
    uint8_t tls_rx[128];
    ASSERT_TRUE(recv_exact_tcp(c_tcp, tls_rx, 5u + 15u));
    EXPECT_EQ(tls_rx[0], 0x17u);
    ash_msg_relay_bind_ok_t bind_ok;
    ASSERT_TRUE(ash_parse_relay_bind_ok(tls_rx + 5u, 15u, &bind_ok));
    EXPECT_EQ(bind_ok.status, ASH_STATUS_OK);
    EXPECT_EQ(bind_ok.max_kbps, 88000u);

    /* Host sends UDP Relay packet -> Client receives TLS-framed TCP packet! */
    const char *video_slice = "ULRD-H264-KEYFRAME-SLICE-OVER-UDP-TO-TCP443";
    size_t vlen = ash_relay_wrap(pkt, sizeof(pkt), inc_h.sess, inc_h.tok,
                                 (const uint8_t *)video_slice, std::strlen(video_slice));
    ASSERT_EQ((int)sendto(h_udp, (const char *)pkt, (ash_io_len_t)vlen, 0,
                          (const struct sockaddr *)&rl_sa, sizeof(rl_sa)), (int)vlen);

    ASSERT_TRUE(recv_exact_tcp(c_tcp, tls_rx, 5u + vlen));
    uint32_t out_sess = 0u, out_tok = 99u;
    size_t out_pl = ash_relay_unwrap(tls_rx + 5u, vlen, &out_sess, &out_tok);
    EXPECT_EQ(out_sess, conn_c.sess);
    EXPECT_EQ(out_tok, 0u);
    EXPECT_EQ(std::memcmp(tls_rx + 5u + ASH_RELAY_HDR_BYTES, video_slice, out_pl), 0);

    /* Client sends TLS-framed TCP control packet -> Host receives raw UDP Relay packet! */
    const char *mouse_ev = "ADRD-MOUSE-MOVE-OVER-TCP443-TO-UDP";
    size_t clen = ash_relay_wrap(pkt, sizeof(pkt), conn_c.sess, conn_c.tok,
                                 (const uint8_t *)mouse_ev, std::strlen(mouse_ev));
    tlen = ash_tcp_frame_encode(ASH_TCP_FRAME_TLS_APP, pkt, clen, tls_frame, sizeof(tls_frame));
    ASSERT_TRUE(send_all_tcp(c_tcp, tls_frame, tlen));

    r = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, (int)clen);
    out_pl = ash_relay_unwrap(rx, (size_t)r, &out_sess, &out_tok);
    EXPECT_EQ(out_tok, 0u);
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, mouse_ev, out_pl), 0);

    /* 6. Verify HTTP /healthz endpoint on ID Server */
    ash_sock_t m_tcp = connect_blocking_tcp(ash_server_metrics_port(id_srv));
    ASSERT_NE(m_tcp, ASH_INVALID_SOCK);
    const char *hreq = "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    ASSERT_TRUE(send_all_tcp(m_tcp, (const uint8_t *)hreq, std::strlen(hreq)));
    char hresp[512] = {};
#ifdef _WIN32
    int hr = recv(m_tcp, hresp, sizeof(hresp) - 1, 0);
#else
    int hr = (int)recv(m_tcp, hresp, sizeof(hresp) - 1, 0);
#endif
    ASSERT_GT(hr, 0);
    EXPECT_NE(std::strstr(hresp, "200 OK"), nullptr);
    EXPECT_NE(std::strstr(hresp, "\"status\":\"ok\""), nullptr);

    ash_sock_close(m_tcp);
    ash_sock_close(c_tcp);
    ash_sock_close(c_udp_sig);
    ash_sock_close(h_udp);
    ash_server_destroy(rl_srv);
    ash_server_destroy(id_srv);
}

TEST_F(ServerEnv, WolRelayVerifiesTargetSubnetSelectsSamePublicIpNeighborAndEnforcesTokenAndRateLimit) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip      = "127.0.0.1";
    cfg.udp_port     = 0u;
    cfg.host_ttl_sec = 1ULL;

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));

    struct sockaddr_in srv_sa;
    std::memset(&srv_sa, 0, sizeof(srv_sa));
    srv_sa.sin_family      = AF_INET;
    srv_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv_sa.sin_port        = htons(ash_server_udp_port(srv));

    uint16_t pa = 0u, pb = 0u, pc = 0u, pd = 0u, pcli = 0u;
    ash_sock_t sock_a   = open_blocking_udp(&pa);
    ash_sock_t sock_b   = open_blocking_udp(&pb);
    ash_sock_t sock_c   = open_blocking_udp(&pc);
    ash_sock_t sock_d   = open_blocking_udp(&pd);
    ash_sock_t sock_cli = open_blocking_udp(&pcli);
    ASSERT_NE(sock_a, ASH_INVALID_SOCK);
    ASSERT_NE(sock_b, ASH_INVALID_SOCK);
    ASSERT_NE(sock_c, ASH_INVALID_SOCK);
    ASSERT_NE(sock_d, ASH_INVALID_SOCK);
    ASSERT_NE(sock_cli, ASH_INVALID_SOCK);

    auto send_reg = [&](ash_sock_t s, const char *name, const char *cand, uint8_t flags, ash_rdv1_msg_t *out_ok) {
        ash_rdv1_msg_t reg;
        std::memset(&reg, 0, sizeof(reg));
        reg.type       = ASH_RDV1_REG;
        reg.host_flags = flags;
        std::strcpy(reg.name, name);
        reg.ncand = 1u;
        ASSERT_TRUE(ash_ep_parse(cand, 0u, &reg.cand[0]));
        uint8_t buf[256], rx[256];
        size_t n = ash_rdv1_build(buf, sizeof(buf), &reg);
        ASSERT_GT(n, 0u);
        ASSERT_EQ((int)sendto(s, (const char *)buf, (ash_io_len_t)n, 0,
                              (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);
        int r = (int)recvfrom(s, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
        ASSERT_GT(r, 0);
        ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, out_ok));
        EXPECT_EQ(out_ok->type, ASH_RDV1_REG_OK);
    };

    /* 1. Register B (192.168.10.50/24), A (192.168.10.12/24), C (192.168.20.9/24), D (10.88.0.50/24) */
    ash_rdv1_msg_t ok_a, ok_b, ok_c, ok_d;
    send_reg(sock_b, "wol-b", "192.168.10.50:44100", ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_b);
    EXPECT_NE((uint32_t)(ok_b.host_flags & ASH_SRVF_WOL), 0u);
    send_reg(sock_a, "wol-a", "192.168.10.12:44100", ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_a);
    send_reg(sock_c, "wol-c", "192.168.20.9:44100",  ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_c);
    send_reg(sock_d, "wol-d", "10.88.0.50:44100",    ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_d);

    /* Legacy host without ASH_HF_WOL_OK gets legacy REG_OK without ASH_SRVF_WOL */
    uint16_t pleg = 0u;
    ash_sock_t sock_leg = open_blocking_udp(&pleg);
    ASSERT_NE(sock_leg, ASH_INVALID_SOCK);
    ash_rdv1_msg_t ok_leg;
    send_reg(sock_leg, "wol-legacy", "192.168.10.99:44100", ASH_HF_DTLS_READY, &ok_leg);
    EXPECT_EQ((uint32_t)(ok_leg.host_flags & ASH_SRVF_WOL), 0u);

    uint8_t tok_b[ASH_WOL_TOK_LEN], ver_b[ASH_SHA256_BYTES];
    uint8_t tok_d[ASH_WOL_TOK_LEN], ver_d[ASH_SHA256_BYTES];
    for (size_t i = 0u; i < ASH_WOL_TOK_LEN; ++i) {
        tok_b[i] = (uint8_t)(0x10u + i);
        tok_d[i] = (uint8_t)(0x70u + i);
    }
    ash_sha256(tok_b, sizeof(tok_b), ver_b);
    ash_sha256(tok_d, sizeof(tok_d), ver_d);

    auto send_wol_reg = [&](ash_sock_t s, const char *name, const uint8_t *ver, uint32_t req) {
        ash_rdv1_msg_t wr;
        std::memset(&wr, 0, sizeof(wr));
        wr.type        = ASH_RDV1_WOL_REG;
        wr.req         = req;
        wr.wol_enabled = 1u;
        wr.wol_prefix  = 24u;
        std::strcpy(wr.name, name);
        std::memcpy(wr.wol_verifier, ver, ASH_WOL_VERIFIER_LEN);
        uint8_t buf[128], rx[128];
        size_t n = ash_rdv1_build(buf, sizeof(buf), &wr);
        ASSERT_GT(n, 0u);
        ASSERT_EQ((int)sendto(s, (const char *)buf, (ash_io_len_t)n, 0,
                              (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);
        int r = (int)recvfrom(s, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
        ASSERT_GT(r, 0);
        ash_rdv1_msg_t ok;
        ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &ok));
        EXPECT_EQ(ok.type, ASH_RDV1_WOL_REG_OK);
        EXPECT_EQ(ok.req, req);
    };
    send_wol_reg(sock_b, "wol-b", ver_b, 1u);
    send_wol_reg(sock_d, "wol-d", ver_d, 2u);

    /* 2. Keep A & C online across B and D's 1 s TTL expiration */
    for (int round = 0; round < 3; ++round) {
        std::this_thread::sleep_for(std::chrono::milliseconds(450));
        send_reg(sock_a, "wol-a", "192.168.10.12:44100", ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_a);
        send_reg(sock_c, "wol-c", "192.168.20.9:44100",  ASH_HF_DTLS_READY | ASH_HF_WOL_OK, &ok_c);
    }

    const uint8_t mac_b[6] = { 0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u };
    auto send_wol_req = [&](const char *name, const uint8_t ip4[4], const uint8_t tok[ASH_WOL_TOK_LEN],
                            uint32_t req, ash_rdv1_msg_t *out_ack) {
        ash_rdv1_msg_t rq;
        std::memset(&rq, 0, sizeof(rq));
        rq.type       = ASH_RDV1_WOL_REQ;
        rq.req        = req;
        rq.wol_prefix = 24u;
        std::strcpy(rq.name, name);
        std::memcpy(rq.wol_mac, mac_b, 6u);
        std::memcpy(rq.wol_ip, ip4, 4u);
        std::memcpy(rq.wol_tok, tok, ASH_WOL_TOK_LEN);
        uint8_t buf[128], rx[128];
        size_t n = ash_rdv1_build(buf, sizeof(buf), &rq);
        ASSERT_GT(n, 0u);
        ASSERT_EQ((int)sendto(sock_cli, (const char *)buf, (ash_io_len_t)n, 0,
                              (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)n);
        int r = (int)recvfrom(sock_cli, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
        ASSERT_GT(r, 0);
        ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, out_ack));
        EXPECT_EQ(out_ack->type, ASH_RDV1_WOL_ACK);
        EXPECT_EQ(out_ack->req, req);
    };

    const uint8_t ip_forged[4] = { 192u, 168u, 20u, 50u };
    const uint8_t ip_real[4]   = { 192u, 168u, 10u, 50u };
    const uint8_t ip_d[4]      = { 10u,  88u,  0u,  50u };
    ash_rdv1_msg_t ack;

    /* (i) Valid token but forged other subnet 192.168.20.50 -> rejected vs B's cand[], C receives nothing */
    send_wol_req("wol-b", ip_forged, tok_b, 10u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_DISABLED_OR_UNAUTH);
    EXPECT_EQ(ack.wol_relayed, 0u);

    /* (ii) Wrong wol_tok -> rejected */
    uint8_t bad_tok[ASH_WOL_TOK_LEN];
    std::memcpy(bad_tok, tok_b, sizeof(bad_tok));
    bad_tok[0] ^= 0xFFu;
    send_wol_req("wol-b", ip_real, bad_tok, 11u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_DISABLED_OR_UNAUTH);
    EXPECT_EQ(ack.wol_relayed, 0u);

    /* (iii) Valid token + matching 192.168.10.50/24 -> dispatches WOL_PUSH ONLY to A */
    send_wol_req("wol-b", ip_real, tok_b, 12u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_DISPATCHED);
    EXPECT_EQ(ack.wol_relayed, 1u);

    uint8_t push_rx[64];
    int pr = (int)recvfrom(sock_a, (char *)push_rx, (ash_io_len_t)sizeof(push_rx), 0, nullptr, nullptr);
    ASSERT_EQ(pr, 17);
    ash_rdv1_msg_t push;
    ASSERT_TRUE(ash_rdv1_parse(push_rx, (size_t)pr, &push));
    EXPECT_EQ(push.type, ASH_RDV1_WOL_PUSH);
    EXPECT_EQ(std::memcmp(push.wol_mac, mac_b, 6u), 0);
    EXPECT_EQ(std::memcmp(push.wol_ip, ip_real, 4u), 0);
    EXPECT_EQ(push.wol_prefix, 24u);

    /* Verify C received zero packets (use short poll timeout) */
#ifdef _WIN32
    DWORD short_tv = 80;
    setsockopt(sock_c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&short_tv, sizeof(short_tv));
#else
    struct timeval short_tv = { 0, 80000 };
    setsockopt(sock_c, SOL_SOCKET, SO_RCVTIMEO, &short_tv, sizeof(short_tv));
#endif
    EXPECT_LT((int)recvfrom(sock_c, (char *)push_rx, (ash_io_len_t)sizeof(push_rx), 0, nullptr, nullptr), 0);

    /* (iv) 2nd and 3rd dispatch succeed; 4th hits per-target 3/min rate limit */
    send_wol_req("wol-b", ip_real, tok_b, 13u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_DISPATCHED);
    send_wol_req("wol-b", ip_real, tok_b, 14u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_DISPATCHED);
    send_wol_req("wol-b", ip_real, tok_b, 15u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_RATE_LIMITED);
    EXPECT_EQ(ack.wol_relayed, 0u);

    /* (v) Offline target D (10.88.0.50/24) has no same-subnet neighbor online -> ASH_WOL_NO_NEIGHBOR */
    send_wol_req("wol-d", ip_d, tok_d, 16u, &ack);
    EXPECT_EQ(ack.wol_status, (uint8_t)ASH_WOL_NO_NEIGHBOR);
    EXPECT_EQ(ack.wol_relayed, 0u);

    /* (vi) Repeated unauthorized WOL_REQ accumulates ip_guard strikes until source IP is blocked */
#ifdef _WIN32
    DWORD cli_short_tv = 80;
    setsockopt(sock_cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&cli_short_tv, sizeof(cli_short_tv));
#else
    struct timeval cli_short_tv = { 0, 80000 };
    setsockopt(sock_cli, SOL_SOCKET, SO_RCVTIMEO, &cli_short_tv, sizeof(cli_short_tv));
#endif
    bool blocked = false;
    for (uint32_t k = 0u; k < (cfg.ip_max_strikes + 4u); ++k) {
        ash_rdv1_msg_t bad_rq;
        std::memset(&bad_rq, 0, sizeof(bad_rq));
        bad_rq.type       = ASH_RDV1_WOL_REQ;
        bad_rq.req        = 100u + k;
        bad_rq.wol_prefix = 24u;
        std::strcpy(bad_rq.name, "wol-b");
        std::memcpy(bad_rq.wol_mac, mac_b, 6u);
        std::memcpy(bad_rq.wol_ip, ip_real, 4u);
        std::memcpy(bad_rq.wol_tok, bad_tok, ASH_WOL_TOK_LEN);
        uint8_t bbuf[128], brx[128];
        size_t bn = ash_rdv1_build(bbuf, sizeof(bbuf), &bad_rq);
        ASSERT_GT(bn, 0u);
        ASSERT_EQ((int)sendto(sock_cli, (const char *)bbuf, (ash_io_len_t)bn, 0,
                              (const struct sockaddr *)&srv_sa, sizeof(srv_sa)), (int)bn);
        int br = (int)recvfrom(sock_cli, (char *)brx, (ash_io_len_t)sizeof(brx), 0, nullptr, nullptr);
        if (br < 0) {
            blocked = true;
            break;
        }
        ash_rdv1_msg_t back;
        ASSERT_TRUE(ash_rdv1_parse(brx, (size_t)br, &back));
        EXPECT_EQ(back.wol_status, (uint8_t)ASH_WOL_DISABLED_OR_UNAUTH);
    }
    EXPECT_TRUE(blocked);

    ash_sock_close(sock_leg);
    ash_sock_close(sock_cli);
    ash_sock_close(sock_d);
    ash_sock_close(sock_c);
    ash_sock_close(sock_b);
    ash_sock_close(sock_a);
    ash_server_destroy(srv);
}

TEST_F(ServerEnv, ServerKeyPinningRejectsBadKeyAndSignsReplies) {
    uint8_t seed[ASH_ED25519_SEED_LEN], pub[ASH_ED25519_PUB_LEN], sec[ASH_ED25519_SEC_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(seed, pub));
    ash_ed25519_keypair(seed, pub, sec);

    uint8_t bad_seed[ASH_ED25519_SEED_LEN], bad_pub[ASH_ED25519_PUB_LEN], bad_sec[ASH_ED25519_SEC_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(bad_seed, bad_pub));
    ash_ed25519_keypair(bad_seed, bad_pub, bad_sec);

    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip            = "127.0.0.1";
    cfg.udp_port           = 0u;
    cfg.has_server_key     = true;
    cfg.require_server_key = true;
    std::memcpy(cfg.server_seed, seed, sizeof(seed));

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const struct sockaddr_in sa = loopback_to(ash_server_udp_port(srv));
    ash_sock_t c = open_blocking_udp(nullptr);
    ASSERT_NE(c, ASH_INVALID_SOCK);

    ash_rdv1_msg_t nt, got;
    std::memset(&nt, 0, sizeof(nt));
    nt.type = ASH_RDV1_NAT_TEST;
    nt.req  = 77u;

    uint8_t buf[512], rx[512];
    const uint8_t nonce[ASH_SKEY_NONCE_LEN] = { 1u, 3u, 5u, 7u, 9u, 11u, 13u, 15u };
    size_t n = ash_rdv1_build_signed_req(buf, sizeof(buf), &nt, bad_pub, nonce);
    ASSERT_GT(n, 0u);
    ASSERT_EQ((int)sendto(c, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&sa, sizeof(sa)), (int)n);
    int r = (int)recvfrom(c, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, 6);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    EXPECT_EQ(got.type, (uint8_t)ASH_RDV1_BAD_KEY);
    EXPECT_EQ(got.req, 77u);

    n = ash_rdv1_build_signed_req(buf, sizeof(buf), &nt, pub, nonce);
    ASSERT_GT(n, 0u);
    ASSERT_EQ((int)sendto(c, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&sa, sizeof(sa)), (int)n);
    r = (int)recvfrom(c, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    EXPECT_EQ(got.type, (uint8_t)ASH_RDV1_NAT_OK);
    EXPECT_EQ(got.has_skey_rsp, 1u);
    EXPECT_TRUE(ash_skey_verify(pub, nonce, rx, got.skey_prefix_len, got.skey_sig));

    /* REG without F1_REQ using wrong key echoes nonce[0..3] in BAD_KEY.req */
    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type  = ASH_RDV1_REG;
    reg.ncand = 1u;
    std::strcpy(reg.name, "badkey-host");
    ASSERT_TRUE(ash_ep_parse("127.0.0.1:44100", 0u, &reg.cand[0]));
    n = ash_rdv1_build_signed_req(buf, sizeof(buf), &reg, bad_pub, nonce);
    ASSERT_GT(n, 0u);
    ASSERT_EQ((int)sendto(c, (const char *)buf, (ash_io_len_t)n, 0,
                          (const struct sockaddr *)&sa, sizeof(sa)), (int)n);
    r = (int)recvfrom(c, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, 6);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    EXPECT_EQ(got.type, (uint8_t)ASH_RDV1_BAD_KEY);
    EXPECT_EQ(got.req, ash_get_be32(nonce));

    ash_sock_close(c);
    ash_server_destroy(srv);
}

/* A wrong 0xE3 tag is a violation strike (A1-01 §5 step 1), so a source that keeps sending one is blocked after
 * ip_max_strikes. A right tag, and an untagged request an old client sends to a --require-key server, are not. */
TEST_F(ServerEnv, WrongSkeyTagIsAStrikeAndRepeatedOnesBlockTheSource) {
    uint8_t seed[ASH_ED25519_SEED_LEN], pub[ASH_ED25519_PUB_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(seed, pub));
    uint8_t bad_seed[ASH_ED25519_SEED_LEN], bad_pub[ASH_ED25519_PUB_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(bad_seed, bad_pub));

    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip            = "127.0.0.1";
    cfg.udp_port           = 0u;
    cfg.has_server_key     = true;
    cfg.require_server_key = true;
    std::memcpy(cfg.server_seed, seed, sizeof(seed));
    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    const struct sockaddr_in sa = loopback_to(ash_server_udp_port(srv));
    ash_sock_t c = open_blocking_udp(nullptr);
    ASSERT_NE(c, ASH_INVALID_SOCK);
    set_wait_ms(c, 3000u);

    const uint8_t nonce[ASH_SKEY_NONCE_LEN] = { 2u, 4u, 6u, 8u, 10u, 12u, 14u, 16u };
    /* Reply type of one NAT_TEST signed for `key` (nullptr: no tag at all); -1 when the server stays silent */
    const auto ask = [&](const uint8_t *key) -> int {
        uint8_t buf[512];
        const ash_rdv1_msg_t nt = nat_test(77u, 0u, 0u);
        const size_t n = (key != nullptr) ? ash_rdv1_build_signed_req(buf, sizeof(buf), &nt, key, nonce)
                                          : ash_rdv1_build(buf, sizeof(buf), &nt);
        if ((n == 0u) ||
            ((int)sendto(c, (const char *)buf, (ash_io_len_t)n, 0, (const struct sockaddr *)&sa, sizeof(sa)) != (int)n)) {
            return -2;
        }
        ash_rdv1_msg_t got;
        return (recv_v1(c, &got) != 0u) ? (int)got.type : -1;
    };

    for (uint32_t i = 0u; i < (2u * cfg.ip_max_strikes); ++i) {
        ASSERT_EQ(ask(nullptr), (int)ASH_RDV1_BAD_KEY) << "untagged " << i;
    }
    for (uint32_t i = 0u; i < (2u * cfg.ip_max_strikes); ++i) {
        ASSERT_EQ(ask(pub), (int)ASH_RDV1_NAT_OK) << "right tag " << i;
    }

    for (uint32_t i = 0u; i < cfg.ip_max_strikes; ++i) {
        ASSERT_EQ(ask(bad_pub), (int)ASH_RDV1_BAD_KEY) << "wrong tag " << i;
    }
    set_wait_ms(c, 300u);
    EXPECT_EQ(ask(pub), -1) << "source still served after ip_max_strikes wrong tags";

    ash_sock_close(c);
    ash_server_destroy(srv);
}

namespace {

bool ws_client_upgrade(ash_sock_t s, const char *extra_hdr) {
    char req[512];
    int rn = std::snprintf(req, sizeof(req),
                           "GET /ws HTTP/1.1\r\n"
                           "Host: 127.0.0.1\r\n"
                           "Upgrade: websocket\r\n"
                           "Connection: Upgrade\r\n"
                           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                           "Sec-WebSocket-Version: 13\r\n%s\r\n",
                           extra_hdr ? extra_hdr : "");
    if (rn <= 0 || !send_all_tcp(s, (const uint8_t *)req, (size_t)rn)) return false;

    char resp[512];
    size_t got = 0u;
    while (got + 1u < sizeof(resp)) {
#ifdef _WIN32
        int r = recv(s, resp + got, 1, 0);
#else
        int r = (int)recv(s, resp + got, 1u, 0);
#endif
        if (r <= 0) return false;
        got += (size_t)r;
        resp[got] = '\0';
        if (std::strstr(resp, "\r\n\r\n") != nullptr) break;
    }
    return std::strstr(resp, "HTTP/1.1 101") != nullptr &&
           std::strstr(resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != nullptr;
}

bool ws_send_cli_frame(ash_sock_t s, uint8_t opcode, const uint8_t *pl, size_t plen) {
    uint8_t wire[8u + ASH_MAX_FRAME_PAYLOAD];
    size_t n = 0u;
    wire[n++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (plen <= 125u) {
        wire[n++] = (uint8_t)(0x80u | plen);
    } else {
        wire[n++] = 0x80u | 126u;
        ash_put_be16(wire + n, (uint16_t)plen);
        n += 2u;
    }
    const uint8_t mask[4] = { 0x12u, 0x34u, 0x56u, 0x78u };
    std::memcpy(wire + n, mask, 4u);
    n += 4u;
    for (size_t i = 0u; i < plen; ++i) {
        wire[n++] = (uint8_t)(pl[i] ^ mask[i & 3u]);
    }
    return send_all_tcp(s, wire, n);
}

bool ws_recv_srv_frame(ash_sock_t s, uint8_t *out_op, uint8_t *out_pl, size_t cap, size_t *out_len) {
    uint8_t h[2];
    if (!recv_exact_tcp(s, h, 2u)) return false;
    *out_op = (uint8_t)(h[0] & 0x0Fu);
    if ((h[1] & 0x80u) != 0u) return false; /* server->client must be unmasked */
    size_t plen = (size_t)(h[1] & 0x7Fu);
    if (plen == 126u) {
        uint8_t ext[2];
        if (!recv_exact_tcp(s, ext, 2u)) return false;
        plen = (size_t)ash_get_be16(ext);
    } else if (plen == 127u) {
        return false;
    }
    if (plen > cap) return false;
    if (plen > 0u && !recv_exact_tcp(s, out_pl, plen)) return false;
    *out_len = plen;
    return true;
}

} /* namespace */

TEST_F(ServerEnv, WebSocketToUdpAndWebSocketToWebSocketRelay) {
    ash_server_cfg_t cfg;
    ash_server_cfg_defaults(&cfg);
    cfg.bind_ip  = "127.0.0.1";
    cfg.udp_port = 0u;
    cfg.tcp_port = 65535u;
    cfg.ws_port  = 65535u;

    ash_server_t *srv = ash_server_create(&cfg);
    ASSERT_NE(srv, nullptr);
    ASSERT_TRUE(ash_server_start(srv));
    ASSERT_NE(ash_server_tcp_port(srv), 0u);
    ASSERT_NE(ash_server_ws_port(srv), 0u);

    const struct sockaddr_in udp_sa = loopback_to(ash_server_udp_port(srv));

    /* 1. Host connects via RFC 6455 WebSocket on tcp_port (shared port auto-detect) */
    ash_sock_t h_ws = connect_blocking_tcp(ash_server_tcp_port(srv));
    ASSERT_NE(h_ws, ASH_INVALID_SOCK);
    ASSERT_TRUE(ws_client_upgrade(h_ws, nullptr));

    /* Ping -> Pong check */
    const uint8_t ping_pl[4] = { 'p', 'i', 'n', 'g' };
    ASSERT_TRUE(ws_send_cli_frame(h_ws, 0x9u, ping_pl, sizeof(ping_pl)));
    uint8_t op = 0u, rx_pl[ASH_MAX_FRAME_PAYLOAD];
    size_t rx_len = 0u;
    ASSERT_TRUE(ws_recv_srv_frame(h_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    EXPECT_EQ(op, 0x0Au);
    ASSERT_EQ(rx_len, sizeof(ping_pl));
    EXPECT_EQ(std::memcmp(rx_pl, ping_pl, sizeof(ping_pl)), 0);

    ash_rdv1_msg_t reg;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK;
    reg.ncand      = 1u;
    std::strcpy(reg.name, "ws-host-01");
    ASSERT_TRUE(ash_ep_parse("127.0.0.1:44100", 0u, &reg.cand[0]));
    uint8_t pkt[512];
    size_t rn = ash_rdv1_build(pkt, sizeof(pkt), &reg);
    ASSERT_GT(rn, 0u);
    ASSERT_TRUE(ws_send_cli_frame(h_ws, 0x2u, pkt, rn));
    ASSERT_TRUE(ws_recv_srv_frame(h_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    EXPECT_EQ(op, 0x02u);
    ash_rdv1_msg_t reg_ok;
    ASSERT_TRUE(ash_rdv1_parse(rx_pl, rx_len, &reg_ok));
    EXPECT_EQ(reg_ok.type, ASH_RDV1_REG_OK);

    /* 2. UDP Client LOOKUP -> heterogenous WS <-> UDP 200-packet zero-loss relay */
    ash_sock_t c_udp = open_blocking_udp(nullptr);
    ASSERT_NE(c_udp, ASH_INVALID_SOCK);
    ash_rdv1_msg_t lk;
    std::memset(&lk, 0, sizeof(lk));
    lk.type  = ASH_RDV1_LOOKUP;
    lk.req   = 4242u;
    lk.ncand = 1u;
    std::strcpy(lk.name, "ws-host-01");
    ASSERT_TRUE(ash_ep_parse("127.0.0.1:44199", 0u, &lk.cand[0]));
    size_t ln = ash_rdv1_build(pkt, sizeof(pkt), &lk);
    ASSERT_GT(ln, 0u);
    ASSERT_EQ((int)sendto(c_udp, (const char *)pkt, (ash_io_len_t)ln, 0,
                          (const struct sockaddr *)&udp_sa, sizeof(udp_sa)), (int)ln);

    uint8_t udp_rx[ASH_MAX_FRAME_PAYLOAD];
    int ur = (int)recvfrom(c_udp, (char *)udp_rx, (ash_io_len_t)sizeof(udp_rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ash_rdv1_msg_t conn_c, inc_h;
    ASSERT_TRUE(ash_rdv1_parse(udp_rx, (size_t)ur, &conn_c));
    EXPECT_EQ(conn_c.type, ASH_RDV1_CONN);

    ASSERT_TRUE(ws_recv_srv_frame(h_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    ASSERT_TRUE(ash_rdv1_parse(rx_pl, rx_len, &inc_h));
    EXPECT_EQ(inc_h.type, ASH_RDV1_INCOMING);

    uint8_t rframe[512];
    for (uint32_t seq = 0u; seq < 200u; ++seq) {
        uint8_t payload[24];
        std::memset(payload, 0xA5, sizeof(payload));
        ash_put_be32(payload, seq);
        size_t rlen = ash_relay_wrap(rframe, sizeof(rframe), conn_c.sess, conn_c.tok, payload, sizeof(payload));
        ASSERT_EQ((int)sendto(c_udp, (const char *)rframe, (ash_io_len_t)rlen, 0,
                              (const struct sockaddr *)&udp_sa, sizeof(udp_sa)), (int)rlen);
        ASSERT_TRUE(ws_recv_srv_frame(h_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
        EXPECT_EQ(op, 0x02u);
        uint32_t osess = 0u, otok = 99u;
        size_t opl = ash_relay_unwrap(rx_pl, rx_len, &osess, &otok);
        ASSERT_EQ(opl, sizeof(payload));
        EXPECT_EQ(ash_get_be32(rx_pl + ASH_RELAY_HDR_BYTES), seq);
    }

    /* 3. WebSocket Client on dedicated ws_port + trusted X-Real-IP + WS <-> WS 200 packets */
    ash_sock_t c_ws = connect_blocking_tcp(ash_server_ws_port(srv));
    ASSERT_NE(c_ws, ASH_INVALID_SOCK);
    ASSERT_TRUE(ws_client_upgrade(c_ws, "X-Real-IP: 198.51.100.77\r\n"));

    ash_rdv1_msg_t nt;
    std::memset(&nt, 0, sizeof(nt));
    nt.type = ASH_RDV1_NAT_TEST;
    nt.req  = 91u;
    size_t nn = ash_rdv1_build(pkt, sizeof(pkt), &nt);
    ASSERT_TRUE(ws_send_cli_frame(c_ws, 0x2u, pkt, nn));
    ASSERT_TRUE(ws_recv_srv_frame(c_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    ash_rdv1_msg_t nat_ok;
    ASSERT_TRUE(ash_rdv1_parse(rx_pl, rx_len, &nat_ok));
    EXPECT_EQ(nat_ok.type, ASH_RDV1_NAT_OK);
    EXPECT_EQ(nat_ok.ncand, 1u);
    EXPECT_EQ(nat_ok.cand[0].fam, 4u);
    EXPECT_EQ(nat_ok.cand[0].ip[0], 198u);
    EXPECT_EQ(nat_ok.cand[0].ip[3], 77u);

    lk.req = 4243u;
    ln = ash_rdv1_build(pkt, sizeof(pkt), &lk);
    ASSERT_TRUE(ws_send_cli_frame(c_ws, 0x2u, pkt, ln));
    ASSERT_TRUE(ws_recv_srv_frame(c_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    ASSERT_TRUE(ash_rdv1_parse(rx_pl, rx_len, &conn_c));
    EXPECT_EQ(conn_c.type, ASH_RDV1_CONN);

    ASSERT_TRUE(ws_recv_srv_frame(h_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    ASSERT_TRUE(ash_rdv1_parse(rx_pl, rx_len, &inc_h));
    EXPECT_EQ(inc_h.type, ASH_RDV1_INCOMING);

    for (uint32_t seq = 0u; seq < 200u; ++seq) {
        uint8_t payload[24];
        std::memset(payload, 0x5A, sizeof(payload));
        ash_put_be32(payload, seq);
        size_t rlen = ash_relay_wrap(rframe, sizeof(rframe), inc_h.sess, inc_h.tok, payload, sizeof(payload));
        ASSERT_TRUE(ws_send_cli_frame(h_ws, 0x2u, rframe, rlen));
        ASSERT_TRUE(ws_recv_srv_frame(c_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
        EXPECT_EQ(op, 0x02u);
        uint32_t osess = 0u, otok = 99u;
        size_t opl = ash_relay_unwrap(rx_pl, rx_len, &osess, &otok);
        ASSERT_EQ(opl, sizeof(payload));
        EXPECT_EQ(ash_get_be32(rx_pl + ASH_RELAY_HDR_BYTES), seq);
    }

    /* Close frame ack */
    ASSERT_TRUE(ws_send_cli_frame(c_ws, 0x8u, nullptr, 0u));
    ASSERT_TRUE(ws_recv_srv_frame(c_ws, &op, rx_pl, sizeof(rx_pl), &rx_len));
    EXPECT_EQ(op, 0x08u);

    ash_sock_close(c_ws);
    ash_sock_close(c_udp);
    ash_sock_close(h_ws);
    ash_server_destroy(srv);
}

/* Relay cluster (12-13): an all-in-one server tells an endpoint holding one of a session's tokens which other relay
 * nodes of its cluster exist, and those nodes carry that very session: the tokens come from the shared cluster key,
 * so a node hydrates the session from its first relay packet. Node B announces its address; node C only its port
 * (the ID server takes the address its heartbeat comes from). Bad tokens get no answer; answers never outgrow requests. */
TEST_F(ServerEnv, V1RelayClusterListsOtherNodesThatCarryTheSameSession) {
    uint8_t cluster_secret[32];
    std::memset(cluster_secret, 0x5A, sizeof(cluster_secret));

    ash_server_cfg_t a_cfg;
    ash_server_cfg_defaults(&a_cfg);
    a_cfg.bind_ip  = "127.0.0.1";
    a_cfg.udp_port = 0u;
    std::memcpy(a_cfg.cluster_secret, cluster_secret, 32u);
    ash_server_t *a = ash_server_create(&a_cfg);
    ASSERT_NE(a, nullptr);
    ASSERT_TRUE(ash_server_start(a));

    ash_server_t *nodes[2] = { nullptr, nullptr };
    for (int i = 0; i < 2; ++i) {
        ash_server_cfg_t c;
        ash_server_cfg_defaults(&c);
        c.mode     = ASH_MODE_RELAY;
        c.bind_ip  = "127.0.0.1";
        c.udp_port = 0u;
        c.node_id  = (i == 0) ? 20u : 30u;
        std::memcpy(c.cluster_secret, cluster_secret, 32u);
        c.upstream_id_ep.fam   = 4u;
        c.upstream_id_ep.proto = 17u;
        c.upstream_id_ep.port  = ash_server_udp_port(a);
        c.upstream_id_ep.ip[0] = 127u; c.upstream_id_ep.ip[3] = 1u;
        if (i == 0) {
            c.public_udp_ep.fam = 4u; c.public_udp_ep.proto = 17u;
            c.public_udp_ep.ip[0] = 127u; c.public_udp_ep.ip[3] = 1u;
        }
        nodes[i] = ash_server_create(&c);
        ASSERT_NE(nodes[i], nullptr);
        ASSERT_TRUE(ash_server_start(nodes[i]));
    }
    char mtext[2048];
    for (int w = 0; w < 50; ++w) {
        ash_server_format_metrics(a, mtext, sizeof(mtext));
        if (std::strstr(mtext, "ash_healthy_relay_nodes 2") != nullptr) break;
        ash_sleep_ms(30u);
    }
    ash_server_format_metrics(a, mtext, sizeof(mtext));
    ASSERT_NE(std::strstr(mtext, "ash_healthy_relay_nodes 2"), nullptr);

    const auto sa_of = [](uint16_t port) {
        struct sockaddr_in sa;
        std::memset(&sa, 0, sizeof(sa));
        sa.sin_family      = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port        = htons(port);
        return sa;
    };
    const struct sockaddr_in a_sa = sa_of(ash_server_udp_port(a));
    const struct sockaddr_in b_sa = sa_of(ash_server_udp_port(nodes[0]));
    ash_sock_t h_sock = open_blocking_udp(nullptr);
    ash_sock_t c_sock = open_blocking_udp(nullptr);
    ASSERT_NE(h_sock, ASH_INVALID_SOCK);
    ASSERT_NE(c_sock, ASH_INVALID_SOCK);
    uint8_t buf[512], rx[512];
    const auto send_raw = [&](ash_sock_t s, const struct sockaddr_in &to, const uint8_t *b, size_t len) {
        return len > 0u && (int)sendto(s, (const char *)b, (ash_io_len_t)len, 0, (const struct sockaddr *)&to, sizeof(to)) == (int)len;
    };
    const auto send_msg = [&](ash_sock_t s, const ash_rdv1_msg_t &m) {
        return send_raw(s, a_sa, buf, ash_rdv1_build(buf, sizeof(buf), &m));
    };
    const auto receive = [&](ash_sock_t s) { return (int)recvfrom(s, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr); };

    ash_rdv1_msg_t reg, got;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK;
    std::strcpy(reg.name, "relay-cluster-host");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.50.10:44100", 0u, &reg.cand[0]));
    ASSERT_TRUE(send_msg(h_sock, reg));
    int r = receive(h_sock);
    ASSERT_GT(r, 0);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_NE((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);   /* a host learns that the server answers RELAYS_REQ */
    EXPECT_EQ((uint32_t)(got.host_flags & ASH_SRVF_WOL), 0u);

    ash_rdv1_msg_t lk;
    std::memset(&lk, 0, sizeof(lk));
    lk.type = ASH_RDV1_LOOKUP;
    lk.req  = 0x0BADCAFEu;
    std::strcpy(lk.name, "relay-cluster-host");
    ASSERT_TRUE(send_msg(c_sock, lk));
    r = receive(c_sock);
    ASSERT_GT(r, 0);
    ash_rdv1_msg_t conn;
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &conn));
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    r = receive(h_sock);
    ASSERT_GT(r, 0);
    ash_rdv1_msg_t inc;
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &inc));
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);
    ASSERT_EQ(inc.sess, conn.sess);

    /* the client asks with its token and a padded request: both nodes, in node id order */
    ash_rdv1_msg_t rq;
    std::memset(&rq, 0, sizeof(rq));
    rq.type    = ASH_RDV1_RELAYS_REQ;
    rq.req     = 0x5EED0001u;
    rq.sess    = conn.sess;
    rq.tok     = conn.tok;
    rq.pad_len = 120u;
    const size_t rq_len = ash_rdv1_build(buf, sizeof(buf), &rq);
    ASSERT_TRUE(send_msg(c_sock, rq));
    r = receive(c_sock);
    ASSERT_GT(r, 0);
    EXPECT_LE((size_t)r, rq_len);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.req, rq.req);
    EXPECT_EQ(got.sess, conn.sess);
    EXPECT_EQ(got.tok, 0u);
    ASSERT_EQ(got.ncand, 2u);
    EXPECT_EQ(got.cand[0].port, ash_server_udp_port(nodes[0]));
    EXPECT_EQ(got.cand[1].port, ash_server_udp_port(nodes[1]));
    EXPECT_EQ(got.cand[1].fam, 4u);                     /* node C's address comes from its heartbeat's source */
    EXPECT_EQ(got.cand[1].ip[0], 127u);
    EXPECT_EQ(got.cand[1].ip[3], 1u);

    /* the host asks with its own token: the same list */
    rq.req = 0x5EED0002u;
    rq.tok = inc.tok;
    ASSERT_TRUE(send_msg(h_sock, rq));
    r = receive(h_sock);
    ASSERT_GT(r, 0);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    ASSERT_EQ(got.ncand, 2u);
    EXPECT_EQ(got.cand[0].port, ash_server_udp_port(nodes[0]));

    /* an unpadded request gets the list cut until the answer is no longer than the request: here, empty */
    rq.req     = 0x5EED0003u;
    rq.pad_len = 0u;
    ASSERT_TRUE(send_msg(h_sock, rq));
    r = receive(h_sock);
    ASSERT_EQ(r, 15);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.req, 0x5EED0003u);
    EXPECT_EQ(got.ncand, 0u);

    /* no token of this session: no answer */
    rq.req     = 0x5EED0004u;
    rq.pad_len = 120u;
    rq.tok     = conn.tok ^ 0x10u;
    ASSERT_TRUE(send_msg(c_sock, rq));
    EXPECT_LE(receive(c_sock), 0);

    /* the session through node B: the host's first packet hydrates it there (nothing to forward yet), the client's goes
     * to the host, the host's answer to the client; the token is zeroed on the way as on any relay */
    const char *h1 = "HOST-PRIMES-NODE-B", *c1 = "CLIENT-OVER-NODE-B", *h2 = "HOST-ANSWERS-OVER-B";
    ASSERT_TRUE(send_raw(h_sock, b_sa, buf, ash_relay_wrap(buf, sizeof(buf), inc.sess, inc.tok, (const uint8_t *)h1, std::strlen(h1))));
    ash_sleep_ms(50u);
    size_t n = ash_relay_wrap(buf, sizeof(buf), conn.sess, conn.tok, (const uint8_t *)c1, std::strlen(c1));
    ASSERT_TRUE(send_raw(c_sock, b_sa, buf, n));
    r = receive(h_sock);
    ASSERT_EQ(r, (int)n);
    uint32_t rs = 0u, rt = 99u;
    size_t pl = ash_relay_unwrap(rx, (size_t)r, &rs, &rt);
    EXPECT_EQ(rs, conn.sess);
    EXPECT_EQ(rt, 0u);
    ASSERT_EQ(pl, std::strlen(c1));
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, c1, pl), 0);
    n = ash_relay_wrap(buf, sizeof(buf), inc.sess, inc.tok, (const uint8_t *)h2, std::strlen(h2));
    ASSERT_TRUE(send_raw(h_sock, b_sa, buf, n));
    r = receive(c_sock);
    ASSERT_EQ(r, (int)n);
    pl = ash_relay_unwrap(rx, (size_t)r, &rs, &rt);
    ASSERT_EQ(pl, std::strlen(h2));
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, h2, pl), 0);
    /* a forged token on node B goes nowhere */
    n = ash_relay_wrap(buf, sizeof(buf), conn.sess, conn.tok ^ 0x10u, (const uint8_t *)c1, std::strlen(c1));
    ASSERT_TRUE(send_raw(c_sock, b_sa, buf, n));
    EXPECT_LE(receive(h_sock), 0);

    ash_sock_close(c_sock);
    ash_sock_close(h_sock);
    ash_server_destroy(nodes[1]);
    ash_server_destroy(nodes[0]);
    ash_server_destroy(a);
}

TEST_F(ServerEnv, V1RelayClusterFiltersUdpOnlyNodesForTcpLegsRebindAndSkey) {
    uint8_t cluster_secret[32];
    std::memset(cluster_secret, 0x6B, sizeof(cluster_secret));
    uint8_t srv_seed[ASH_ED25519_SEED_LEN], srv_pub[ASH_ED25519_PUB_LEN];
    ASSERT_TRUE(ash_skey_generate_seed(srv_seed, srv_pub));

    ash_server_cfg_t a_cfg;
    ash_server_cfg_defaults(&a_cfg);
    a_cfg.mode               = ASH_MODE_ALL;
    a_cfg.bind_ip            = "127.0.0.1";
    a_cfg.udp_port           = 0u;
    a_cfg.tcp_port           = 65535u;
    a_cfg.has_server_key     = true;
    a_cfg.require_server_key = false;
    std::memcpy(a_cfg.server_seed, srv_seed, sizeof(srv_seed));
    std::memcpy(a_cfg.cluster_secret, cluster_secret, 32u);
    ash_server_t *a = ash_server_create(&a_cfg);
    ASSERT_NE(a, nullptr);
    ASSERT_TRUE(ash_server_start(a));
    ASSERT_NE(ash_server_tcp_port(a), 0u);

    ash_server_t *nodes[2] = { nullptr, nullptr };
    for (int i = 0; i < 2; ++i) {
        ash_server_cfg_t c;
        ash_server_cfg_defaults(&c);
        c.mode     = ASH_MODE_RELAY;
        c.bind_ip  = "127.0.0.1";
        c.udp_port = 0u;
        c.tcp_port = 0u; /* UDP-only relay nodes */
        c.node_id  = (i == 0) ? 20u : 30u;
        std::memcpy(c.cluster_secret, cluster_secret, 32u);
        c.upstream_id_ep.fam   = 4u;
        c.upstream_id_ep.proto = 17u;
        c.upstream_id_ep.port  = ash_server_udp_port(a);
        c.upstream_id_ep.ip[0] = 127u; c.upstream_id_ep.ip[3] = 1u;
        c.public_udp_ep.fam    = 4u; c.public_udp_ep.proto = 17u;
        c.public_udp_ep.ip[0]  = 127u; c.public_udp_ep.ip[3] = 1u;
        nodes[i] = ash_server_create(&c);
        ASSERT_NE(nodes[i], nullptr);
        ASSERT_TRUE(ash_server_start(nodes[i]));
    }

    char mtext[2048];
    for (int w = 0; w < 50; ++w) {
        ash_server_format_metrics(a, mtext, sizeof(mtext));
        if (std::strstr(mtext, "ash_healthy_relay_nodes 2") != nullptr) break;
        ash_sleep_ms(30u);
    }
    ash_server_format_metrics(a, mtext, sizeof(mtext));
    ASSERT_NE(std::strstr(mtext, "ash_healthy_relay_nodes 2"), nullptr);

    const struct sockaddr_in a_sa = loopback_to(ash_server_udp_port(a));
    const struct sockaddr_in b_sa = loopback_to(ash_server_udp_port(nodes[0]));
    const uint16_t a_tcp_port = ash_server_tcp_port(a);

    auto tcp_send_raw = [&](ash_sock_t s, const uint8_t *p, size_t plen) {
        uint8_t frame[5u + ASH_MAX_FRAME_PAYLOAD];
        size_t flen = ash_tcp_frame_encode(ASH_TCP_FRAME_RFC4571, p, plen, frame, sizeof(frame));
        return (flen > 0u) && send_all_tcp(s, frame, flen);
    };
    auto tcp_recv_v1 = [&](ash_sock_t s, ash_rdv1_msg_t *out) {
        uint8_t hl[2];
        if (!recv_exact_tcp(s, hl, 2u)) return false;
        size_t n = ((size_t)hl[0] << 8u) | hl[1];
        uint8_t p[512];
        if ((n == 0u) || (n > sizeof(p)) || !recv_exact_tcp(s, p, n)) return false;
        return ash_rdv1_parse(p, n, out);
    };

    uint8_t buf[512], rx[512];

    /* 1. Host registers over TCP -> REG_OK MUST NOT advertise ASH_SRVF_RELAYS; UDP client gets ncand==0 */
    ash_sock_t h_tcp = connect_blocking_tcp(a_tcp_port);
    ASSERT_NE(h_tcp, ASH_INVALID_SOCK);
    ash_sock_t c_udp = open_blocking_udp(nullptr);
    ASSERT_NE(c_udp, ASH_INVALID_SOCK);

    ash_rdv1_msg_t reg, got;
    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY | ASH_HF_CAP_OK | ASH_HF_WOL_OK;
    std::strcpy(reg.name, "r3-tcp-host");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.50.10:44100", 0u, &reg.cand[0]));
    size_t rn = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_GT(rn, 0u);
    ASSERT_TRUE(tcp_send_raw(h_tcp, buf, rn));
    ASSERT_TRUE(tcp_recv_v1(h_tcp, &got));
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_NE((uint32_t)(got.host_flags & ASH_SRVF_WOL), 0u);
    EXPECT_EQ((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);

    ash_rdv1_msg_t lk;
    std::memset(&lk, 0, sizeof(lk));
    lk.type = ASH_RDV1_LOOKUP;
    lk.req  = 0x1001u;
    std::strcpy(lk.name, "r3-tcp-host");
    ASSERT_TRUE(send_v1(c_udp, a_sa, lk));

    ash_rdv1_msg_t conn, inc;
    ASSERT_NE(recv_v1(c_udp, &conn), 0u);
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_TRUE(tcp_recv_v1(h_tcp, &inc));
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);
    EXPECT_EQ(inc.sess, conn.sess);

    ash_rdv1_msg_t rq;
    std::memset(&rq, 0, sizeof(rq));
    rq.type    = ASH_RDV1_RELAYS_REQ;
    rq.req     = 0x2001u;
    rq.sess    = conn.sess;
    rq.tok     = conn.tok;
    rq.pad_len = 80u;
    ASSERT_TRUE(send_v1(c_udp, a_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.req, 0x2001u);
    EXPECT_EQ(got.sess, conn.sess);
    EXPECT_EQ(got.ncand, 0u);

    /* Signed 0xE3/0xE4 RELAYS_REQ also returns ncand==0 with a valid 0xE4 signature */
    const uint8_t sk_nonce[ASH_SKEY_NONCE_LEN] = { 9u, 8u, 7u, 6u, 5u, 4u, 3u, 2u };
    rq.req = 0x2002u;
    size_t srq_len = ash_rdv1_build_signed_req(buf, sizeof(buf), &rq, srv_pub, sk_nonce);
    ASSERT_GT(srq_len, 0u);
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)srq_len, 0,
                          (const struct sockaddr *)&a_sa, sizeof(a_sa)), (int)srq_len);
    int r = (int)recvfrom(c_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(r, 0);
    ASSERT_TRUE(ash_rdv1_parse(rx, (size_t)r, &got));
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);
    EXPECT_EQ(got.has_skey_rsp, 1u);
    EXPECT_TRUE(ash_skey_verify(srv_pub, sk_nonce, rx, got.skey_prefix_len, got.skey_sig));

    /* 2. Host UDP + Client TCP: both client (over TCP) and host (over UDP) get ncand==0 */
    ash_sock_t h_udp = open_blocking_udp(nullptr);
    ash_sock_t c_tcp = connect_blocking_tcp(a_tcp_port);
    ASSERT_NE(h_udp, ASH_INVALID_SOCK);
    ASSERT_NE(c_tcp, ASH_INVALID_SOCK);

    std::memset(&reg, 0, sizeof(reg));
    reg.type       = ASH_RDV1_REG;
    reg.host_flags = ASH_HF_DTLS_READY;
    std::strcpy(reg.name, "r3-udp-host");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.50.11:44100", 0u, &reg.cand[0]));
    ASSERT_TRUE(send_v1(h_udp, a_sa, reg));
    ASSERT_NE(recv_v1(h_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_NE((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);

    std::memset(&lk, 0, sizeof(lk));
    lk.type = ASH_RDV1_LOOKUP;
    lk.req  = 0x1002u;
    std::strcpy(lk.name, "r3-udp-host");
    size_t ln = ash_rdv1_build(buf, sizeof(buf), &lk);
    ASSERT_TRUE(tcp_send_raw(c_tcp, buf, ln));
    ASSERT_TRUE(tcp_recv_v1(c_tcp, &conn));
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_NE(recv_v1(h_udp, &inc), 0u);
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);

    std::memset(&rq, 0, sizeof(rq));
    rq.type    = ASH_RDV1_RELAYS_REQ;
    rq.req     = 0x2003u;
    rq.sess    = conn.sess;
    rq.tok     = conn.tok;
    rq.pad_len = 80u;
    ln = ash_rdv1_build(buf, sizeof(buf), &rq);
    ASSERT_TRUE(tcp_send_raw(c_tcp, buf, ln));
    ASSERT_TRUE(tcp_recv_v1(c_tcp, &got));
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    rq.req = 0x2004u;
    rq.tok = inc.tok;
    ASSERT_TRUE(send_v1(h_udp, a_sa, rq));
    ASSERT_NE(recv_v1(h_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* 3. Happy path (both UDP) returns [B, C] and carries traffic; then Host re-registers over TCP -> ncand==0 */
    lk.req = 0x1003u;
    ASSERT_TRUE(send_v1(c_udp, a_sa, lk));
    ASSERT_NE(recv_v1(c_udp, &conn), 0u);
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_NE(recv_v1(h_udp, &inc), 0u);
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);

    rq.req = 0x2005u;
    rq.sess = conn.sess;
    rq.tok  = conn.tok;
    ASSERT_TRUE(send_v1(c_udp, a_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    ASSERT_EQ(got.ncand, 2u);
    EXPECT_EQ(got.cand[0].port, ash_server_udp_port(nodes[0]));
    EXPECT_EQ(got.cand[1].port, ash_server_udp_port(nodes[1]));

    const char *p_h = "R3-PRIME-B", *p_c = "R3-DATA-B";
    size_t wn = ash_relay_wrap(buf, sizeof(buf), inc.sess, inc.tok, (const uint8_t *)p_h, std::strlen(p_h));
    ASSERT_EQ((int)sendto(h_udp, (const char *)buf, (ash_io_len_t)wn, 0,
                          (const struct sockaddr *)&b_sa, sizeof(b_sa)), (int)wn);
    ash_sleep_ms(30u);
    wn = ash_relay_wrap(buf, sizeof(buf), conn.sess, conn.tok, (const uint8_t *)p_c, std::strlen(p_c));
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)wn, 0,
                          (const struct sockaddr *)&b_sa, sizeof(b_sa)), (int)wn);
    r = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_EQ(r, (int)wn);
    uint32_t os = 0u, ot = 99u;
    size_t opl = ash_relay_unwrap(rx, (size_t)r, &os, &ot);
    EXPECT_EQ(os, conn.sess);
    EXPECT_EQ(ot, 0u);
    ASSERT_EQ(opl, std::strlen(p_c));
    EXPECT_EQ(std::memcmp(rx + ASH_RELAY_HDR_BYTES, p_c, opl), 0);

    /* Host switches from UDP to TCP and re-registers -> same live session must stop advertising UDP-only relays */
    ash_sock_t h_tcp2 = connect_blocking_tcp(a_tcp_port);
    ASSERT_NE(h_tcp2, ASH_INVALID_SOCK);
    rn = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_TRUE(tcp_send_raw(h_tcp2, buf, rn));
    ASSERT_TRUE(tcp_recv_v1(h_tcp2, &got));
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_EQ((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);

    rq.req = 0x2006u;
    ASSERT_TRUE(send_v1(c_udp, a_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* 4. Boundary checks: unknown session -> Fail-Closed (ncand==0); wrong tok -> silence; unpadded 0xE3 -> silence */
    uint32_t fake_sess = ash_make_sess_id(ASH_TIER_FREE, 100u, 0x31337u);
    uint32_t fake_th = 0u, fake_tc = 0u;
    ash_derive_sess_tokens(cluster_secret, fake_sess, &fake_th, &fake_tc);
    rq.req     = 0x2007u;
    rq.sess    = fake_sess;
    rq.tok     = fake_tc;
    rq.pad_len = 80u;
    ASSERT_TRUE(send_v1(c_udp, a_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    set_wait_ms(c_udp, 150u);
    rq.req  = 0x2008u;
    rq.sess = conn.sess;
    rq.tok  = conn.tok ^ 0x55u;
    ASSERT_TRUE(send_v1(c_udp, a_sa, rq));
    EXPECT_EQ(recv_v1(c_udp, &got), 0u);

    rq.req     = 0x2009u;
    rq.tok     = conn.tok;
    rq.pad_len = 0u;
    srq_len = ash_rdv1_build_signed_req(buf, sizeof(buf), &rq, srv_pub, sk_nonce);
    ASSERT_GT(srq_len, 0u);
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)srq_len, 0,
                          (const struct sockaddr *)&a_sa, sizeof(a_sa)), (int)srq_len);
    EXPECT_EQ(recv_v1(c_udp, &got), 0u);

    ash_sock_close(h_tcp2);
    ash_sock_close(c_tcp);
    ash_sock_close(h_udp);
    ash_sock_close(c_udp);
    ash_sock_close(h_tcp);
    ash_server_destroy(nodes[1]);
    ash_server_destroy(nodes[0]);
    ash_server_destroy(a);
}

TEST_F(ServerEnv, IdModeAndLookupV2FilterUdpOnlyRelaysAndSupportTcpToUdpRecovery) {
    uint8_t cluster_secret[32];
    std::memset(cluster_secret, 0x4E, sizeof(cluster_secret));

    ash_server_cfg_t id_cfg;
    ash_server_cfg_defaults(&id_cfg);
    id_cfg.mode          = ASH_MODE_ID;
    id_cfg.bind_ip       = "127.0.0.1";
    id_cfg.udp_port      = 0u;
    id_cfg.tcp_port      = 65535u;
    id_cfg.cookie_policy = ASH_COOKIE_OFF;
    std::memcpy(id_cfg.cluster_secret, cluster_secret, 32u);
    ash_server_t *id_srv = ash_server_create(&id_cfg);
    ASSERT_NE(id_srv, nullptr);
    ASSERT_TRUE(ash_server_start(id_srv));
    ASSERT_NE(ash_server_tcp_port(id_srv), 0u);

    /* Two UDP-only relay nodes (B, C) + one TCP-capable relay node (D, with non-zero bandwidth to verify need_tcp priority) */
    ash_server_t *nodes[3] = { nullptr, nullptr, nullptr };
    for (int i = 0; i < 3; ++i) {
        ash_server_cfg_t c;
        ash_server_cfg_defaults(&c);
        c.mode          = ASH_MODE_RELAY;
        c.bind_ip       = "127.0.0.1";
        c.udp_port      = 0u;
        c.tcp_port      = (i == 2) ? 65535u : 0u;
        c.node_id       = (uint32_t)(20 + (i * 10));
        c.node_tier_max = ASH_TIER_VIP;
        std::memcpy(c.cluster_secret, cluster_secret, 32u);
        c.upstream_id_ep.fam   = 4u;
        c.upstream_id_ep.proto = 17u;
        c.upstream_id_ep.port  = ash_server_udp_port(id_srv);
        c.upstream_id_ep.ip[0] = 127u; c.upstream_id_ep.ip[3] = 1u;
        c.public_udp_ep.fam    = 4u; c.public_udp_ep.proto = 17u;
        c.public_udp_ep.ip[0]  = 127u; c.public_udp_ep.ip[3] = 1u;
        if (i == 2) {
            c.public_tcp_ep.fam   = 4u; c.public_tcp_ep.proto = 6u;
            c.public_tcp_ep.ip[0] = 127u; c.public_tcp_ep.ip[3] = 1u;
        }
        nodes[i] = ash_server_create(&c);
        ASSERT_NE(nodes[i], nullptr);
        ASSERT_TRUE(ash_server_start(nodes[i]));
    }

    char mtext[2048];
    for (int w = 0; w < 50; ++w) {
        ash_server_format_metrics(id_srv, mtext, sizeof(mtext));
        if (std::strstr(mtext, "ash_healthy_relay_nodes 3") != nullptr) break;
        ash_sleep_ms(30u);
    }
    ash_server_format_metrics(id_srv, mtext, sizeof(mtext));
    ASSERT_NE(std::strstr(mtext, "ash_healthy_relay_nodes 3"), nullptr);

    const struct sockaddr_in id_sa = loopback_to(ash_server_udp_port(id_srv));
    const uint16_t id_tcp_port     = ash_server_tcp_port(id_srv);

    auto tcp_send_raw = [&](ash_sock_t s, const uint8_t *p, size_t plen) {
        uint8_t frame[5u + ASH_MAX_FRAME_PAYLOAD];
        size_t flen = ash_tcp_frame_encode(ASH_TCP_FRAME_RFC4571, p, plen, frame, sizeof(frame));
        return (flen > 0u) && send_all_tcp(s, frame, flen);
    };
    auto tcp_recv_raw = [&](ash_sock_t s, uint8_t *out, size_t cap) -> size_t {
        uint8_t hl[2];
        if (!recv_exact_tcp(s, hl, 2u)) return 0u;
        size_t n = ((size_t)hl[0] << 8u) | hl[1];
        return ((n > 0u) && (n <= cap) && recv_exact_tcp(s, out, n)) ? n : 0u;
    };

    uint8_t buf[512], rx[512];

    /* 1. ASH_MODE_ID: v1 Host TCP REG + Client UDP LOOKUP -> RELAYS returns ncand==0 */
    ash_sock_t h_tcp = connect_blocking_tcp(id_tcp_port);
    ash_sock_t c_udp = open_blocking_udp(nullptr);
    ASSERT_NE(h_tcp, ASH_INVALID_SOCK);
    ASSERT_NE(c_udp, ASH_INVALID_SOCK);

    ash_rdv1_msg_t reg, got;
    std::memset(&reg, 0, sizeof(reg));
    reg.type = ASH_RDV1_REG;
    std::strcpy(reg.name, "id-tcp-host");
    reg.ncand = 1u;
    ASSERT_TRUE(ash_ep_parse("192.168.60.10:44100", 0u, &reg.cand[0]));
    size_t rn = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_TRUE(tcp_send_raw(h_tcp, buf, rn));
    size_t gn = tcp_recv_raw(h_tcp, rx, sizeof(rx));
    ASSERT_TRUE((gn > 0u) && ash_rdv1_parse(rx, gn, &got));
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_EQ((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);

    ash_rdv1_msg_t lk;
    std::memset(&lk, 0, sizeof(lk));
    lk.type = ASH_RDV1_LOOKUP;
    lk.req  = 0x3001u;
    std::strcpy(lk.name, "id-tcp-host");
    ASSERT_TRUE(send_v1(c_udp, id_sa, lk));
    ash_rdv1_msg_t conn, inc;
    ASSERT_NE(recv_v1(c_udp, &conn), 0u);
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    gn = tcp_recv_raw(h_tcp, rx, sizeof(rx));
    ASSERT_TRUE((gn > 0u) && ash_rdv1_parse(rx, gn, &inc));
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);

    ash_rdv1_msg_t rq;
    std::memset(&rq, 0, sizeof(rq));
    rq.type    = ASH_RDV1_RELAYS_REQ;
    rq.req     = 0x4001u;
    rq.sess    = conn.sess;
    rq.tok     = conn.tok;
    rq.pad_len = 80u;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* 2. ASH_MODE_ID: Host UDP -> RELAYS returns 3 nodes; then Host re-registers over TCP -> RELAYS returns 0 */
    ash_sock_t h_udp = open_blocking_udp(nullptr);
    ASSERT_NE(h_udp, ASH_INVALID_SOCK);
    std::strcpy(reg.name, "id-rebind-host");
    ASSERT_TRUE(send_v1(h_udp, id_sa, reg));
    ASSERT_NE(recv_v1(h_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);
    EXPECT_NE((uint32_t)(got.host_flags & ASH_SRVF_RELAYS), 0u);

    std::strcpy(lk.name, "id-rebind-host");
    lk.req = 0x3002u;
    ASSERT_TRUE(send_v1(c_udp, id_sa, lk));
    ASSERT_NE(recv_v1(c_udp, &conn), 0u);
    ASSERT_EQ(conn.type, ASH_RDV1_CONN);
    ASSERT_NE(recv_v1(h_udp, &inc), 0u);
    ASSERT_EQ(inc.type, ASH_RDV1_INCOMING);

    rq.req  = 0x4002u;
    rq.sess = conn.sess;
    rq.tok  = conn.tok;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 3u);

    ash_sock_t h_tcp_rebind = connect_blocking_tcp(id_tcp_port);
    ASSERT_NE(h_tcp_rebind, ASH_INVALID_SOCK);
    rn = ash_rdv1_build(buf, sizeof(buf), &reg);
    ASSERT_TRUE(tcp_send_raw(h_tcp_rebind, buf, rn));
    gn = tcp_recv_raw(h_tcp_rebind, rx, sizeof(rx));
    ASSERT_TRUE((gn > 0u) && ash_rdv1_parse(rx, gn, &got));
    ASSERT_EQ(got.type, ASH_RDV1_REG_OK);

    rq.req = 0x4003u;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* Unknown session in ASH_MODE_ID fails closed (ncand==0) */
    uint32_t unknown_sess = ash_make_sess_id(ASH_TIER_FREE, 100u, 0x29999u);
    uint32_t u_th = 0u, u_tc = 0u;
    ash_derive_sess_tokens(cluster_secret, unknown_sess, &u_th, &u_tc);
    rq.req  = 0x4004u;
    rq.sess = unknown_sess;
    rq.tok  = u_tc;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* 3. v2 REG_V2 & LOOKUP_V2: ASH_NAT_UDP_BLOCKED / prefer_tcp picks TCP-capable node D & blocks RELAYS;
     *    subsequent UDP recovery resets ASH_NAT_UDP_BLOCKED so new v2 session allows RELAYS */
    uint8_t seed[32], pub[32], sec[64];
    std::memset(seed, 0x52, sizeof(seed));
    ash_ed25519_keypair(seed, pub, sec);

    ash_sock_t h_v2_tcp = connect_blocking_tcp(id_tcp_port);
    ASSERT_NE(h_v2_tcp, ASH_INVALID_SOCK);
    ash_msg_reg_v2_t reg2;
    std::memset(&reg2, 0, sizeof(reg2));
    reg2.nat_type   = ASH_NAT_UNKNOWN;
    reg2.host_flags = ASH_HF_DTLS_READY;
    reg2.ts_ms      = ash_wall_ms();
    std::strcpy(reg2.name, "v2-cluster-host");
    ash_reg_v2_sign(&reg2, sec);
    size_t r2n = ash_build_reg_v2(buf, sizeof(buf), &reg2);
    ASSERT_TRUE(tcp_send_raw(h_v2_tcp, buf, r2n));
    gn = tcp_recv_raw(h_v2_tcp, rx, sizeof(rx));
    ash_msg_reg_ok_v2_t ok2;
    ASSERT_TRUE((gn > 0u) && ash_parse_reg_ok_v2(rx, gn, &ok2));
    ASSERT_EQ(ok2.status, ASH_STATUS_OK);

    ash_msg_lookup_v2_t lk2;
    std::memset(&lk2, 0, sizeof(lk2));
    lk2.client_nat = ASH_NAT_OPEN_CONE;
    lk2.prefer_tcp = 0u;
    lk2.req        = 0x5001u;
    std::strcpy(lk2.name, "v2-cluster-host");
    size_t l2n = ash_build_lookup_v2(buf, sizeof(buf), &lk2);
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)l2n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)l2n);
    int ur = (int)recvfrom(c_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ash_msg_conn_v2_t conn2, inc2;
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)ur, &conn2));
    EXPECT_EQ(conn2.relay_tcp.port, ash_server_tcp_port(nodes[2]));
    EXPECT_EQ(conn2.punch_strategy, (uint8_t)ASH_PUNCH_RELAY_ONLY);
    gn = tcp_recv_raw(h_v2_tcp, rx, sizeof(rx));
    ASSERT_TRUE((gn > 0u) && ash_parse_conn_v2(rx, gn, &inc2));

    rq.req  = 0x4005u;
    rq.sess = conn2.sess;
    rq.tok  = conn2.tok;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    /* Host recovers onto UDP with ASH_NAT_UNKNOWN -> ASH_NAT_UDP_BLOCKED is cleared */
    reg2.ts_ms += 10ULL;
    ash_reg_v2_sign(&reg2, sec);
    r2n = ash_build_reg_v2(buf, sizeof(buf), &reg2);
    ASSERT_EQ((int)sendto(h_udp, (const char *)buf, (ash_io_len_t)r2n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)r2n);
    ur = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ASSERT_TRUE(ash_parse_reg_ok_v2(rx, (size_t)ur, &ok2));
    ASSERT_EQ(ok2.status, ASH_STATUS_OK);

    lk2.req = 0x5002u;
    l2n = ash_build_lookup_v2(buf, sizeof(buf), &lk2);
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)l2n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)l2n);
    ur = (int)recvfrom(c_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)ur, &conn2));
    EXPECT_EQ(conn2.punch_strategy, (uint8_t)ASH_PUNCH_UDP_CONE);
    ur = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)ur, &inc2));

    rq.req  = 0x4006u;
    rq.sess = conn2.sess;
    rq.tok  = conn2.tok;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 3u);

    /* Client side reports ASH_NAT_UDP_BLOCKED in LOOKUP_V2 -> picks TCP node D and returns ncand==0 */
    lk2.client_nat = ASH_NAT_UDP_BLOCKED;
    lk2.req        = 0x5003u;
    l2n = ash_build_lookup_v2(buf, sizeof(buf), &lk2);
    ASSERT_EQ((int)sendto(c_udp, (const char *)buf, (ash_io_len_t)l2n, 0,
                          (const struct sockaddr *)&id_sa, sizeof(id_sa)), (int)l2n);
    ur = (int)recvfrom(c_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)ur, &conn2));
    EXPECT_EQ(conn2.relay_tcp.port, ash_server_tcp_port(nodes[2]));
    EXPECT_EQ(conn2.punch_strategy, (uint8_t)ASH_PUNCH_RELAY_ONLY);
    ur = (int)recvfrom(h_udp, (char *)rx, (ash_io_len_t)sizeof(rx), 0, nullptr, nullptr);
    ASSERT_GT(ur, 0);
    ASSERT_TRUE(ash_parse_conn_v2(rx, (size_t)ur, &inc2));

    rq.req  = 0x4007u;
    rq.sess = conn2.sess;
    rq.tok  = conn2.tok;
    ASSERT_TRUE(send_v1(c_udp, id_sa, rq));
    ASSERT_NE(recv_v1(c_udp, &got), 0u);
    ASSERT_EQ(got.type, ASH_RDV1_RELAYS);
    EXPECT_EQ(got.ncand, 0u);

    ash_sock_close(h_v2_tcp);
    ash_sock_close(h_tcp_rebind);
    ash_sock_close(h_udp);
    ash_sock_close(c_udp);
    ash_sock_close(h_tcp);
    ash_server_destroy(nodes[2]);
    ash_server_destroy(nodes[1]);
    ash_server_destroy(nodes[0]);
    ash_server_destroy(id_srv);
}
