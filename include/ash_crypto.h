#ifndef ASH_CRYPTO_H
#define ASH_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ASH_SHA256_BYTES      32u
#define ASH_SHA512_BYTES      64u
#define ASH_ED25519_SEED_LEN  32u
#define ASH_ED25519_PUB_LEN   32u
#define ASH_ED25519_SEC_LEN   64u
#define ASH_ED25519_SIG_LEN   64u

/* Constant-time memory compare & compiler-barrier zeroing */
bool ash_ct_equal(const void *a, const void *b, size_t len);
void ash_secure_zero(void *p, size_t len);

/* Hex encoding/decoding utilities */
void ash_hex_encode(const uint8_t *in, size_t len, char *out);
bool ash_hex_decode(const char *hex, uint8_t *out, size_t out_len);

/* SipHash-2-4 (HashDoS-resistant 64-bit keyed PRF) */
uint64_t ash_siphash24(const uint8_t key[16], const void *data, size_t len);

/* SHA-256 & HMAC-SHA256 (RFC 6234 / RFC 2104) */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buf[64];
} ash_sha256_ctx;

void ash_sha256_init(ash_sha256_ctx *ctx);
void ash_sha256_update(ash_sha256_ctx *ctx, const void *data, size_t len);
void ash_sha256_final(ash_sha256_ctx *ctx, uint8_t out[ASH_SHA256_BYTES]);
void ash_sha256(const void *data, size_t len, uint8_t out[ASH_SHA256_BYTES]);

typedef struct {
    ash_sha256_ctx inner;
    ash_sha256_ctx outer;
} ash_hmac_sha256_ctx;

void ash_hmac_sha256_init(ash_hmac_sha256_ctx *ctx, const void *key, size_t key_len);
void ash_hmac_sha256_update(ash_hmac_sha256_ctx *ctx, const void *data, size_t len);
void ash_hmac_sha256_final(ash_hmac_sha256_ctx *ctx, uint8_t out[ASH_SHA256_BYTES]);
void ash_hmac_sha256(const void *key, size_t key_len,
                     const void *data, size_t len,
                     uint8_t out[ASH_SHA256_BYTES]);

/* PBKDF2-HMAC-SHA256 (RFC 8018). No-op if out == NULL, out_len == 0, or iterations == 0. */
void ash_pbkdf2_hmac_sha256(const void *pw, size_t pw_len,
                            const void *salt, size_t salt_len,
                            uint32_t iterations,
                            uint8_t *out, size_t out_len);

/* SHA-512 (RFC 6234) */
typedef struct {
    uint64_t state[8];
    uint64_t count_lo;
    uint64_t count_hi;
    uint8_t  buf[128];
} ash_sha512_ctx;

void ash_sha512_init(ash_sha512_ctx *ctx);
void ash_sha512_update(ash_sha512_ctx *ctx, const void *data, size_t len);
void ash_sha512_final(ash_sha512_ctx *ctx, uint8_t out[ASH_SHA512_BYTES]);
void ash_sha512(const void *data, size_t len, uint8_t out[ASH_SHA512_BYTES]);

/* Ed25519 Digital Signatures (RFC 8032, canonical S < L & y < p enforced) */
void ash_ed25519_keypair(const uint8_t seed[ASH_ED25519_SEED_LEN],
                         uint8_t pub[ASH_ED25519_PUB_LEN],
                         uint8_t secret[ASH_ED25519_SEC_LEN]);

void ash_ed25519_sign(const uint8_t secret[ASH_ED25519_SEC_LEN],
                      const uint8_t *msg, size_t msg_len,
                      uint8_t sig[ASH_ED25519_SIG_LEN]);

bool ash_ed25519_verify(const uint8_t pub[ASH_ED25519_PUB_LEN],
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t sig[ASH_ED25519_SIG_LEN]);

/* Base64 & Server Key Pinning (A1-01) */
#define ASH_SKEY_NONCE_LEN 8u
#define ASH_SKEY_TAG_LEN   16u
#define ASH_SKEY_B64_MAX   45u  /* 43 unpadded chars or 44 padded + NUL */

/* Standard Base64 encoding; returns character count (excluding NUL) or 0 on overflow. */
size_t ash_base64_encode(const uint8_t *in, size_t in_len, bool with_pad,
                         char *out, size_t cap);

/* Decodes standard (+/) or URL-safe (-_) Base64 with optional '=' padding into exact out_len bytes. */
bool ash_base64_decode_exact(const char *str, uint8_t *out, size_t expected_len);

/* Encodes 32-byte Ed25519 public key as 43 unpadded Base64 chars (+ NUL). */
void ash_skey_encode_pub(const uint8_t pub[ASH_ED25519_PUB_LEN], char out_b64[ASH_SKEY_B64_MAX]);

/* Parses 43-char (or 44-char with '=') Base64 public key into 32 bytes. */
bool ash_skey_parse_pub(const char *b64, uint8_t out_pub[ASH_ED25519_PUB_LEN]);

/* Generates random 32-byte seed (up to 256 tries so unpadded pub Base64 uses only [A-Za-z0-9]). */
bool ash_skey_generate_seed(uint8_t out_seed[ASH_ED25519_SEED_LEN],
                            uint8_t out_pub[ASH_ED25519_PUB_LEN]);

/* HMAC-SHA256(SHA256("AshDesk server access v1" || server_pub), prefix || nonce)[0..15]. */
void ash_skey_compute_tag(const uint8_t server_pub[ASH_ED25519_PUB_LEN],
                          const uint8_t *prefix, size_t prefix_len,
                          const uint8_t nonce[ASH_SKEY_NONCE_LEN],
                          uint8_t out_tag[ASH_SKEY_TAG_LEN]);

/* Ed25519_Sign(server_sec, "AshDesk server sig v1" || nonce || prefix). */
void ash_skey_sign(const uint8_t server_sec[ASH_ED25519_SEC_LEN],
                   const uint8_t nonce[ASH_SKEY_NONCE_LEN],
                   const uint8_t *prefix, size_t prefix_len,
                   uint8_t out_sig[ASH_ED25519_SIG_LEN]);

bool ash_skey_verify(const uint8_t server_pub[ASH_ED25519_PUB_LEN],
                     const uint8_t nonce[ASH_SKEY_NONCE_LEN],
                     const uint8_t *prefix, size_t prefix_len,
                     const uint8_t sig[ASH_ED25519_SIG_LEN]);

/* SHA-1 (RFC 3174): ONLY for RFC 6455 Sec-WebSocket-Accept handshake digest;
 * NEVER use for cryptographic signatures or authentication. */
#define ASH_SHA1_BYTES        20u
void ash_sha1(const void *data, size_t len, uint8_t out[ASH_SHA1_BYTES]);

/* Loads 64-hex seed from path; if missing and create_if_missing, creates with mode 0600 / owner DACL. */
bool ash_skey_load_or_create_file(const char *path,
                                  bool create_if_missing,
                                  uint8_t out_seed[ASH_ED25519_SEED_LEN],
                                  uint8_t out_pub[ASH_ED25519_PUB_LEN],
                                  bool *out_created);

#ifdef __cplusplus
}
#endif

#endif /* ASH_CRYPTO_H */
