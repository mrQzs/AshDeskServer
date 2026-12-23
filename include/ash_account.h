#ifndef ASH_ACCOUNT_H
#define ASH_ACCOUNT_H

#include "ash_common.h"
#include "ash_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ASH_ACC_ID_BYTES          16u
#define ASH_ACC_ID_STR_MAX        37u   /* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" + NUL */
#define ASH_ACC_EMAIL_MAX         256u
#define ASH_ACC_KDF_SALT_LEN      16u
#define ASH_ACC_SRV_SALT_LEN      16u
#define ASH_ACC_VERIFIER_LEN      32u
#define ASH_ACC_ENV_MAX           1024u
#define ASH_ACC_TOKEN_RAW_LEN     32u
#define ASH_ACC_TOKEN_STR_MAX     65u   /* 64 hex chars + NUL */
#define ASH_ACC_OTP_LEN           6u

#define ASH_ACC_MAX_DEVICES       32u
#define ASH_ACC_DEV_ID_MAX        37u
#define ASH_ACC_DEV_NAME_MAX      64u
#define ASH_ACC_DEV_CODE_MAX      12u
#define ASH_ACC_PLATFORM_MAX      12u

#define ASH_ACC_PBKDF2_ITERS_DEF  100000u

/* Prelogin / Registration KDF safety bounds (shared with client e2ee_crypto) */
#define ASH_ACC_KDF_ALG_ARGON2ID  1u
#define ASH_ACC_KDF_MEM_MIN_KIB   16384u
#define ASH_ACC_KDF_MEM_MAX_KIB   262144u
#define ASH_ACC_KDF_MEM_DEF_KIB   32768u
#define ASH_ACC_KDF_ITER_MIN      2u
#define ASH_ACC_KDF_ITER_MAX      10u
#define ASH_ACC_KDF_ITER_DEF      6u
#define ASH_ACC_KDF_PAR_MIN       1u
#define ASH_ACC_KDF_PAR_MAX       16u
#define ASH_ACC_KDF_PAR_DEF       4u

/* Timeouts & TTLs (milliseconds) */
#define ASH_ACC_OTP_TTL_MS           (10ULL * 60ULL * 1000ULL)
#define ASH_ACC_OTP_COOLDOWN_MS      (60ULL * 1000ULL)
#define ASH_ACC_OTP_MAX_ATTEMPTS     5u
#define ASH_ACC_RESET_TICKET_TTL_MS  (5ULL * 60ULL * 1000ULL)
#define ASH_ACC_ACCESS_TTL_MS        (60ULL * 60ULL * 1000ULL)
#define ASH_ACC_REFRESH_KEEP_TTL_MS  (90ULL * 24ULL * 60ULL * 60ULL * 1000ULL)
#define ASH_ACC_REFRESH_SHORT_TTL_MS (24ULL * 60ULL * 60ULL * 1000ULL)
#define ASH_ACC_DEV_IDLE_EVICT_MS    (90ULL * 24ULL * 60ULL * 60ULL * 1000ULL)
#define ASH_ACC_SYNC_FLUSH_MS        1000ULL
#define ASH_ACC_SOFT_FLUSH_MS        (5ULL * 60ULL * 1000ULL)

/* Variable-length sync slot limits (D1-02 / D1-03 / X-03) */
#define ASH_SYNC_DEV_MAX_ITEMS    512u
#define ASH_SYNC_DEV_CT_MAX       4096u
#define ASH_SYNC_SEC_MAX_ITEMS    512u
#define ASH_SYNC_SEC_CT_MAX       2048u
#define ASH_SYNC_CFG_CT_MAX       32768u
#define ASH_SYNC_CLIENT_MUT_MAX   64u

typedef enum {
    ASH_ACC_OK = 0,
    ASH_ACC_ERR_INVALID_ARG = 1,
    ASH_ACC_ERR_INVALID_EMAIL = 2,
    ASH_ACC_ERR_INVALID_KDF = 3,
    ASH_ACC_ERR_EMAIL_EXISTS = 4,
    ASH_ACC_ERR_OTP_INVALID = 5,
    ASH_ACC_ERR_OTP_EXPIRED = 6,
    ASH_ACC_ERR_INVALID_CREDENTIALS = 7,
    ASH_ACC_ERR_CURRENT_PASSWORD_WRONG = 8,
    ASH_ACC_ERR_RESET_TICKET_INVALID = 9,
    ASH_ACC_ERR_RATE_LIMITED = 10,
    ASH_ACC_ERR_MAIL_UNAVAILABLE = 11,
    ASH_ACC_ERR_TOKEN_EXPIRED = 12,
    ASH_ACC_ERR_SESSION_REVOKED = 13,
    ASH_ACC_ERR_DEVICE_REVOKED = 14,
    ASH_ACC_ERR_UNAUTHORIZED = 15,
    ASH_ACC_ERR_TOO_MANY_DEVICES = 16,
    ASH_ACC_ERR_CANNOT_REMOVE_CURRENT_DEVICE = 17,
    ASH_ACC_ERR_DEVICE_NOT_FOUND = 18,
    ASH_ACC_ERR_NOT_FOUND = 19,
    ASH_ACC_ERR_CONFLICT = 20,
    ASH_ACC_ERR_QUOTA_EXCEEDED = 21,
    ASH_ACC_ERR_GONE = 22,
    ASH_ACC_ERR_PROOF_INVALID = 23,
    ASH_ACC_ERR_WRONG_PASSWORD = 24,
    ASH_ACC_ERR_STORAGE = 25,
    ASH_ACC_ERR_INVALID_VERSION = 26
} ash_acc_err_t;

typedef enum {
    ASH_ACC_PURPOSE_REGISTER = 1,
    ASH_ACC_PURPOSE_RESET_PASSWORD = 2
} ash_acc_otp_purpose_t;

typedef enum {
    ASH_ACC_REVOKE_NONE = 0,
    ASH_ACC_REVOKE_SESSION = 1,
    ASH_ACC_REVOKE_DEVICE = 2
} ash_acc_revoke_reason_t;

typedef struct {
    uint8_t  alg;
    uint8_t  salt[ASH_ACC_KDF_SALT_LEN];
    uint32_t m_kib;
    uint32_t t;
    uint32_t p;
} ash_acc_kdf_t;

typedef struct {
    char device_id[ASH_ACC_DEV_ID_MAX];
    char device_name[ASH_ACC_DEV_NAME_MAX];
    char device_code[ASH_ACC_DEV_CODE_MAX];
    char platform[ASH_ACC_PLATFORM_MAX];
} ash_acc_device_input_t;

typedef struct {
    char     device_id[ASH_ACC_DEV_ID_MAX];
    char     device_name[ASH_ACC_DEV_NAME_MAX];
    char     device_code[ASH_ACC_DEV_CODE_MAX];
    char     platform[ASH_ACC_PLATFORM_MAX];
    uint64_t last_seen_ms;
    bool     is_current;
} ash_acc_device_info_t;

typedef struct {
    char     account_id[ASH_ACC_ID_STR_MAX];
    char     email[ASH_ACC_EMAIL_MAX];
    uint32_t cfg_key_epoch;
    uint16_t cfg_env_len;
    uint8_t  cfg_env[ASH_ACC_ENV_MAX];
    char     access_token[ASH_ACC_TOKEN_STR_MAX];
    char     refresh_token[ASH_ACC_TOKEN_STR_MAX];
    char     session_id[ASH_ACC_ID_STR_MAX];
} ash_acc_auth_result_t;

typedef struct {
    ash_acc_err_t code;
    int32_t       remaining_attempts; /* >= 0 when applicable, else -1 */
    uint32_t      retry_after_sec;    /* > 0 on RATE_LIMITED */
} ash_acc_err_detail_t;

/* Variable-length sync slots allocated on heap per item (zero wasted static buffers) */
typedef struct {
    uint8_t   record_id[ASH_ACC_ID_BYTES];
    uint32_t  key_epoch;
    uint64_t  version;
    uint64_t  sync_seq;
    bool      deleted;
    uint64_t  deleted_at_ms;
    uint64_t  updated_at_ms;
    char      updated_by_device[ASH_ACC_DEV_ID_MAX];
    char      last_mutation_id[ASH_SYNC_CLIENT_MUT_MAX];
    uint16_t  ct_len;
    uint8_t  *ct;
} ash_sync_dev_slot_t;

typedef struct {
    uint8_t  record_id[ASH_ACC_ID_BYTES];
    uint32_t key_epoch;
    uint64_t version;
    uint64_t sync_seq;
    bool     deleted;
    uint64_t updated_at_ms;
    char     updated_by_device[ASH_ACC_DEV_ID_MAX];
    uint16_t ct_len;
    uint8_t  ct[ASH_SYNC_DEV_CT_MAX];
} ash_sync_dev_view_t;

typedef enum {
    ASH_SYNC_CONFLICT_NONE = 0,
    ASH_SYNC_CONFLICT_EPOCH = 1,
    ASH_SYNC_CONFLICT_VERSION = 2
} ash_sync_conflict_kind_t;

typedef struct {
    ash_sync_conflict_kind_t conflict_kind;
    uint64_t                 version;
    uint64_t                 sync_seq;
    uint32_t                 current_cfg_epoch;
    uint16_t                 cfg_env_len;
    uint8_t                  cfg_env[ASH_ACC_ENV_MAX];
    bool                     has_server_record;
    ash_sync_dev_view_t      server_record;
} ash_sync_dev_put_result_t;

typedef struct {
    bool      present;
    uint32_t  key_epoch;
    uint64_t  version;
    uint16_t  schema_version;
    uint64_t  updated_at_ms;
    char      updated_by_device[ASH_ACC_DEV_ID_MAX];
    char      last_mutation_id[ASH_SYNC_CLIENT_MUT_MAX];
    uint32_t  ct_len;
    uint8_t  *ct;
} ash_sync_cfg_slot_t;

typedef struct {
    bool     not_found;
    uint32_t cfg_key_epoch;
    uint64_t version;
    uint16_t schema_version;
    uint64_t updated_at_ms;
    char     updated_by_device[ASH_ACC_DEV_ID_MAX];
    char     updated_by_device_name[ASH_ACC_DEV_NAME_MAX];
    uint16_t cfg_env_len;
    uint8_t  cfg_env[ASH_ACC_ENV_MAX];
    uint32_t ct_len;
    uint8_t  ct[ASH_SYNC_CFG_CT_MAX];
} ash_sync_cfg_view_t;

typedef struct {
    ash_sync_conflict_kind_t conflict_kind;
    uint64_t                 version;
    uint32_t                 cfg_key_epoch;
    uint16_t                 cfg_env_len;
    uint8_t                  cfg_env[ASH_ACC_ENV_MAX];
    bool                     has_server_record;
    ash_sync_cfg_view_t      server_record;
} ash_sync_cfg_put_result_t;

typedef struct {
    uint8_t        record_id[ASH_ACC_ID_BYTES];
    bool           deleted;
    uint16_t       ct_len;
    const uint8_t *ct;
} ash_sync_rotate_dev_item_t;

typedef struct {
    uint8_t   secret_id[ASH_ACC_ID_BYTES];
    uint32_t  sec_key_epoch;
    uint64_t  version;
    uint64_t  sync_seq;
    bool      deleted;
    uint64_t  deleted_at_ms;
    uint64_t  updated_at_ms;
    char      updated_by_device[ASH_ACC_DEV_ID_MAX];
    char      last_mutation_id[ASH_SYNC_CLIENT_MUT_MAX];
    uint16_t  ct_len;
    uint8_t  *ct;
} ash_sync_sec_slot_t;

typedef struct {
    uint8_t  secret_id[ASH_ACC_ID_BYTES];
    uint32_t sec_key_epoch;
    uint64_t version;
    uint64_t sync_seq;
    bool     deleted;
    uint64_t updated_at_ms;
    char     updated_by_device[ASH_ACC_DEV_ID_MAX];
    uint16_t ct_len;
    uint8_t  ct[ASH_SYNC_SEC_CT_MAX];
} ash_sync_sec_view_t;

typedef struct {
    bool          configured;
    uint32_t      sec_key_epoch;
    ash_acc_kdf_t kdf;
    uint16_t      pass_env_len;
    uint8_t       pass_env[ASH_ACC_ENV_MAX];
    uint16_t      rec_env_len;
    uint8_t       rec_env[ASH_ACC_ENV_MAX];
} ash_sync_sec_env_view_t;

typedef struct {
    uint8_t        secret_id[ASH_ACC_ID_BYTES];
    uint32_t       key_epoch;
    uint64_t       base_version;
    bool           deleted;
    uint16_t       ct_len;
    const uint8_t *ct;
} ash_sync_sec_rotate_item_t;

typedef struct {
    ash_sync_conflict_kind_t conflict_kind;
    uint64_t                 version;
    uint64_t                 sync_seq;
    uint32_t                 current_sec_epoch;
    bool                     has_server_record;
    ash_sync_sec_view_t      server_record;
} ash_sync_sec_put_result_t;

typedef bool (*ash_acc_send_otp_fn)(const char *email,
                                    ash_acc_otp_purpose_t purpose,
                                    const char *code6,
                                    void *user_ctx);

typedef void (*ash_acc_otp_cb_fn)(const char *email,
                                  ash_acc_otp_purpose_t purpose,
                                  const char *code6,
                                  void *user_ctx);

typedef uint64_t (*ash_acc_now_ms_fn)(void *user_ctx);

typedef struct {
    const char         *db_path;
    uint64_t            max_db_bytes;            /* Total on-disk cap across <db_path>.shards/ (0 => unbounded) */
    uint32_t            max_devices_per_account; /* Per-account active device cap (0 => unbounded) */
    uint32_t            max_sync_dev_items;      /* Per-account sync device slot cap (0 => unbounded) */
    uint32_t            max_sync_sec_items;      /* Per-account sync secret slot cap (0 => unbounded) */
    uint32_t            pbkdf2_iters;            /* 0 => ASH_ACC_PBKDF2_ITERS_DEF (100000) */
    bool                allow_otp_without_smtp;  /* false in prod; true when unit testing without SMTP */
    ash_acc_send_otp_fn send_otp_fn;             /* Runs on the service's delivery thread, never on the request path; failures only count in metrics */
    ash_acc_otp_cb_fn   on_otp_issued;           /* Optional test observation hook; never called on decoy */
    ash_acc_now_ms_fn   now_ms_fn;               /* NULL => ash_wall_ms() */
    void               *user_ctx;
} ash_account_cfg_t;

typedef struct ash_account_svc_s ash_account_svc_t;

void ash_account_cfg_defaults(ash_account_cfg_t *cfg);

/* Creates account service and loads existing <db_path>.shards/ store (or auto-migrates legacy ASHA file).
 * Fails closed (returns NULL) if existing store/file has invalid header/version/SHA-256 tail. */
ash_account_svc_t *ash_account_create(const ash_account_cfg_t *cfg);
void               ash_account_destroy(ash_account_svc_t *svc);

/* Flushes pending dirty shards/global state atomically (.tmp + fsync + replace). Returns false without
 * touching disk if projected total size would exceed cfg.max_db_bytes (when > 0). */
bool ash_account_flush(ash_account_svc_t *svc);
/* Checks 1s sync-dirty and 5min soft-dirty debounce windows and flushes if elapsed. */
void ash_account_tick(ash_account_svc_t *svc);

/* Validation & formatting helpers */
bool ash_account_validate_kdf(const ash_acc_kdf_t *kdf);
bool ash_account_normalize_email(const char *raw, char out[ASH_ACC_EMAIL_MAX]);
void ash_account_mask_email(const char *email, char *out, size_t cap);
void ash_account_format_uuid(const uint8_t id[ASH_ACC_ID_BYTES], char out[ASH_ACC_ID_STR_MAX]);
bool ash_account_parse_uuid(const char *str, uint8_t out[ASH_ACC_ID_BYTES]);

/* Core Account Endpoints */
ash_acc_err_t ash_account_send_code(ash_account_svc_t *svc,
                                    const char *client_ip,
                                    const char *email,
                                    ash_acc_otp_purpose_t purpose,
                                    uint32_t *out_cooldown_sec,
                                    uint32_t *out_ttl_sec,
                                    ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_prelogin(ash_account_svc_t *svc,
                                   const char *email,
                                   ash_acc_kdf_t *out_kdf,
                                   ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_register(ash_account_svc_t *svc,
                                   const char *client_ip,
                                   const char *email,
                                   const char *code6,
                                   const ash_acc_kdf_t *kdf,
                                   const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                   const uint8_t *cfg_env,
                                   uint16_t cfg_env_len,
                                   uint32_t cfg_key_epoch,
                                   const ash_acc_device_input_t *dev,
                                   bool keep_signed_in,
                                   ash_acc_auth_result_t *out_auth,
                                   ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_login(ash_account_svc_t *svc,
                                const char *client_ip,
                                const char *email,
                                const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                const ash_acc_device_input_t *dev,
                                bool keep_signed_in,
                                ash_acc_auth_result_t *out_auth,
                                ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_refresh_token(ash_account_svc_t *svc,
                                        const char *refresh_token,
                                        char out_access_token[ASH_ACC_TOKEN_STR_MAX],
                                        char out_refresh_token[ASH_ACC_TOKEN_STR_MAX],
                                        ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_logout(ash_account_svc_t *svc,
                                 const char *access_token,
                                 const char *refresh_token,
                                 ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_reset_verify(ash_account_svc_t *svc,
                                       const char *client_ip,
                                       const char *email,
                                       const char *code6,
                                       char out_reset_ticket[ASH_ACC_TOKEN_STR_MAX],
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_reset_commit(ash_account_svc_t *svc,
                                       const char *client_ip,
                                       const char *email,
                                       const char *reset_ticket,
                                       const ash_acc_kdf_t *kdf,
                                       const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                       const uint8_t *cfg_env,
                                       uint16_t cfg_env_len,
                                       bool replaces_cfg_key,
                                       const ash_acc_device_input_t *dev,
                                       bool keep_signed_in,
                                       ash_acc_auth_result_t *out_auth,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_change_password(ash_account_svc_t *svc,
                                          const char *client_ip,
                                          const char *access_token,
                                          const uint8_t auth_verifier_old[ASH_ACC_VERIFIER_LEN],
                                          const ash_acc_kdf_t *kdf_new,
                                          const uint8_t auth_verifier_new[ASH_ACC_VERIFIER_LEN],
                                          const uint8_t *cfg_env_new,
                                          uint16_t cfg_env_new_len,
                                          uint32_t *out_cfg_key_epoch,
                                          ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_authenticate(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint8_t out_account_id[ASH_ACC_ID_BYTES],
                                       char out_device_id[ASH_ACC_DEV_ID_MAX],
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_list_devices(ash_account_svc_t *svc,
                                       const char *access_token,
                                       ash_acc_device_info_t *out_list,
                                       size_t max_list,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_remove_device(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const char *target_device_id,
                                        ash_acc_err_detail_t *detail);

void ash_account_get_metrics(ash_account_svc_t *svc,
                             uint64_t *out_users_total,
                             uint64_t *out_auth_failures_total,
                             uint64_t *out_rate_limited_total,
                             uint64_t *out_mail_failed_total,
                             uint64_t *out_db_bytes,
                             uint64_t *out_persist_failures_total);

size_t ash_account_memory_bytes(ash_account_svc_t *svc);

/* D1-02 Devices Blind-Sync Endpoints */
ash_acc_err_t ash_account_pull_devices(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint64_t since_seq,
                                       uint32_t limit,
                                       uint32_t *out_cfg_key_epoch,
                                       uint8_t out_cfg_env[ASH_ACC_ENV_MAX],
                                       uint16_t *out_cfg_env_len,
                                       uint64_t *out_server_seq,
                                       uint64_t *out_min_retained_seq,
                                       bool *out_has_more,
                                       ash_sync_dev_view_t *out_items,
                                       size_t max_items,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_put_device(ash_account_svc_t *svc,
                                     const char *access_token,
                                     const uint8_t record_id[ASH_ACC_ID_BYTES],
                                     uint64_t base_version,
                                     bool has_if_match,
                                     uint64_t if_match_version,
                                     const char *client_mutation_id,
                                     uint32_t key_epoch,
                                     bool deleted,
                                     const uint8_t *ct,
                                     uint16_t ct_len,
                                     ash_sync_dev_put_result_t *out_res,
                                     ash_acc_err_detail_t *detail);

/* D1-03 Secrets Blind-Sync Endpoints */
ash_acc_err_t ash_account_get_secrets_envelope(ash_account_svc_t *svc,
                                               const char *access_token,
                                               ash_sync_sec_env_view_t *out_env,
                                               ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_put_secrets_envelope(ash_account_svc_t *svc,
                                               const char *access_token,
                                               uint32_t new_sec_key_epoch,
                                               bool has_expected_epoch,
                                               uint32_t expected_epoch,
                                               const ash_acc_kdf_t *kdf,
                                               const uint8_t *pass_env,
                                               uint16_t pass_env_len,
                                               const uint8_t *rec_env,
                                               uint16_t rec_env_len,
                                               const uint8_t new_proof_verifier[ASH_ACC_VERIFIER_LEN],
                                               bool has_old_proof,
                                               const uint8_t old_proof_key[ASH_ACC_VERIFIER_LEN],
                                               const uint8_t proof_hmac[ASH_ACC_VERIFIER_LEN],
                                               const ash_sync_sec_rotate_item_t *rotated_items,
                                               size_t rotated_count,
                                               uint32_t *out_sec_epoch,
                                               ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_clear_secrets(ash_account_svc_t *svc,
                                        const char *client_ip,
                                        const char *access_token,
                                        const uint8_t auth_verifier[ASH_ACC_VERIFIER_LEN],
                                        ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_pull_secrets(ash_account_svc_t *svc,
                                       const char *access_token,
                                       uint64_t since_seq,
                                       uint32_t limit,
                                       uint32_t *out_sec_key_epoch,
                                       uint64_t *out_server_seq,
                                       uint64_t *out_min_retained_seq,
                                       bool *out_has_more,
                                       ash_sync_sec_view_t *out_items,
                                       size_t max_items,
                                       size_t *out_count,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_put_secret(ash_account_svc_t *svc,
                                     const char *access_token,
                                     const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                     uint64_t base_version,
                                     bool has_if_match,
                                     uint64_t if_match_version,
                                     const char *client_mutation_id,
                                     uint32_t key_epoch,
                                     bool deleted,
                                     const uint8_t *ct,
                                     uint16_t ct_len,
                                     ash_sync_sec_put_result_t *out_res,
                                     ash_acc_err_detail_t *detail);

/* X-03 Settings Blind-Sync & Atomic K_cfg Key Rotation */
void ash_account_resolve_device_name(ash_account_svc_t *svc,
                                     const uint8_t account_id[ASH_ACC_ID_BYTES],
                                     const char *device_id,
                                     char out_name[ASH_ACC_DEV_NAME_MAX]);

ash_acc_err_t ash_account_get_settings(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       ash_sync_cfg_view_t *out_view,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_put_settings(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       uint64_t base_version,
                                       bool has_if_match,
                                       uint64_t if_match_version,
                                       const char *client_mutation_id,
                                       uint32_t cfg_key_epoch,
                                       uint16_t schema_version,
                                       const uint8_t *ct,
                                       uint32_t ct_len,
                                       ash_sync_cfg_put_result_t *out_res,
                                       ash_acc_err_detail_t *detail);

ash_acc_err_t ash_account_rotate_cfg_key(ash_account_svc_t *svc,
                                         const char *access_token,
                                         uint32_t base_cfg_epoch,
                                         uint64_t base_dev_sync_seq,
                                         uint64_t base_basic_version,
                                         uint64_t base_advanced_version,
                                         const uint8_t *new_cfg_env,
                                         uint16_t new_cfg_env_len,
                                         const uint8_t *basic_ct,
                                         uint32_t basic_ct_len,
                                         const uint8_t *adv_ct,
                                         uint32_t adv_ct_len,
                                         const ash_sync_rotate_dev_item_t *dev_items,
                                         size_t dev_count,
                                         uint32_t *out_new_cfg_epoch,
                                         ash_acc_err_detail_t *detail);

/* Sync slot helpers (shared with D1-02 / D1-03 / X-03 and snapshot verification tests) */
ash_acc_err_t ash_account_sync_seed_dev(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const uint8_t record_id[ASH_ACC_ID_BYTES],
                                        const uint8_t *ct,
                                        uint16_t ct_len,
                                        uint64_t *out_version,
                                        uint64_t *out_sync_seq);

ash_acc_err_t ash_account_sync_get_dev(ash_account_svc_t *svc,
                                       const char *access_token,
                                       const uint8_t record_id[ASH_ACC_ID_BYTES],
                                       uint8_t *out_ct,
                                       uint16_t cap,
                                       uint16_t *out_ct_len,
                                       uint32_t *out_epoch);

ash_acc_err_t ash_account_sync_seed_cfg(ash_account_svc_t *svc,
                                        const char *access_token,
                                        bool is_advanced,
                                        const uint8_t *ct,
                                        uint32_t ct_len,
                                        uint64_t *out_version);

ash_acc_err_t ash_account_sync_get_cfg(ash_account_svc_t *svc,
                                       const char *access_token,
                                       bool is_advanced,
                                       uint8_t *out_ct,
                                       uint32_t cap,
                                       uint32_t *out_ct_len,
                                       uint32_t *out_epoch);

ash_acc_err_t ash_account_sync_seed_sec(ash_account_svc_t *svc,
                                        const char *access_token,
                                        const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                        const uint8_t *ct,
                                        uint16_t ct_len,
                                        uint64_t *out_version,
                                        uint64_t *out_sync_seq);

ash_acc_err_t ash_account_sync_get_sec(ash_account_svc_t *svc,
                                       const char *access_token,
                                       const uint8_t secret_id[ASH_ACC_ID_BYTES],
                                       uint8_t *out_ct,
                                       uint16_t cap,
                                       uint16_t *out_ct_len,
                                       uint32_t *out_epoch);

#ifdef __cplusplus
}
#endif

#endif /* ASH_ACCOUNT_H */
