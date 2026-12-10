#ifndef ASH_CFG_H
#define ASH_CFG_H

#include "ash_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ASH_CFG_FIELD_MAX 264u

typedef struct {
    bool has_rv;
    bool has_relay;
    bool has_key;
    bool has_api;
    char rv[ASH_CFG_FIELD_MAX];
    char relay[ASH_CFG_FIELD_MAX];
    char key[ASH_CFG_FIELD_MAX];
    char api[ASH_CFG_FIELD_MAX];
} ash_cfg_t;

bool ash_cfg_encode_ashcfg1(const ash_cfg_t *cfg, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
