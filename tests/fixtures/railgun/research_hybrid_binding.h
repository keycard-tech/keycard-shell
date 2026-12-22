#ifndef RG_TEST_HYBRID_BINDING_H
#define RG_TEST_HYBRID_BINDING_H

#include <stdint.h>

/* Synthetic identities and AIDs, for host tests only. */
extern uint8_t rg_hybrid_pinned_cert[98];

static const uint8_t rg_hybrid_identity_aid[8] = {
    0xf0, 0x52, 0x47, 0x54, 0x45, 0x53, 0x54, 1
};

static const uint8_t rg_hybrid_signer_aid[8] = {
    0xf0, 0x52, 0x47, 0x54, 0x45, 0x53, 0x54, 2
};

/* Signing is mocked in the authentication suite. */
static const uint8_t rg_hybrid_expected_a[65] = {4};
static const uint8_t rg_hybrid_message[32] = {0};

#endif
