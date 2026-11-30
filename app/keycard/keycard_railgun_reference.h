#ifndef KEYCARD_RAILGUN_REFERENCE_H
#define KEYCARD_RAILGUN_REFERENCE_H

#include "keycard.h"

/*
 * Research only.
 * Caller must establish an authenticated SCv2 session
 * with the explicitly selected research applet,
 * verify its PIN, and supply a trusted public key.
 *
 * No provisioning, key import, PIN handling or retries.
 * Output passes subgroup and signature-equation checks.
 * Research-only; no transaction authorization or UI.
 */
app_err_t keycard_railgun_reference_candidate(
    keycard_t *kc,
    const uint8_t expected_a[65],
    const uint8_t message[32],
    uint8_t signature[64]);

#endif
