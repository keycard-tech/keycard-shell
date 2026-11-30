#ifndef RAILGUN_REFERENCE_SIGNER_H
#define RAILGUN_REFERENCE_SIGNER_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Experimental public-data signing computation.
 * All coordinates, field elements and scalars are BE.
 * Packed signatures use circomlib's LE format.
 * Buffers must not overlap.
 *
 * No private spending scalar is accepted.
 * Raw decode validates the curve; challenge validates subgroups.
 */

bool railgun_ref_decode(
    const uint8_t wire[65],
    uint8_t edwards[64]);

bool railgun_ref_challenge(
    const uint8_t r_wire[65],
    const uint8_t a_wire[65],
    const uint8_t message[32],
    bool optimized,
    uint8_t r_edwards[64],
    uint8_t hash[32],
    uint8_t challenge[32]);

bool railgun_ref_finish(
    const uint8_t r_edwards[64],
    const uint8_t scalar[32],
    uint8_t signature[64]);

bool railgun_ref_is_prime_order(
    const uint8_t edwards[64]);

/* Challenge must be computed locally from R, A and message. */
bool railgun_ref_verify(
    const uint8_t a_wire[65],
    const uint8_t r_edwards[64],
    const uint8_t challenge[32],
    const uint8_t scalar[32]);

#endif
