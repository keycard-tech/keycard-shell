#include "keycard/research_local/research_timing.h"
#include "railgun_reference_signer.h"
#include "railgun_reference_core.inc"
#include "railgun_validation_constants.h"

static bool canonical(
    const uint8_t in[32],
    const uint32_t modulus[8]) {
  uint32_t v[8], scratch[8];

  be_to_limbs(v, in);

  return mp_sub(scratch, v, modulus) != 0;
}

static bool equal_fe(const fe a, const fe b) {
  uint32_t diff = 0;

  for (unsigned i = 0; i < 8; ++i)
    diff |= a[i] ^ b[i];

  return diff == 0;
}

static bool zero_fe(const fe a) {
  uint32_t any = 0;

  for (unsigned i = 0; i < 8; ++i)
    any |= a[i];

  return any == 0;
}

static void small_fe(fe out, uint32_t n) {
  uint8_t be[32] = {0};

  be[28] = (uint8_t)(n >> 24);
  be[29] = (uint8_t)(n >> 16);
  be[30] = (uint8_t)(n >> 8);
  be[31] = (uint8_t)n;

  fp_from_be(out, be);
}

static void write_fe(uint8_t out[32], const fe a) {
  uint32_t v[8];

  fp_to_limbs(v, a);
  limbs_to_be(out, v);
}

/* Validate BabyJubJub Edwards equation. */
static bool valid_edwards(const fe x, const fe y) {
  fe a, d, xx, yy, lhs, rhs, t, u;

  if (zero_fe(x))
    return false;

  small_fe(a, 168700);
  small_fe(d, 168696);

  fp_mul(xx, x, x);
  fp_mul(yy, y, y);
  fp_mul(t, a, xx);
  fp_add(lhs, t, yy);

  fp_mul(t, xx, yy);
  fp_mul(u, d, t);
  fp_add(rhs, u, FP_ONE);

  return equal_fe(lhs, rhs);
}

#include "railgun_reference_verify.inc"

bool railgun_ref_decode(
    const uint8_t wire[65],
    uint8_t edwards[64]) {

  fe X, Y, u, shift, denominator;
  fe a, uu, uuu, t, rhs, lhs, x, y;

  rg_private_memset(edwards, 0, 64);

  if (wire[0] != 0x04 ||
      !canonical(wire + 1, FP_P) ||
      !canonical(wire + 33, FP_P))
    return false;

  fp_from_be(X, wire + 1);
  fp_from_be(Y, wire + 33);
  fp_from_be(shift, RG_A_DIV3);

  fp_sub(u, X, shift);
  fp_add(denominator, u, FP_ONE);

  /* Reject singular conversion inputs. */
  if (zero_fe(Y) || zero_fe(denominator))
    return false;

  /* Montgomery equation: Y² = u³ + 168698u² + u. */
  small_fe(a, 168698);

  fp_mul(uu, u, u);
  fp_mul(uuu, uu, u);
  fp_mul(t, a, uu);
  fp_add(rhs, uuu, t);
  fp_add(t, rhs, u);

  fp_mul(lhs, Y, Y);

  if (!equal_fe(lhs, t))
    return false;

  w2e(x, y, X, Y);

  if (!valid_edwards(x, y))
    return false;

  write_fe(edwards, x);
  write_fe(edwards + 32, y);

  return true;
}

bool railgun_ref_challenge(
    const uint8_t r_wire[65],
    const uint8_t a_wire[65],
    const uint8_t message[32],
    bool optimized,
    uint8_t r_edwards[64],
    uint8_t hash[32],
    uint8_t challenge[32]) {

  uint8_t r[64], a[64];
  uint32_t h_limbs[8], c_limbs[8];
  fe in[5], h;

  rg_private_memset(r_edwards, 0, 64);
  rg_private_memset(hash, 0, 32);
  rg_private_memset(challenge, 0, 32);

  if (!canonical(message, FP_P) ||
      !RG_TIME_RET(RG_S_DECODE, railgun_ref_decode(r_wire, r)) ||
      !RG_TIME_RET(RG_S_DECODE, railgun_ref_decode(a_wire, a)))
    return false;

  if (!RG_TIME_RET(RG_S_SUBGROUP, railgun_ref_is_prime_order(a)) ||
      !RG_TIME_RET(RG_S_SUBGROUP, railgun_ref_is_prime_order(r)))
    return false;

  fp_from_be(in[0], r);
  fp_from_be(in[1], r + 32);
  fp_from_be(in[2], a);
  fp_from_be(in[3], a + 32);
  fp_from_be(in[4], message);

  if (optimized)
    RG_TIME_VOID(RG_S_POSEIDON, poseidon_opt(h, in));
  else
    RG_TIME_VOID(RG_S_POSEIDON, poseidon_ref(h, in));

  fp_to_limbs(h_limbs, h);
  mod_l_small(c_limbs, h_limbs);

  limbs_to_be(hash, h_limbs);
  limbs_to_be(challenge, c_limbs);

  rg_private_memcpy(r_edwards, r, 64);

  return true;
}

bool railgun_ref_finish(
    const uint8_t r_edwards[64],
    const uint8_t scalar[32],
    uint8_t signature[64]) {

  uint32_t x[8], y[8], s[8];
  fe fx, fy;

  rg_private_memset(signature, 0, 64);

  if (!canonical(r_edwards, FP_P) ||
      !canonical(r_edwards + 32, FP_P) ||
      !canonical(scalar, L_N))
    return false;

  fp_from_be(fx, r_edwards);
  fp_from_be(fy, r_edwards + 32);

  if (!valid_edwards(fx, fy))
    return false;

  be_to_limbs(x, r_edwards);
  be_to_limbs(y, r_edwards + 32);
  be_to_limbs(s, scalar);

  pack(signature, x, y, s);

  return true;
}
