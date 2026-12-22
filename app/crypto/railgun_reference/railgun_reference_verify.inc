/* Research-only public-data Edwards verification. */
#include "railgun_base8.h"

typedef struct {
  fe x, y, z;
} rg_point_t;

static void rg_identity(rg_point_t *p) {
  rg_private_memset(p, 0, sizeof(*p));
  rg_private_memcpy(p->y, FP_ONE, sizeof(fe));
  rg_private_memcpy(p->z, FP_ONE, sizeof(fe));
}

static bool rg_read_point(
    const uint8_t ed[64], rg_point_t *p) {

  if (!canonical(ed, FP_P) ||
      !canonical(ed + 32, FP_P))
    return false;

  fp_from_be(p->x, ed);
  fp_from_be(p->y, ed + 32);
  rg_private_memcpy(p->z, FP_ONE, sizeof(fe));

  return valid_edwards(p->x, p->y);
}

static bool rg_add(
    const rg_point_t *p,
    const rg_point_t *q,
    const fe a, const fe d,
    rg_point_t *out) {

  fe A, B, C, D, E, F, G, t, u, v;
  rg_point_t result;

  fp_mul(A, p->z, q->z);
  fp_mul(B, A, A);
  fp_mul(C, p->x, q->x);
  fp_mul(D, p->y, q->y);
  fp_mul(t, C, D);
  fp_mul(E, d, t);

  fp_sub(F, B, E);
  fp_add(G, B, E);

  fp_add(t, p->x, p->y);
  fp_add(u, q->x, q->y);
  fp_mul(v, t, u);
  fp_sub(t, v, C);
  fp_sub(u, t, D);

  fp_mul(t, A, F);
  fp_mul(result.x, t, u);

  fp_mul(t, a, C);
  fp_sub(u, D, t);
  fp_mul(t, A, G);
  fp_mul(result.y, t, u);

  fp_mul(result.z, F, G);

  if (zero_fe(result.z))
    return false;

  *out = result;
  return true;
}

static bool rg_mul(
    const rg_point_t *p,
    const uint8_t scalar[32],
    rg_point_t *out) {

  fe a, d;
  rg_point_t acc, next;

  small_fe(a, 168700);
  small_fe(d, 168696);
  rg_identity(&acc);

  for (unsigned i = 0; i < 32; ++i) {
    for (unsigned bit = 0; bit < 8; ++bit) {
      if (!rg_add(&acc, &acc, a, d, &next))
        return false;
      acc = next;

      if (scalar[i] & (0x80u >> bit)) {
        if (!rg_add(&acc, p, a, d, &next))
          return false;
        acc = next;
      }
    }
  }

  *out = acc;
  return true;
}

static bool rg_equal(
    const rg_point_t *p,
    const rg_point_t *q) {

  fe x1, x2, y1, y2;

  if (zero_fe(p->z) || zero_fe(q->z))
    return false;

  fp_mul(x1, p->x, q->z);
  fp_mul(x2, q->x, p->z);
  fp_mul(y1, p->y, q->z);
  fp_mul(y2, q->y, p->z);

  return equal_fe(x1, x2) &&
         equal_fe(y1, y2);
}

static bool rg_prime_order(const rg_point_t *p) {
  uint8_t order[32];
  rg_point_t result, identity;

  limbs_to_be(order, L_N);
  rg_identity(&identity);

  if (rg_equal(p, &identity))
    return false;

  return rg_mul(p, order, &result) &&
         rg_equal(&result, &identity);
}

bool railgun_ref_is_prime_order(
    const uint8_t edwards[64]) {

  rg_point_t p;

  return rg_read_point(edwards, &p) &&
         rg_prime_order(&p);
}

bool railgun_ref_verify(
    const uint8_t a_wire[65],
    const uint8_t r_edwards[64],
    const uint8_t challenge[32],
    const uint8_t scalar[32]) {

  uint8_t ae[64];
  rg_point_t A, R, B8, lhs, rhs, ca, next;
  fe a, d;

  if (!canonical(challenge, L_N) ||
      !canonical(scalar, L_N) ||
      !railgun_ref_decode(a_wire, ae))
    return false;

  if (!rg_read_point(ae, &A) ||
      !rg_read_point(r_edwards, &R) ||
      !rg_read_point(RG_BASE8, &B8))
    return false;

  if (!rg_prime_order(&A) ||
      !rg_prime_order(&R))
    return false;

  if (!rg_mul(&B8, scalar, &lhs) ||
      !rg_mul(&A, challenge, &ca))
    return false;

  small_fe(a, 168700);
  small_fe(d, 168696);

  for (unsigned i = 0; i < 3; ++i) {
    if (!rg_add(&ca, &ca, a, d, &next))
      return false;
    ca = next;
  }

  if (!rg_add(&R, &ca, a, d, &rhs))
    return false;

  return rg_equal(&lhs, &rhs);
}
