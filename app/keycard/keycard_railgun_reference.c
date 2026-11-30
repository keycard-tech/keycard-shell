#include "keycard/research_local/research_timing.h"
#include <string.h>

#include "keycard_railgun_reference.h"
#include "crypto/railgun_reference/railgun_reference_signer.h"

static app_err_t exchange(
    keycard_t *kc,
    uint8_t ins,
    const uint8_t *input,
    uint8_t length,
    uint8_t *output,
    uint16_t expected_length) {

  SC_BUF(data, 32);

  if (!kc->ch.open ||
      kc->ch.version != SC_V2)
    return ERR_CRYPTO;

  if (length > 32)
    return ERR_DATA;

  memset(data, 0, sizeof(data));

  if (length)
    memcpy(data, input, length);

  APDU_RESET(&kc->apdu);
  APDU_CLA(&kc->apdu) = 0x80;
  APDU_INS(&kc->apdu) = ins;
  APDU_P1(&kc->apdu) = 0;
  APDU_P2(&kc->apdu) = 0;

  app_err_t err = securechannel_send_apdu(
      &kc->sc, &kc->ch, &kc->apdu,
      data, length);

  if (err != ERR_OK)
    return err;

  if (kc->apdu.lr < 2 ||
      kc->apdu.lr > APDU_BUF_LEN)
    return ERR_DATA;

  if (APDU_SW(&kc->apdu) != SW_OK)
    return ERR_HW;

  if (APDU_RESP_LEN(&kc->apdu) != expected_length)
    return ERR_DATA;

  memcpy(output, APDU_RESP(&kc->apdu),
         expected_length);

  return ERR_OK;
}

app_err_t keycard_railgun_reference_candidate(
    keycard_t *kc,
    const uint8_t expected_a[65],
    const uint8_t message[32],
    uint8_t signature[64]) {

  uint8_t a[65], r[65], ed[64];
  uint8_t hash[32], challenge[32], scalar[32];

  app_err_t err = ERR_CRYPTO;

  memset(signature, 0, 64);

  if (!kc->ch.open ||
      kc->ch.version != SC_V2)
    return ERR_CRYPTO;

  /* B1: bind the operation to the expected key. */
  err = RG_TIME_RET(RG_S_B1, exchange(kc, 0xB1, NULL, 0, a, 65));

  if (err != ERR_OK)
    goto failure;

  if (memcmp(a, expected_a, 65) != 0) {
    err = ERR_MISMATCH;
    goto failure;
  }

  if (!RG_TIME_RET(RG_S_DECODE, railgun_ref_decode(a, ed)) ||
      !RG_TIME_RET(RG_S_SUBGROUP, railgun_ref_is_prime_order(ed))) {
    err = ERR_CRYPTO;
    goto failure;
  }

  /* B2: create a fresh modular signing session. */
  err = RG_TIME_RET(RG_S_B2, exchange(kc, 0xB2, NULL, 0, r, 65));

  if (err != ERR_OK)
    goto failure;

  if (!railgun_ref_challenge(
          r, a, message, true,
          ed, hash, challenge)) {
    err = ERR_CRYPTO;
    goto failure;
  }

  /* B3: consume the session exactly once. */
  err = RG_TIME_RET(RG_S_B3, exchange(kc, 0xB3, challenge, 32,
                 scalar, 32));

  if (err != ERR_OK)
    goto failure;

  if (!RG_TIME_RET(RG_S_VERIFY, railgun_ref_verify(a, ed, challenge, scalar))) {
    err = ERR_CRYPTO;
    goto failure;
  }

  if (!RG_TIME_RET(RG_S_PACK, railgun_ref_finish(ed, scalar, signature))) {
    err = ERR_CRYPTO;
    goto failure;
  }

  return ERR_OK;

failure:
  memset(signature, 0, 64);

  /* Never continue after an ambiguous signing failure. */
  securechannel_close(&kc->ch);

  return err;
}
