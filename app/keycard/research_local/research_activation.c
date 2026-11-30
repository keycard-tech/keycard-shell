#include <string.h>

#include "research_activation.h"
#include "research_hybrid_binding.h"

#include "keycard/application_info.h"
#include "keycard/keycard_cmdset.h"
#include "keycard/keycard_railgun_reference.h"
#include "crypto/memzero.h"

uint32_t rg_auth_ticks[RG_STAGE_COUNT];

uint32_t
    rg_sample_ticks[RG_SAMPLE_COUNT][RG_STAGE_COUNT];

uint32_t *rg_active_ticks = rg_auth_ticks;

static bool valid_reply(const keycard_t *kc) {
  return kc->apdu.lr >= 2 &&
         kc->apdu.lr <= APDU_BUF_LEN;
}

static bool successful_reply(const keycard_t *kc) {
  return valid_reply(kc) &&
         APDU_SW(&kc->apdu) == SW_OK;
}

app_err_t rg_research_sign(
    keycard_t *kc,
    rg_pin_reader_t read_pin,
    uint8_t signatures[RG_SAMPLE_COUNT][64]) {

  app_err_t err = ERR_CRYPTO;
  app_info_t info = {0};
  app_status_t status = {0};

  uint8_t pin_copy[KEYCARD_PIN_LEN] = {0};

  bool handshake_attempted = false;

  memset(signatures, 0, RG_SAMPLE_COUNT * 64);

  memset(rg_auth_ticks, 0, sizeof(rg_auth_ticks));
  memset(rg_sample_ticks, 0, sizeof(rg_sample_ticks));
  rg_active_ticks = rg_auth_ticks;

  uint32_t auth_start = rg_clock();

  /* Never replace an existing wallet session. */
  if (kc->ch.open)
    return ERR_CRYPTO;

  if (!read_pin)
    return ERR_DATA;

  /* Exact research identity applet, no fallback AID. */
  err = RG_TIME_RET(RG_A_IDENTITY, keycard_cmd_select(
      kc, rg_hybrid_identity_aid, sizeof(rg_hybrid_identity_aid)));

  if (err != ERR_OK)
    goto done;

  err = ERR_MISMATCH;

  if (!successful_reply(kc) ||
      APDU_RESP_LEN(&kc->apdu) != sizeof(rg_hybrid_pinned_cert) ||
      memcmp(APDU_RESP(&kc->apdu),
             rg_hybrid_pinned_cert,
             sizeof(rg_hybrid_pinned_cert)) != 0)
    goto done;

  /* Select only the dedicated research signer. */
  err = RG_TIME_RET(RG_A_SIGNER, keycard_cmd_select(
      kc, rg_hybrid_signer_aid, sizeof(rg_hybrid_signer_aid)));

  if (err != ERR_OK)
    goto done;

  err = ERR_DATA;

  if (!successful_reply(kc))
    goto done;

  err = application_info_parse(
      APDU_RESP(&kc->apdu),
      APDU_RESP_LEN(&kc->apdu),
      &info);

  if (err != ERR_OK)
    goto done;

  err = ERR_VERSION;

  if (info.version < 0x0400)
    goto done;

  err = ERR_DATA;

  if (info.status != INIT_NO_KEYS &&
      info.status != INIT_WITH_KEYS)
    goto done;

  /* Signer SELECT must expose the same pinned identity. */
  err = ERR_MISMATCH;

  if (memcmp(info.v4.cert_data,
             rg_hybrid_pinned_cert,
             sizeof(rg_hybrid_pinned_cert)) != 0)
    goto done;

  /*
   * Existing SCv2 implementation verifies possession
   * of the pinned identity's private key.
   * No CA substitution or persistent whitelist entry.
   */
  handshake_attempted = true;

  err = RG_TIME_RET(RG_A_HANDSHAKE, securechannel_open(
      &kc->ch, &kc->sc, &kc->apdu,
      SC_V2, info.v4.cert_data));

  if (err != ERR_OK)
    goto done;

  err = ERR_CRYPTO;

  if (!kc->ch.open || kc->ch.version != SC_V2)
    goto done;

  /* Refuse PIN attempts close to lockout. */
  err = RG_TIME_RET(RG_A_STATUS, keycard_cmd_get_status(kc));

  if (err != ERR_OK)
    goto done;

  err = ERR_DATA;

  if (!successful_reply(kc))
    goto done;

  err = application_status_parse(
      APDU_RESP(&kc->apdu),
      APDU_RESP_LEN(&kc->apdu),
      &status);

  if (err != ERR_OK)
    goto done;

  err = ERR_RETRY;

  if (status.pin_retries < RG_PIN_RETRIES_MIN)
    goto done;

  /* Refuse counts above the contract before any PIN prompt, so the reader never receives them. */
  err = ERR_DATA;

  if (status.pin_retries > RG_PIN_RETRIES_MAX)
    goto done;

  /*
   * Request credentials only after authentication of
   * the pinned research identity and retry-count check.
   * Exclude interactive PIN collection from timings.
   */
  uint32_t pin_wait_start = rg_clock();
  bool pin_read = read_pin(pin_copy, status.pin_retries);
  auth_start += rg_clock() - pin_wait_start;

  err = ERR_CANCEL;

  if (!pin_read)
    goto done;

  err = ERR_CRYPTO;

  if (!kc->ch.open || kc->ch.version != SC_V2)
    goto done;

  err = ERR_DATA;

  for (unsigned i = 0; i < KEYCARD_PIN_LEN; ++i) {
    if (pin_copy[i] < '0' || pin_copy[i] > '9')
      goto done;
  }

  /* Exactly one PIN attempt. */

  err = RG_TIME_RET(RG_A_PIN, keycard_cmd_verify_pin(kc, pin_copy));

  memzero(pin_copy, sizeof(pin_copy));

  if (err != ERR_OK)
    goto done;

  err = ERR_CRYPTO;

  if (!successful_reply(kc))
    goto done;

  /*
   * Previously validated B1/B2/B3 path:
   * public-key binding, subgroup checks,
   * challenge computation, final EdDSA verification.
   */
  rg_record(RG_A_TOTAL, auth_start);

  for (unsigned i = 0; i < RG_SAMPLE_COUNT; ++i) {
    rg_active_ticks = rg_sample_ticks[i];

    err = RG_TIME_RET(
        RG_S_TOTAL,
        keycard_railgun_reference_candidate(
            kc, rg_hybrid_expected_a,
            rg_hybrid_message, signatures[i]));

    if (err != ERR_OK)
      goto done;

    /*
     * The first 32 packed bytes encode R8.
     * Reject duplicate commitments across samples.
     */
    for (unsigned j = 0; j < i; ++j) {
      if (!memcmp(signatures[i], signatures[j], 32)) {
        err = ERR_CRYPTO;
        goto done;
      }
    }
  }

done:
  memzero(pin_copy, sizeof(pin_copy));

  if (handshake_attempted)
    securechannel_close(&kc->ch);

  if (err != ERR_OK)
    memset(signatures, 0, RG_SAMPLE_COUNT * 64);

  return err;
}
