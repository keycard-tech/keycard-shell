#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "error.h"
#include "hal_host.h"
#include "keycard/keycard.h"
#include "keycard/keycard_railgun_reference.h"
#include "keycard/research_local/research_activation.h"
#include "research_hybrid_binding.h"
#include "sc_card.h"
#include "sc_v2_card.h"
#include "unity.h"

/* Test-only keys. No physical card identities. */
static const uint8_t ID[32] = {1};
static const uint8_t EPH[32] = {2};
static const uint8_t IMPOSTOR[32] = {3};
static const uint8_t PIN[KEYCARD_PIN_LEN] = {
    '0', '0', '0', '0', '0', '0'
};

#define RNG_SEED 0x5eedULL

uint8_t rg_hybrid_pinned_cert[98];

static keycard_t kc;
static v2_card_t card;
static unsigned prompts, samples;
static uint32_t ticks;

/*
 * Each scenario names the first point at which the card misbehaves. The predicates below
 * derive, from the scenario alone, which exchanges the shell performs and which gates it
 * must refuse at. Gates refuse before any PIN prompt is shown, so those scenarios assert
 * zero prompts, zero VERIFY commands and a closed session.
 *
 * G1: unsupported application version      (UNSUPPORTED_VERSION, UNINITIALIZED_CARD)
 * G2: invalid or unsupported status        (UNSUPPORTED_STATUS)
 * G3: generic VERIFY status and transport  (VERIFY_SW_6982, VERIFY_SW_6983, VERIFY_TRANSPORT)
 * G4: status transport, status parse and   (STATUS_TRANSPORT, STATUS_PARSE, APP_INFO_PARSE)
 *     application-info parse failures
 */
enum scenario {
  BAD_IDENTITY,
  BAD_SIGNER,
  UNSUPPORTED_VERSION,
  UNINITIALIZED_CARD,
  UNSUPPORTED_STATUS,
  APP_INFO_PARSE,
  BAD_HANDSHAKE,
  STATUS_TRANSPORT,
  STATUS_PARSE,
  LOW_RETRIES,
  CANCEL_PIN,
  MALFORMED_PIN,
  LOST_CHANNEL,
  WRONG_PIN,
  VERIFY_SW_6982,
  VERIFY_SW_6983,
  VERIFY_TRANSPORT,
  SIGN_FAILURE,
  DUPLICATE_R,
  TWO_RETRIES,
  RETRIES_0,
  RETRIES_4,
  RETRIES_10,
  RETRIES_11,
  RETRIES_127,
  RETRIES_128,
  RETRIES_255,
  SUCCESS
};

static enum scenario mode;

/* The retry count the card reports for each scenario. The default is the firmware's
 * three. 0 and 1 end the gate with ERR_RETRY; 11 and above, and 0xff (unavailable),
 * end it with ERR_DATA before any PIN prompt. */
static uint8_t retries_for(enum scenario m) {
  switch (m) {
    case LOW_RETRIES: return 1;
    case RETRIES_0: return 0;
    case TWO_RETRIES: return 2;
    case RETRIES_4: return 4;
    case RETRIES_10: return 10;
    case RETRIES_11: return 11;
    case RETRIES_127: return 127;
    case RETRIES_128: return 128;
    case RETRIES_255: return 255;
    default: return 3;
  }
}

/* Counts inside the research contract, 2..10: the run reaches VERIFY and signs. */
static bool accepted(enum scenario m) {
  return m == SUCCESS || m == TWO_RETRIES || m == RETRIES_4 || m == RETRIES_10;
}

/* Counts the gate must refuse before any PIN prompt or VERIFY. */
static bool refused_before_prompt(enum scenario m) {
  return m == LOW_RETRIES || m == RETRIES_0 || m == RETRIES_11 ||
         m == RETRIES_127 || m == RETRIES_128 || m == RETRIES_255;
}

uint32_t rg_test_clock(void) {
  return ++ticks;
}

void setUp(void) {
  hal_host_sc_reset();
  hal_host_aes_reset();

  memset(&kc, 0, sizeof(kc));
  smartcard_init(&kc.sc);

  prompts = samples = ticks = 0;

  v2_card_init(&card, ID, EPH);
  v2_card_cert_sign(&card, SC_V2_CA_PRIV);

  memcpy(rg_hybrid_pinned_cert, card.cert,
         sizeof(rg_hybrid_pinned_cert));

  sc_card_activate(&kc.sc);
}

void tearDown(void) {}

/* Deliberately mock only the final signing operation.
 * The existing secure_channel_v2 suite tests the real
 * RAILGUN candidate signer independently.
 */
app_err_t keycard_railgun_reference_candidate(
    keycard_t *keycard,
    const uint8_t expected_a[65],
    const uint8_t message[32],
    uint8_t signature[64]) {

  (void)expected_a;
  (void)message;

  TEST_ASSERT_TRUE(keycard->ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V2, keycard->ch.version);
  TEST_ASSERT_EQUAL_UINT(1, prompts);

  samples++;

  if (mode == SIGN_FAILURE)
    return ERR_CRYPTO;

  memset(signature,
         mode == DUPLICATE_R ? 1 : samples,
         64);

  return ERR_OK;
}

static bool read_pin(uint8_t *pin, uint8_t retries) {
  /* An out-of-contract count reaching the prompt is a failure in itself. */
  TEST_ASSERT_FALSE(refused_before_prompt(mode));
  TEST_ASSERT_EQUAL_UINT8(retries_for(mode), retries);
  prompts++;

  TEST_ASSERT_EQUAL_UINT(1, prompts);
  TEST_ASSERT_TRUE(kc.ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V2, kc.ch.version);

  /* SELECT identity, SELECT signer, OPEN, STATUS.
   * VERIFY must not have been transmitted yet.
   */
  sc_card_assert_no_apdu(4);

  memcpy(pin, PIN, sizeof(PIN));

  if (mode == MALFORMED_PIN)
    pin[0] = 'X';

  if (mode == LOST_CHANNEL)
    securechannel_close(&kc.ch);

  return mode != CANCEL_PIN;
}

/* Gates that refuse on the signer's application info, before any SCv2 open. */
static bool stops_at_signer(enum scenario m) {
  return m == BAD_IDENTITY || m == BAD_SIGNER ||
         m == UNSUPPORTED_VERSION || m == UNINITIALIZED_CARD ||
         m == UNSUPPORTED_STATUS || m == APP_INFO_PARSE;
}

/* The shell sends STATUS (a fourth block), so the PIN gates are behind it. */
static bool reaches_status(enum scenario m) {
  return !stops_at_signer(m) && m != BAD_HANDSHAKE;
}

static bool reads_pin(enum scenario m) {
  return reaches_status(m) && !refused_before_prompt(m) &&
         m != STATUS_TRANSPORT && m != STATUS_PARSE;
}

static bool sends_verify(enum scenario m) {
  return m == WRONG_PIN || m == VERIFY_SW_6982 || m == VERIFY_SW_6983 ||
         m == VERIFY_TRANSPORT || m == SIGN_FAILURE ||
         m == DUPLICATE_R || accepted(m);
}

/* A bare TLV_PUB_KEY answer: the uninitialised applet, which the parser reports as version 0. */
static size_t uninitialized_info(uint8_t *out, size_t max) {
  TEST_ASSERT_LESS_OR_EQUAL_UINT(max, APP_INFO_PUBKEY_LEN + 4);

  out[0] = 0x80;
  out[1] = APP_INFO_PUBKEY_LEN;
  memcpy(out + 2, card.cert, APP_INFO_PUBKEY_LEN);
  out[2 + APP_INFO_PUBKEY_LEN] = 0x90;
  out[3 + APP_INFO_PUBKEY_LEN] = 0x00;

  return 4 + APP_INFO_PUBKEY_LEN;
}

static void assert_select(unsigned index,
                          const uint8_t aid[8]) {
  uint8_t apdu[256];
  size_t len = sc_card_apdu(index, apdu, sizeof(apdu));

  TEST_ASSERT_TRUE(len >= 13);
  TEST_ASSERT_EQUAL_HEX8(0xa4, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8(8, apdu[4]);
  TEST_ASSERT_EQUAL_MEMORY(aid, apdu + 5, 8);
}

/*
 * The error each refusal returns, from the gate that refuses (app/keycard/research_local/
 * research_activation.c): identity and signer certificate comparisons return ERR_MISMATCH;
 * the version gate returns ERR_VERSION; application info, status and status-template parse
 * failures and the status-gate return ERR_DATA; the retry gate returns ERR_RETRY below two retries and ERR_DATA above ten; a
 * cancelled PIN returns ERR_CANCEL; a closed or refused secure channel, a failed VERIFY status
 * word and a failed signing sample return ERR_CRYPTO; a transport failure returns ERR_TXRX.
 */
static app_err_t expected_error(enum scenario m) {
  switch (m) {
    case BAD_IDENTITY:
    case BAD_SIGNER:
      return ERR_MISMATCH;
    case UNSUPPORTED_VERSION:
    case UNINITIALIZED_CARD:
      return ERR_VERSION;
    case UNSUPPORTED_STATUS:
    case APP_INFO_PARSE:
    case STATUS_PARSE:
    case MALFORMED_PIN:
    case RETRIES_11:
    case RETRIES_127:
    case RETRIES_128:
    case RETRIES_255:
      return ERR_DATA;
    case LOW_RETRIES:
    case RETRIES_0:
      return ERR_RETRY;
    case CANCEL_PIN:
      return ERR_CANCEL;
    case STATUS_TRANSPORT:
    case VERIFY_TRANSPORT:
      return ERR_TXRX;
    case BAD_HANDSHAKE:
    case LOST_CHANNEL:
    case WRONG_PIN:
    case VERIFY_SW_6982:
    case VERIFY_SW_6983:
    case SIGN_FAILURE:
    case DUPLICATE_R:
      return ERR_CRYPTO;
    default:
      return ERR_OK;
  }
}

static void run_case(enum scenario scenario) {
  mode = scenario;

  uint8_t reply[256];
  uint8_t expected_pin[256];
  size_t expected_pin_len = 0;

  memcpy(reply, card.cert, 98);

  if (mode == BAD_IDENTITY)
    reply[0] ^= 1;

  reply[98] = 0x90;
  reply[99] = 0x00;
  sc_card_answer(reply, 100, 0);

  unsigned sent = 1;

  if (mode != BAD_IDENTITY) {
    uint8_t cert[98];
    memcpy(cert, card.cert, sizeof(cert));

    if (mode == BAD_SIGNER)
      cert[0] ^= 1;

    size_t len;

    if (mode == UNINITIALIZED_CARD) {
      len = uninitialized_info(reply, sizeof(reply));
    } else if (mode == UNSUPPORTED_VERSION) {
      len = sc_card_app_info_v4_full(
          reply, sizeof(reply), 0x0300, cert,
          APP_INFO_KEY_UID_LEN, APP_STATUS_INITIALIZED);
    } else if (mode == UNSUPPORTED_STATUS) {
      /* No APP_STATUS_INITIALIZED bit: the parser reports NOT_INITIALIZED. */
      len = sc_card_app_info_v4_full(
          reply, sizeof(reply), 0x0401, cert,
          APP_INFO_KEY_UID_LEN, 0x00);
    } else {
      len = sc_card_app_info_v4_full(
          reply, sizeof(reply), 0x0401, cert,
          APP_INFO_KEY_UID_LEN, APP_STATUS_INITIALIZED);
    }

    if (mode == APP_INFO_PARSE)
      reply[0] ^= 0x01; /* 0xa4 -> 0xa5: the application template is not a template */

    sc_card_answer(reply, len, 1);
    sent = 2;
  }

  if (!stops_at_signer(mode)) {
    hal_host_rng_seed(RNG_SEED);
    v2_card_draws(&card);

    size_t len = v2_card_open_answer(
        &card,
        mode == BAD_HANDSHAKE ? IMPOSTOR : ID,
        reply, sizeof(reply));

    sc_card_answer(reply, len, 2);
    sent = 3;
  }

  if (reaches_status(mode)) {
    /* STATUS_TRANSPORT leaves the reply unqueued: the card never answers. */
    if (mode != STATUS_TRANSPORT) {
      uint8_t plain[32];
      uint8_t retries = retries_for(mode);

      size_t len = sc_card_status_plain(plain, retries, 16);

      if (mode == STATUS_PARSE)
        plain[0] = 0xa4; /* not the status template */

      len = v2_card_reply(&card, plain, len, reply);

      sc_card_answer(reply, len, 3);
    }

    sent = 4;
  }

  if (sends_verify(mode)) {
    v2_card_expect_command(
        &card, 0x20, 0, 0, PIN, sizeof(PIN),
        expected_pin, &expected_pin_len);

    if (mode != VERIFY_TRANSPORT) {
      const uint8_t plain[2] = {
          mode == WRONG_PIN ? 0x63 :
          mode == VERIFY_SW_6982 ? 0x69 :
          mode == VERIFY_SW_6983 ? 0x69 : 0x90,
          mode == WRONG_PIN ? 0xc2 :
          mode == VERIFY_SW_6982 ? 0x82 :
          mode == VERIFY_SW_6983 ? 0x83 : 0x00
      };

      size_t len = v2_card_reply(
          &card, plain, sizeof(plain), reply);

      sc_card_answer(reply, len, 4);
    }

    sent = 5;
  }

  uint8_t signatures[RG_SAMPLE_COUNT][64];
  const uint8_t zero[RG_SAMPLE_COUNT][64] = {{0}};

  memset(signatures, 0xa5, sizeof(signatures));

  hal_host_rng_seed(RNG_SEED);

  app_err_t rc = rg_research_sign(
      &kc, read_pin, signatures);

  TEST_ASSERT_FALSE(kc.ch.open);

  TEST_ASSERT_EQUAL_UINT(
      reads_pin(mode) ? 1 : 0, prompts);

  assert_select(0, rg_hybrid_identity_aid);

  if (mode != BAD_IDENTITY)
    assert_select(1, rg_hybrid_signer_aid);

  sc_card_assert_no_apdu(sent);

  if (expected_pin_len) {
    uint8_t apdu[256];

    size_t len = sc_card_apdu(
        4, apdu, sizeof(apdu));

    TEST_ASSERT_EQUAL_UINT(
        6 + expected_pin_len, len);

    TEST_ASSERT_EQUAL_HEX8(0x18, apdu[1]);

    TEST_ASSERT_EQUAL_MEMORY(
        expected_pin, apdu + 5, expected_pin_len);
  }

  if (accepted(mode)) {
    TEST_ASSERT_EQUAL_INT(ERR_OK, rc);
    TEST_ASSERT_EQUAL_UINT(3, samples);

    for (unsigned i = 0; i < 3; ++i)
      TEST_ASSERT_EQUAL_UINT8(i + 1, signatures[i][0]);
  } else {
    TEST_ASSERT_EQUAL_INT(expected_error(mode), rc);
    TEST_ASSERT_EQUAL_MEMORY(
        zero, signatures, sizeof(signatures));

    TEST_ASSERT_EQUAL_UINT(
        mode == SIGN_FAILURE ? 1 :
        mode == DUPLICATE_R ? 2 : 0,
        samples);
  }
}

static void test_bad_identity(void) {
  run_case(BAD_IDENTITY);
}

static void test_bad_signer(void) {
  run_case(BAD_SIGNER);
}

static void test_unsupported_version(void) {
  run_case(UNSUPPORTED_VERSION);
}

static void test_uninitialized_card(void) {
  run_case(UNINITIALIZED_CARD);
}

static void test_unsupported_status(void) {
  run_case(UNSUPPORTED_STATUS);
}

static void test_app_info_parse_failure(void) {
  run_case(APP_INFO_PARSE);
}

static void test_bad_handshake(void) {
  run_case(BAD_HANDSHAKE);
}

static void test_status_transport_failure(void) {
  run_case(STATUS_TRANSPORT);
}

static void test_status_parse_failure(void) {
  run_case(STATUS_PARSE);
}

static void test_low_retries(void) {
  run_case(LOW_RETRIES);
}

static void test_cancel_pin(void) {
  run_case(CANCEL_PIN);
}

static void test_malformed_pin(void) {
  run_case(MALFORMED_PIN);
}

static void test_lost_channel(void) {
  run_case(LOST_CHANNEL);
}

static void test_wrong_pin(void) {
  run_case(WRONG_PIN);
}

static void test_verify_status_6982(void) {
  run_case(VERIFY_SW_6982);
}

static void test_verify_status_6983(void) {
  run_case(VERIFY_SW_6983);
}

static void test_verify_transport_failure(void) {
  run_case(VERIFY_TRANSPORT);
}

static void test_sign_failure(void) {
  run_case(SIGN_FAILURE);
}

static void test_duplicate_commitment(void) {
  run_case(DUPLICATE_R);
}

static void test_two_retries(void) {
  run_case(TWO_RETRIES);
}

static void test_retries_zero(void) {
  run_case(RETRIES_0);
}

static void test_retries_four(void) {
  run_case(RETRIES_4);
}

static void test_retries_ten(void) {
  run_case(RETRIES_10);
}

static void test_retries_eleven(void) {
  run_case(RETRIES_11);
}

static void test_retries_127(void) {
  run_case(RETRIES_127);
}

static void test_retries_128(void) {
  run_case(RETRIES_128);
}

static void test_retries_255(void) {
  run_case(RETRIES_255);
}

static void test_success(void) {
  run_case(SUCCESS);
}

int main(void) {
  UNITY_BEGIN();

  RUN_TEST(test_bad_identity);
  RUN_TEST(test_bad_signer);
  RUN_TEST(test_unsupported_version);
  RUN_TEST(test_uninitialized_card);
  RUN_TEST(test_unsupported_status);
  RUN_TEST(test_app_info_parse_failure);
  RUN_TEST(test_bad_handshake);
  RUN_TEST(test_status_transport_failure);
  RUN_TEST(test_status_parse_failure);
  RUN_TEST(test_low_retries);
  RUN_TEST(test_cancel_pin);
  RUN_TEST(test_malformed_pin);
  RUN_TEST(test_lost_channel);
  RUN_TEST(test_wrong_pin);
  RUN_TEST(test_verify_status_6982);
  RUN_TEST(test_verify_status_6983);
  RUN_TEST(test_verify_transport_failure);
  RUN_TEST(test_sign_failure);
  RUN_TEST(test_duplicate_commitment);
  RUN_TEST(test_two_retries);
  RUN_TEST(test_retries_zero);
  RUN_TEST(test_retries_four);
  RUN_TEST(test_retries_ten);
  RUN_TEST(test_retries_eleven);
  RUN_TEST(test_retries_127);
  RUN_TEST(test_retries_128);
  RUN_TEST(test_retries_255);
  RUN_TEST(test_success);

  return UNITY_END();
}
