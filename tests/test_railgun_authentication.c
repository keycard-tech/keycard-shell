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

enum scenario {
  BAD_IDENTITY,
  BAD_SIGNER,
  BAD_HANDSHAKE,
  LOW_RETRIES,
  CANCEL_PIN,
  MALFORMED_PIN,
  LOST_CHANNEL,
  WRONG_PIN,
  SIGN_FAILURE,
  DUPLICATE_R,
  TWO_RETRIES,
  SUCCESS
};

static enum scenario mode;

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
    const uint8_t *expected_a,
    const uint8_t *message,
    uint8_t *signature) {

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
  TEST_ASSERT_EQUAL_UINT8(
      mode == TWO_RETRIES ? 2 : 3, retries);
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

static void assert_select(unsigned index,
                          const uint8_t aid[8]) {
  uint8_t apdu[256];
  size_t len = sc_card_apdu(index, apdu, sizeof(apdu));

  TEST_ASSERT_TRUE(len >= 13);
  TEST_ASSERT_EQUAL_HEX8(0xa4, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8(8, apdu[4]);
  TEST_ASSERT_EQUAL_MEMORY(aid, apdu + 5, 8);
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

  unsigned expected_apdus = 1;

  if (mode != BAD_IDENTITY) {
    uint8_t cert[98];
    memcpy(cert, card.cert, sizeof(cert));

    if (mode == BAD_SIGNER)
      cert[0] ^= 1;

    size_t len = sc_card_app_info_v4(
        reply, sizeof(reply), 0x0401, cert);

    sc_card_answer(reply, len, 1);
    expected_apdus = 2;
  }

  if (mode > BAD_SIGNER) {
    hal_host_rng_seed(RNG_SEED);
    v2_card_draws(&card);

    size_t len = v2_card_open_answer(
        &card,
        mode == BAD_HANDSHAKE ? IMPOSTOR : ID,
        reply, sizeof(reply));

    sc_card_answer(reply, len, 2);
    expected_apdus = 3;
  }

  if (mode > BAD_HANDSHAKE) {
    uint8_t plain[32];

    size_t len = sc_card_status_plain(
        plain, mode == LOW_RETRIES ? 1 :
               mode == TWO_RETRIES ? 2 : 3, 16);

    len = v2_card_reply(&card, plain, len, reply);

    sc_card_answer(reply, len, 3);
    expected_apdus = 4;
  }

  if (mode >= WRONG_PIN) {
    const uint8_t plain[2] = {
        mode == WRONG_PIN ? 0x63 : 0x90,
        mode == WRONG_PIN ? 0xc2 : 0x00
    };

    v2_card_expect_command(
        &card, 0x20, 0, 0, PIN, sizeof(PIN),
        expected_pin, &expected_pin_len);

    size_t len = v2_card_reply(
        &card, plain, sizeof(plain), reply);

    sc_card_answer(reply, len, 4);
    expected_apdus = 5;
  }

  uint8_t signatures[RG_SAMPLE_COUNT][64];
  const uint8_t zero[RG_SAMPLE_COUNT][64] = {{0}};

  memset(signatures, 0xa5, sizeof(signatures));

  hal_host_rng_seed(RNG_SEED);

  app_err_t rc = rg_research_sign(
      &kc, read_pin, signatures);

  TEST_ASSERT_FALSE(kc.ch.open);

  TEST_ASSERT_EQUAL_UINT(
      mode >= CANCEL_PIN ? 1 : 0, prompts);

  assert_select(0, rg_hybrid_identity_aid);

  if (mode != BAD_IDENTITY)
    assert_select(1, rg_hybrid_signer_aid);

  sc_card_assert_no_apdu(expected_apdus);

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

  if (mode == SUCCESS || mode == TWO_RETRIES) {
    TEST_ASSERT_EQUAL_INT(ERR_OK, rc);
    TEST_ASSERT_EQUAL_UINT(3, samples);

    for (unsigned i = 0; i < 3; ++i)
      TEST_ASSERT_EQUAL_UINT8(i + 1, signatures[i][0]);
  } else {
    TEST_ASSERT_NOT_EQUAL(ERR_OK, rc);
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

static void test_bad_handshake(void) {
  run_case(BAD_HANDSHAKE);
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

static void test_sign_failure(void) {
  run_case(SIGN_FAILURE);
}

static void test_duplicate_commitment(void) {
  run_case(DUPLICATE_R);
}

static void test_two_retries(void) {
  run_case(TWO_RETRIES);
}

static void test_success(void) {
  run_case(SUCCESS);
}

int main(void) {
  UNITY_BEGIN();

  RUN_TEST(test_bad_identity);
  RUN_TEST(test_bad_signer);
  RUN_TEST(test_bad_handshake);
  RUN_TEST(test_low_retries);
  RUN_TEST(test_cancel_pin);
  RUN_TEST(test_malformed_pin);
  RUN_TEST(test_lost_channel);
  RUN_TEST(test_wrong_pin);
  RUN_TEST(test_sign_failure);
  RUN_TEST(test_duplicate_commitment);
  RUN_TEST(test_two_retries);
  RUN_TEST(test_success);

  return UNITY_END();
}
