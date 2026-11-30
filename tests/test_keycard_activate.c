#include <string.h>

#include "crypto/ecdsa.h"
#include "crypto/rand.h"
#include "crypto/bip39.h"
#include "crypto/hmac.h"
#include "crypto/slip39.h"
#include "crypto/secp256k1.h"
#include "crypto/sha2.h"
#include "error.h"
#include "framework/test_util.h"
#include "hal_host.h"
#include "iso7816/smartcard.h"
#include "keycard/keycard.h"
#include "keycard/pairing.h"
#include "keycard/scv2_whitelist.h"
#include "keycard/secure_channel_v1.h"
#include "keys_host.h"
#include "sc_card.h"
#include "sc_host.h"
#include "sc_v1_card.h"
#include "sc_v2_card.h"
#include "unity.h"
#include "ui_host.h"
#include "vectors/vectors_bip39.h"
#include "vectors/vectors_slip39.h"

/*
 * keycard_activate is the card's state machine: SELECT, read the application info, pair if the card
 * is not paired yet, open a secure channel, read the card's name, verify the PIN. Everything it
 * decides it announces on the screen, so the seam records which notices appeared and in what order,
 * and the wire records what the card was asked.
 *
 * The card here is scripted rather than emulated: each test queues the answers one exchange needs.
 * Its send-sequence is a counter in this file, because N(S) toggles with every I-block across the
 * whole activation, not per command.
 */

/* TEST-ONLY KEY: invented for these tests, used nowhere else, guarding nothing real.
 *
 * The applet's secure-element key, whose public half the application info carries. */
static const uint8_t SC_PRIV[32] = {0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81, 0x91,
                                    0xa1, 0xb1, 0xc1, 0xd1, 0xe1, 0xf1, 0x02, 0x12,
                                    0x22, 0x32, 0x42, 0x52, 0x62, 0x72, 0x82, 0x92,
                                    0xa2, 0xb2, 0xc2, 0xd2, 0xe2, 0xf2, 0x03, 0x13};

static const uint8_t INSTANCE_UID[APP_INFO_INSTANCE_UID_LEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                                                0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                                                                0xdd, 0xee, 0xff, 0x00};

#define RNG_SEED 0x5eedULL

#define SELECT_APDU "00A4040009A0000008040001010100"

static keycard_t kc;

#ifdef RAILGUN_RESEARCH_TEST
#include "research_normal_identity.h"

/* Synthetic test identity; never a physical card binding. */
uint8_t rg_normal_identity_pin[33];
#endif

/* Once the pairing is agreed the card is a v1 channel, so the same model answers it here. */
static v1_card_t model;
static uint8_t sc_pub[65];
static unsigned card_seq;

/* A modern applet, for the cases that take the v4 branch: its identity key is the device key the
 * certificate is built around, which is also what the whitelist holds. */
static v2_card_t v2;

/* TEST-ONLY KEY: invented for these tests, used nowhere else, guarding nothing real. */
static const uint8_t V2_ID_PRIV[32] = {0x41, 0x51, 0x61, 0x71, 0x81, 0x91, 0xa1, 0xb1,
                                       0xc1, 0xd1, 0xe1, 0xf1, 0x02, 0x12, 0x22, 0x32,
                                       0x42, 0x52, 0x62, 0x72, 0x82, 0x92, 0xa2, 0xb2,
                                       0xc2, 0xd2, 0xe2, 0xf2, 0x03, 0x13, 0x23, 0x33};

/* TEST-ONLY KEY: invented for these tests, used nowhere else, guarding nothing real. */
/* A CA of nobody's but ours, to sign a card's certificate with when the point is that the shell's CA
 * did not. */
/* TEST-ONLY KEY: invented for these tests, used nowhere else, guarding nothing real. */
static const uint8_t OTHER_CA_PRIV[32] = {0x72, 0x82, 0x92, 0xa2, 0xb2, 0xc2, 0xd2, 0xe2,
                                          0xf2, 0x03, 0x13, 0x23, 0x33, 0x43, 0x53, 0x63,
                                          0x73, 0x83, 0x93, 0xa3, 0xb3, 0xc3, 0xd3, 0xe3,
                                          0xf3, 0x04, 0x14, 0x24, 0x34, 0x44, 0x54, 0x64};

static const uint8_t V2_EPHEM_PRIV[32] = {0x51, 0x61, 0x71, 0x81, 0x91, 0xa1, 0xb1, 0xc1,
                                          0xd1, 0xe1, 0xf1, 0x02, 0x12, 0x22, 0x32, 0x42,
                                          0x52, 0x62, 0x72, 0x82, 0x92, 0xa2, 0xb2, 0xc2,
                                          0xd2, 0xe2, 0xf2, 0x03, 0x13, 0x23, 0x33, 0x43};

void setUp(void) {
#ifdef RAILGUN_RESEARCH_TEST
  memset(rg_normal_identity_pin, 0,
         sizeof(rg_normal_identity_pin));
#endif
  host_ui_reset();
  host_key_reset();
  hal_host_sc_reset();
  /* The pairing store is read on the way to a channel, and the key that encrypts it comes from the
   * one the host flash model boots with. */
  hal_host_flash_reset();
  hal_host_aes_reset();
  memset(&kc, 0, sizeof(kc));
  smartcard_init(&kc.sc);
  card_seq = 0;

  TEST_ASSERT_EQUAL_INT(0, ecdsa_get_public_key65(&secp256k1, SC_PRIV, sc_pub));

}

void tearDown(void) {}

/* The card's next I-block, with its send-sequence taken care of. */
static void card_says(const uint8_t* info, size_t len) { sc_card_answer(info, len, card_seq++); }

static void card_says_status(uint16_t sw) { sc_card_status(sw, card_seq++); }

/* The application info a v3 applet answers SELECT with: its UID, the secure element's key, the
 * version, a free pairing slot, the key UID and the capabilities. The key UID's length is what says
 * whether the card has keys, so a shorter one reports a card that does not. */
static size_t app_info_v3(uint8_t* out, size_t max, uint16_t version, uint8_t key_uid_len) {
  uint8_t inner[160];
  size_t n = 0;

  TEST_ASSERT_LESS_OR_EQUAL_UINT_MESSAGE((unsigned)sizeof(inner),
                                         (unsigned)(16 + 67 + 4 + 3 + key_uid_len + 3), "inner tlv");

  inner[n++] = 0x8f;
  inner[n++] = APP_INFO_INSTANCE_UID_LEN;
  memcpy(&inner[n], INSTANCE_UID, APP_INFO_INSTANCE_UID_LEN);
  n += APP_INFO_INSTANCE_UID_LEN;

  inner[n++] = 0x80;
  inner[n++] = 65;
  memcpy(&inner[n], sc_pub, 65);
  n += 65;

  inner[n++] = 0x02;
  inner[n++] = 2;
  inner[n++] = (uint8_t)(version >> 8);
  inner[n++] = (uint8_t)version;

  inner[n++] = 0x02;
  inner[n++] = 1;
  inner[n++] = 3; /* free pairing slots */

  inner[n++] = 0x8e;
  inner[n++] = key_uid_len;
  memset(&inner[n], 0x5a, key_uid_len);
  n += key_uid_len;

  inner[n++] = 0x8d;
  inner[n++] = 1;
  inner[n++] = 0x00;

  /* A template this long needs the two-octet form of the length, which is what a real applet
   * sends and what the reader accepts. */
  const size_t hdr = (n >= 0x80) ? 3 : 2;
  TEST_ASSERT_LESS_OR_EQUAL_UINT_MESSAGE((unsigned)max, (unsigned)(n + hdr), "out");

  out[0] = 0xa4;
  if (hdr == 3) {
    out[1] = 0x81;
    out[2] = (uint8_t)n;
  } else {
    out[1] = (uint8_t)n;
  }
  memcpy(&out[hdr], inner, n);

  return n + hdr;
}

/* A card in the reader, answering the negotiation. keycard_activate switches it on itself, so the
 * test only queues what the activation reads rather than performing it. */
/* The prefix every test past this point needs: a card selected, paired for the first time, and a
 * channel opened against it. The model is left holding the session keys and the chain, and card_seq
 * has walked the six blocks the handshake costs. The key uid's length is what tells the shell whether
 * the card carries a key, so 0 asks for a card that needs one loaded. */
static void card_paired_and_open(uint8_t key_uid_len) {
  sc_card_present();

  /* Three draws go by before the channel is up: the identify challenge, the pairing challenge and
   * the ephemeral key of the handshake. One stream, taken in the order the module takes them. */
  hal_host_rng_seed(RNG_SEED);
  uint8_t scratch[SHA256_DIGEST_LENGTH];
  random_buffer(scratch, sizeof(scratch));

  uint8_t pairing_challenge[SHA256_DIGEST_LENGTH];
  random_buffer(pairing_challenge, sizeof(pairing_challenge));

  /* The card answers the pairing with a slot and a salt, and what both sides keep is SHA-256 over
   * the pairing secret and that salt. */
  uint8_t salt[SHA256_DIGEST_LENGTH];
  memset(salt, 0xab, sizeof(salt));
  uint8_t pairing_key[SHA256_DIGEST_LENGTH];
  v1_sha256_cat(KEYCARD_DEFAULT_PSK, SHA256_DIGEST_LENGTH, salt, sizeof(salt), pairing_key);

  v1_card_draws(&model, sc_pub, pairing_key);

  uint8_t info[180];
  const size_t info_len = app_info_v3(info, sizeof(info), 0x0302, key_uid_len);
  uint8_t select_answer[182];
  memcpy(select_answer, info, info_len);
  select_answer[info_len] = 0x90;
  select_answer[info_len + 1] = 0x00;
  card_says(select_answer, info_len + 2);

  /* IDENTIFY answered with something that is not a signed certificate, and the user, shown that the
   * card cannot prove itself, says to go on. */
  const uint8_t not_a_cert[] = {0xde, 0xad, 0xbe, 0xef, 0x90, 0x00};
  card_says(not_a_cert, sizeof(not_a_cert));
  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_OK);

  uint8_t pair_reply[2 * SHA256_DIGEST_LENGTH + 2];
  v1_sha256_cat(KEYCARD_DEFAULT_PSK, SHA256_DIGEST_LENGTH, pairing_challenge,
                sizeof(pairing_challenge), pair_reply);
  memset(&pair_reply[SHA256_DIGEST_LENGTH], 0xcd, SHA256_DIGEST_LENGTH);
  pair_reply[sizeof(pair_reply) - 2] = 0x90;
  pair_reply[sizeof(pair_reply) - 1] = 0x00;
  card_says(pair_reply, sizeof(pair_reply));

  uint8_t idx_reply[1 + SHA256_DIGEST_LENGTH + 2];
  idx_reply[0] = 3;
  memcpy(&idx_reply[1], salt, sizeof(salt));
  idx_reply[sizeof(idx_reply) - 2] = 0x90;
  idx_reply[sizeof(idx_reply) - 1] = 0x00;
  card_says(idx_reply, sizeof(idx_reply));

  const unsigned open_seq = card_seq;
  v1_card_queue_open(&model, open_seq);
  card_seq += 2;
}

static uint8_t sealed_want[256];
static size_t sealed_want_len;
/* One sealed command, answered the way a card holding the same chain answers it: the model predicts
 * the block the shell will send and encrypts the reply under that command's own MAC, which moves the
 * chain on both sides. want and want_len are where the model wrote its prediction of the request,
 * for a test that asserts the wire. */
static void card_answer_sealed(uint8_t ins, uint8_t p1, const uint8_t* cmd, size_t cmd_len,
                               const uint8_t* reply_plain, size_t reply_plain_len) {
  uint8_t reply_iv[AES_BLOCK_SIZE];
  v1_card_expect_command(&model, ins, p1, 0, cmd, cmd_len, sealed_want, &sealed_want_len, reply_iv);

  uint8_t reply[256];
  const size_t len = v1_card_reply(&model, reply_iv, reply_plain, reply_plain_len, reply);
  card_says(reply, len);
}

/* A command the card accepts with nothing to say. */
/* A command the card accepts with nothing to say. Every command the activation sends takes P2 0, and
 * P1 where the command says so -- it is inside the MAC, so it has to be predicted. */
static void card_says_ok(uint8_t ins, uint8_t p1, const uint8_t* cmd, size_t cmd_len) {
  const uint8_t accepted[2] = {0x90, 0x00};
  card_answer_sealed(ins, p1, cmd, cmd_len, accepted, sizeof(accepted));
}

/* The card's name, which is the first thing read once the channel is open. The status word inside
 * the plaintext is the card's own answer rather than the transport's, so it is written once here and
 * sealed by whichever channel is answering. */
static void card_says_name(void) {
  uint8_t plain[32];
  card_answer_sealed(0xca, 0, NULL, 0, plain, sc_card_name_plain(plain));
}

static void card_says_retries(uint8_t pin_retries, uint8_t puk_retries) {
  uint8_t plain[32];
  card_answer_sealed(0xf2, 0, NULL, 0, plain, sc_card_status_plain(plain, pin_retries, puk_retries));
}

/* The same three answers over a v2 channel, where the seal is CCM under a counter rather than a CBC
 * chain and the outer header never carries a P1 of its own -- but the inner APDU does, so the model
 * has to be told, exactly as in v1. */
static void card_v2_says(uint8_t ins, uint8_t p1, const uint8_t* cmd, size_t cmd_len,
                         const uint8_t* plain, size_t plain_len) {
  v2_card_expect_command(&v2, ins, p1, 0, cmd, cmd_len, sealed_want, &sealed_want_len);

  uint8_t reply[256];
  const size_t len = v2_card_reply(&v2, plain, plain_len, reply);
  card_says(reply, len);
}

/* A command the card accepts with nothing to say. */
static void card_v2_says_ok(uint8_t ins, uint8_t p1, const uint8_t* cmd, size_t cmd_len) {
  const uint8_t accepted[2] = {0x90, 0x00};
  card_v2_says(ins, p1, cmd, cmd_len, accepted, sizeof(accepted));
}

static void card_v2_says_name(void) {
  uint8_t plain[32];
  card_v2_says(0xca, 0, NULL, 0, plain, sc_card_name_plain(plain));
}

static void card_v2_says_retries(uint8_t pin_retries, uint8_t puk_retries) {
  uint8_t plain[32];
  card_v2_says(0xf2, 0, NULL, 0, plain, sc_card_status_plain(plain, pin_retries, puk_retries));
}

/* ------------------------------------------------------------------ loading a key

   A card with no key of its own is given one, and what it is given depends on how much seed the user
   arrived with: 64 bytes go in raw, anything shorter becomes a BIP-32 master key first. */

/* The BIP-32 master key, framed the way the card wants it: HMAC-SHA512 under "Bitcoin seed", the two
 * halves behind their tags. The HMAC itself is vectors_hmac's business; what these tests pin is that a
 * short seed takes this arm and how the result is framed on the wire. */
static void key_template(const uint8_t* seed, uint32_t seed_len, uint8_t* out) {
  uint8_t tmp[64];
  hmac_sha512((const uint8_t*)"Bitcoin seed", 12, seed, seed_len, tmp);

  out[0] = 0xa1;
  out[1] = 0x44;
  out[2] = 0x81;
  out[3] = 0x20;
  memcpy(&out[4], tmp, 32);
  out[36] = 0x82;
  out[37] = 0x20;
  memcpy(&out[38], &tmp[32], 32);
}

/* GENERATE MNEMONIC answered with the card's own entropy, two bytes per word. P1 is the word count
 * over three, which the model has to predict because it is inside the MAC. */
static void card_generates(uint8_t words_over_three, const uint8_t* entropy, size_t len) {
  uint8_t generated[2 * BIP39_MAX_MNEMONIC_LEN + 2];
  memcpy(generated, entropy, len);
  generated[len] = 0x90;
  generated[len + 1] = 0x00;

  card_answer_sealed(0xd2, words_over_three, NULL, 0, generated, len + 2);
}

/* The card's name, its retries, and a PIN accepted: everything between an open channel and whatever
 * else the card still needs. */
static void card_unlocked(const uint8_t pin[KEYCARD_PIN_LEN]) {
  card_says_name();
  card_says_retries(3, 16);

  host_ui_script_pin(pin);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);
  card_says_ok(0x20, 0, pin, KEYCARD_PIN_LEN);
}

/* A card paired, opened and unlocked, waiting for a key. */
static void card_waiting_for_a_key(const uint8_t pin[KEYCARD_PIN_LEN]) {
  card_paired_and_open(0);
  card_unlocked(pin);
}

/* The load command the model predicted, on the wire where it said it would be -- P1 3 for a seed, P1 2
 * for a key template -- and no trace of the secret in the block. */
static void card_saw_load(uint8_t p1, unsigned block, const uint8_t* secret, size_t secret_len) {
  uint8_t apdu[256];
  const size_t len = sc_card_apdu(block, apdu, sizeof(apdu));

  TEST_ASSERT_EQUAL_UINT8(0x80, apdu[0]);
  TEST_ASSERT_EQUAL_UINT8(0xd0, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8(p1, apdu[2]);
  TEST_ASSERT_EQUAL_UINT(5u + sealed_want_len + 1u, (unsigned)len);
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, len, secret, secret_len));
}

/* Words to indexes in the SLIP-39 wordlist, which has its own and no helper of BIP-39's. */
static uint32_t slip39_words_to_indexes(const char* mnemonic, uint16_t* indexes) {
  uint32_t n = 0;
  const char* word = mnemonic;

  while (*word && (n < SLIP39_MNEMO_LEN)) {
    while (*word == ' ') {
      word++;
    }

    const char* end = word;
    while (*end && (*end != ' ')) {
      end++;
    }

    const size_t len = (size_t)(end - word);
    uint16_t found = 0;
    bool hit = false;
    for (size_t i = 0; i < SLIP39_WORDS_COUNT; i++) {
      if ((strlen(SLIP39_WORDLIST[i]) == len) && (strncmp(SLIP39_WORDLIST[i], word, len) == 0)) {
        found = (uint16_t)i;
        hit = true;
        break;
      }
    }

    TEST_ASSERT_TRUE_MESSAGE(hit, "word outside the SLIP-39 wordlist");
    indexes[n++] = found;
    word = end;
  }

  return n;
}

/* Not every card on the contacts is a Keycard, and the answer to that is a screen and no more
 * exchanges -- the shell does not go on pairing with whatever answered. */
void test_a_card_that_is_not_keycard_is_said_so(void) {
  sc_card_present();
  card_says_status(0x6a82);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_card"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_ready"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));

  /* One block, the SELECT, and the reader switched off afterwards. */
  uint8_t want[32];
  const size_t want_len = test_unhex(SELECT_APDU, want, sizeof(want));

  uint8_t apdu[64];
  TEST_ASSERT_EQUAL_UINT((unsigned)want_len, sc_card_apdu(0, apdu, sizeof(apdu)));
  TEST_ASSERT_EQUAL_MEMORY(want, apdu, want_len);
  TEST_ASSERT_NOT_EQUAL(SC_READY, kc.sc.state);
}

/* An application info that does not parse is the same refusal: the card is not the one the shell
 * expected, whatever it said. */
void test_an_application_info_that_cannot_be_read_is_said_so(void) {
  sc_card_present();

  const uint8_t garbage[] = {0xde, 0xad, 0xbe, 0xef, 0x90, 0x00};
  card_says(garbage, sizeof(garbage));

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_card"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));
  sc_card_assert_no_apdu(1);
}

/* A card older than the shell's minimum is refused on the version, before any pairing is written:
 * an old applet would be given a channel it cannot speak. */
void test_a_card_older_than_the_shell_is_said_so(void) {
  sc_card_present();

  uint8_t info[160];
  const size_t len = app_info_v3(info, sizeof(info), 0x0300, APP_INFO_KEY_UID_LEN);
  uint8_t answer[180];
  memcpy(answer, info, len);
  answer[len] = 0x90;
  answer[len + 1] = 0x00;
  card_says(answer, len + 2);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_ready"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_old_card"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_already_paired"));
  sc_card_assert_no_apdu(1);

  /* The pairing store is untouched, which is what makes this refusal cheap. */
  pairing_t pairing;
  memset(&pairing, 0, sizeof(pairing));
  memcpy(pairing.instance_uid, INSTANCE_UID, APP_INFO_INSTANCE_UID_LEN);
  TEST_ASSERT_EQUAL_INT(ERR_DATA, pairing_read(&pairing));
}

/* The pairing this activation just agreed to, refused by the card that agreed to it: another pass
 * means pairing from scratch and offering the same agreement again, which is not a thing that can
 * mend a refusal. The card is told so, and the pass is not repeated -- while a *stale* pairing still
 * gets its re-pair, which is how a card reset or paired elsewhere comes back. */
void test_a_channel_refused_on_a_fresh_pairing_is_not_asked_again(void) {
  sc_card_present();

  /* The two draws the pass makes before the channel: the identify challenge and the pairing
   * challenge, both of which the card's answers have to be computed over. */
  hal_host_rng_seed(RNG_SEED);
  uint8_t identify_challenge[SHA256_DIGEST_LENGTH];
  random_buffer(identify_challenge, sizeof(identify_challenge));
  (void)identify_challenge;

  uint8_t pairing_challenge[SHA256_DIGEST_LENGTH];
  random_buffer(pairing_challenge, sizeof(pairing_challenge));

  uint8_t info[180];
  const size_t info_len = app_info_v3(info, sizeof(info), 0x0302, APP_INFO_KEY_UID_LEN);
  uint8_t select_answer[182];
  memcpy(select_answer, info, info_len);
  select_answer[info_len] = 0x90;
  select_answer[info_len + 1] = 0x00;
  card_says(select_answer, info_len + 2);

  /* IDENTIFY answered with something that is not a signed certificate, and the user, shown that the
   * card cannot prove itself, says to go on. */
  const uint8_t not_a_cert[] = {0xde, 0xad, 0xbe, 0xef, 0x90, 0x00};
  card_says(not_a_cert, sizeof(not_a_cert));
  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_OK);

  /* The pairing handshake, completed by a card that holds the default pairing secret. */
  uint8_t card_challenge[SHA256_DIGEST_LENGTH];
  memset(card_challenge, 0xcd, sizeof(card_challenge));
  uint8_t pair_reply[2 * SHA256_DIGEST_LENGTH + 2];
  v1_sha256_cat(KEYCARD_DEFAULT_PSK, SHA256_DIGEST_LENGTH, pairing_challenge,
             sizeof(pairing_challenge), pair_reply);
  memcpy(&pair_reply[SHA256_DIGEST_LENGTH], card_challenge, sizeof(card_challenge));
  pair_reply[sizeof(pair_reply) - 2] = 0x90;
  pair_reply[sizeof(pair_reply) - 1] = 0x00;
  card_says(pair_reply, sizeof(pair_reply));

  uint8_t salt[SHA256_DIGEST_LENGTH];
  memset(salt, 0xab, sizeof(salt));
  uint8_t idx_reply[1 + SHA256_DIGEST_LENGTH + 2];
  idx_reply[0] = 3;
  memcpy(&idx_reply[1], salt, sizeof(salt));
  idx_reply[sizeof(idx_reply) - 2] = 0x90;
  idx_reply[sizeof(idx_reply) - 1] = 0x00;
  card_says(idx_reply, sizeof(idx_reply));

  /* The channel: the card answers the key exchange, then cannot MAC its own reply. */
  uint8_t open_answer[SHA256_DIGEST_LENGTH + AES_IV_SIZE + 2];
  memset(open_answer, 0xc0, sizeof(open_answer) - 2);
  open_answer[sizeof(open_answer) - 2] = 0x90;
  open_answer[sizeof(open_answer) - 1] = 0x00;
  card_says(open_answer, sizeof(open_answer));
  card_says_status(0x9000); /* no MAC in it, so the shell will not open it */

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_paired"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_failed"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));

  /* Six commands -- SELECT, IDENTIFY, PAIR twice, the key exchange and its mutual half -- and no
   * second pass: the seventh is what a retry would have put on the wire. */
  sc_card_assert_no_apdu(6);

  /* The pairing that was refused is not left in the store for the next activation to trip over. */
  pairing_t leftover;
  memset(&leftover, 0, sizeof(leftover));
  memcpy(leftover.instance_uid, INSTANCE_UID, APP_INFO_INSTANCE_UID_LEN);
  TEST_ASSERT_EQUAL_INT(ERR_DATA, pairing_read(&leftover));
}

/* A pairing from an earlier life of the card -- it was reset, or paired by another reader -- is worth
 * replacing, so this one does get its second pass. It is the pairing agreed to in the pass itself
 * that is not, and the test above is that one. */
void test_a_stale_pairing_is_erased_and_the_card_asked_again(void) {
  sc_card_present();

  /* A pairing in the store, for this card. */
  pairing_t stored;
  memset(&stored, 0, sizeof(stored));
  memcpy(stored.instance_uid, INSTANCE_UID, APP_INFO_INSTANCE_UID_LEN);
  stored.idx = 3;
  memset(stored.key, 0x11, sizeof(stored.key));
  TEST_ASSERT_EQUAL_INT(ERR_OK, pairing_write(&stored));

  uint8_t info[180];
  const size_t info_len = app_info_v3(info, sizeof(info), 0x0302, APP_INFO_KEY_UID_LEN);
  uint8_t select_answer[182];
  memcpy(select_answer, info, info_len);
  select_answer[info_len] = 0x90;
  select_answer[info_len + 1] = 0x00;
  card_says(select_answer, info_len + 2);

  /* The channel the stored pairing opens is refused. Nothing here depends on what the shell drew,
   * since the mutual half is answered with a block that carries no MAC. */
  uint8_t open_answer[SHA256_DIGEST_LENGTH + AES_IV_SIZE + 2];
  memset(open_answer, 0xc0, sizeof(open_answer) - 2);
  open_answer[sizeof(open_answer) - 2] = 0x90;
  open_answer[sizeof(open_answer) - 1] = 0x00;
  card_says(open_answer, sizeof(open_answer));
  card_says_status(0x9000);

  /* The second pass, which is what the stale pairing bought. Answered with a card that is not a
   * Keycard, so the pass ends there rather than needing a pairing dialogue scripted out. */
  const uint8_t wrong_card[] = {0x6a, 0x82};
  card_says(wrong_card, sizeof(wrong_card));

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_already_paired"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_failed"));

  /* The screen a card that is not a Keycard gets, which is the proof that a second pass ran -- and
   * that the loop stopped on its own, since this failure is not one that asks to be retried. */
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_card"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));

  /* SELECT, the key exchange and its mutual half, then the SELECT of the pass the stale pairing
   * bought -- four blocks, and no fifth. */
  sc_card_assert_no_apdu(4);

  /* And the pairing that was refused is gone from the store, which is what makes the second pass a
   * re-pair rather than the same attempt again. */
  pairing_t leftover;
  memset(&leftover, 0, sizeof(leftover));
  memcpy(leftover.instance_uid, INSTANCE_UID, APP_INFO_INSTANCE_UID_LEN);
  TEST_ASSERT_EQUAL_INT(ERR_DATA, pairing_read(&leftover));
}

/* The path a card actually takes: paired for the first time, its channel opened, its name read, its
 * PIN verified. Everything past the handshake is sealed, so this is the end-to-end agreement between
 * the shell and a card holding the key the pairing just produced -- and that a card which works is
 * left open, with no failure on the screen. */
void test_a_card_is_paired_opened_and_unlocked(void) {
  card_paired_and_open(APP_INFO_KEY_UID_LEN);

  card_says_name();
  card_says_retries(3, 16);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  host_ui_script_pin(PIN);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  card_says_ok(0x20, 0, PIN, sizeof(PIN));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_paired"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_ok"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_pin_ok"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_wrong_pin"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* The channel is left open and the card is what the shell read it to be, which is only true if
   * every sealed reply opened under the keys the model holds. */
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_STRING(SC_CARD_NAME, kc.name);
  TEST_ASSERT_EQUAL_UINT(0x0302, (unsigned)kc.app_version);

  /* Nine blocks and no tenth: SELECT, IDENTIFY, PAIR twice, the key exchange and its mutual half,
   * GET DATA, GET STATUS and VERIFY. */
  sc_card_assert_no_apdu(9);

  /* The PIN went out sealed: the model's prediction is what left, with no PIN anywhere in it. */
  uint8_t apdu[256];
  const size_t len = sc_card_apdu(8, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT(5u + sealed_want_len + 1u, (unsigned)len);
  TEST_ASSERT_EQUAL_UINT8(0x80, apdu[0]);
  TEST_ASSERT_EQUAL_UINT8(0x20, apdu[1]);
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, len, PIN, sizeof(PIN)));
}

/* A wrong PIN is an answer, not a broken session. The card seals its 63cx back, the retry count the
 * card chose is the one shown, and the next PIN goes out under the same chain -- which is what has to
 * be true for the ordinary way of getting it wrong, three attempts, to work at all. */
void test_a_wrong_pin_leaves_the_channel_open_for_the_next_one(void) {
  card_paired_and_open(APP_INFO_KEY_UID_LEN);

  card_says_name();
  card_says_retries(3, 16);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  host_ui_script_pin(PIN);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  const uint8_t two_left[2] = {0x63, 0xc2};
  card_answer_sealed(0x20, 0, PIN, sizeof(PIN), two_left, sizeof(two_left));

  uint8_t first[256];
  const size_t first_len = sealed_want_len;
  memcpy(first, sealed_want, first_len);

  card_says_ok(0x20, 0, PIN, sizeof(PIN));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_pin"));
  TEST_ASSERT_EQUAL_UINT8(2, host_ui_wrong_pin_retries());
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_pin_ok"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* The session outlived the refusal, and the pass ended with the PIN accepted. */
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  sc_card_assert_no_apdu(10);

  /* Two VERIFY commands with the same PIN, sharing nothing but the header -- because the chain moved
   * -- and neither showing the PIN. */
  uint8_t apdu[256];
  const size_t len1 = sc_card_apdu(8, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_MEMORY(first, apdu + 5, first_len);
  TEST_ASSERT_NULL(memmem(apdu, len1, PIN, sizeof(PIN)));

  const size_t len2 = sc_card_apdu(9, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, len2, PIN, sizeof(PIN)));

  TEST_ASSERT_TRUE_MESSAGE(
      memcmp(apdu + 5 + AES_BLOCK_SIZE, first + AES_BLOCK_SIZE, first_len - AES_BLOCK_SIZE) != 0,
      "two VERIFY commands sealed identically");
}

/* A PIN with no retries left is unblocked with the PUK and a new PIN, both typed. One command
 * carries them, in that order, sealed; the card's 9000 ends the pass with the channel open. */
void test_the_puk_unblocks_a_pin_with_no_retries_left(void) {
  card_paired_and_open(APP_INFO_KEY_UID_LEN);

  card_says_name();
  card_says_retries(0, 3);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'7', '7', '7', '7', '7', '7'};
  static const uint8_t PUK[KEYCARD_PUK_LEN] = {'9', '8', '7', '6', '5', '4',
                                               '3', '2', '1', '0', '1', '2'};
  host_ui_script_pin(PIN);
  host_ui_script_puk(PUK);
  host_ui_answer_call("ui_prompt_try_puk", CORE_EVT_UI_OK);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);
  host_ui_answer_call("ui_read_puk", CORE_EVT_UI_OK);

  uint8_t both[KEYCARD_PUK_LEN + KEYCARD_PIN_LEN];
  memcpy(both, PUK, sizeof(PUK));
  memcpy(&both[sizeof(PUK)], PIN, sizeof(PIN));
  card_says_ok(0x22, 0, both, sizeof(both));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_prompt_try_puk"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_read_puk"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_puk_ok"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_wrong_pin"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  sc_card_assert_no_apdu(9);

  /* The unblock is the eighth block, and it carries neither secret in the clear -- which is the whole
   * point of it being a sealed command rather than a bare one. */
  uint8_t apdu[256];
  const size_t len = sc_card_apdu(8, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0x80, apdu[0]);
  TEST_ASSERT_EQUAL_UINT8(0x22, apdu[1]);
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, len, PIN, sizeof(PIN)));
  TEST_ASSERT_NULL(memmem(apdu, len, PUK, sizeof(PUK)));
}

/* Declining the PUK leaves a factory reset as the only way back, and the card is then asked to be set
 * up again from the top. The reset goes out unsealed, with no session to protect it, which is why the
 * block is asserted as bytes rather than through the model. */
void test_declining_the_puk_resets_the_card_and_starts_over(void) {
  card_paired_and_open(APP_INFO_KEY_UID_LEN);

  card_says_name();
  card_says_retries(0, 3);

  host_ui_answer_call("ui_prompt_try_puk", CORE_EVT_UI_CANCELLED);
  host_ui_answer_call("ui_confirm_factory_reset", CORE_EVT_UI_OK);

  card_says_status(0x9000); /* the factory reset, in the clear */

  /* The second pass the reset bought, ended by a card that is not a Keycard -- answering it
   * properly would mean scripting a whole setup again, and the point here is only that the pass
   * started. */
  const uint8_t wrong_card[] = {0x6a, 0x82};
  card_says(wrong_card, sizeof(wrong_card));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  /* The channel was open and the PUK was offered first, so the reset that follows is the refusal's
   * and not some earlier failure's. */
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_ok"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_prompt_try_puk"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_puk"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_confirm_factory_reset"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_card"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));

  /* The eighth block is the reset -- 80 fd aa 55, unsealed -- the ninth is the second SELECT, and
   * nothing comes after it. */
  uint8_t apdu[256];
  sc_card_apdu(8, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0x80, apdu[0]);
  TEST_ASSERT_EQUAL_UINT8(0xfd, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8(0xaa, apdu[2]);
  TEST_ASSERT_EQUAL_UINT8(0x55, apdu[3]);

  sc_card_apdu(9, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0xa4, apdu[1]);
  sc_card_assert_no_apdu(10);
}

/* A card that is initialised but carries no key is given one: the user chooses a generated mnemonic,
 * the card produces the entropy, and the seed derived from it goes back sealed -- the same seed the
 * test derives from the entropy the card handed out, which is what makes the assertion worth making. */
void test_a_card_with_no_keys_is_given_one(void) {
  card_paired_and_open(0);

  host_ui_script_mnemonic(MENU_MNEMO_GENERATE, 12, false);
  host_ui_answer_prompt(CORE_EVT_UI_OK);
  host_ui_answer_call("ui_backup_mnemonic", CORE_EVT_UI_OK);

  card_says_name();
  card_says_retries(3, 16);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  host_ui_script_pin(PIN);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);
  card_says_ok(0x20, 0, PIN, sizeof(PIN));

  /* Two bytes per word, big endian, and each index inside the wordlist -- the shell reads the
   * entropy straight into its index array. */
  uint8_t entropy[24];
  for (size_t i = 0; i < 12; i++) {
    entropy[2 * i] = (uint8_t)(i % 8);
    entropy[2 * i + 1] = (uint8_t)(i * 7);
  }
  card_generates(4, entropy, sizeof(entropy));

  /* The seed follows: PBKDF2 over the twelve words those indexes spell, with no passphrase. */
  uint16_t indexes[BIP39_MAX_MNEMONIC_LEN];
  for (size_t i = 0; i < 12; i++) {
    indexes[i] = (uint16_t)((entropy[2 * i] << 8) | entropy[2 * i + 1]);
  }
  uint8_t seed[64];
  mnemonic_indexes_to_seed(indexes, 12, "", seed);
  card_says_ok(0xd0, 3, seed, sizeof(seed));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_no_keys"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);

  /* SELECT, IDENTIFY, PAIR twice, the handshake, GET DATA, GET STATUS, VERIFY, GENERATE MNEMONIC and
   * LOAD SEED -- eleven blocks, and the last of them the one that matters. */
  sc_card_assert_no_apdu(11);

  uint8_t apdu[256];
  const size_t len = sc_card_apdu(10, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0x80, apdu[0]);
  TEST_ASSERT_EQUAL_UINT8(0xd0, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8(3, apdu[2]); /* P1 3 is a seed; P1 2 would be a generated key template */
  TEST_ASSERT_EQUAL_UINT(5u + sealed_want_len + 1u, (unsigned)len);
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);

  /* The seed itself is nowhere in the block: 64 bytes padded and encrypted under the session key. */
  TEST_ASSERT_EQUAL_UINT8(96, apdu[4]);
  TEST_ASSERT_NULL(memmem(apdu, len, seed, sizeof(seed)));
  TEST_ASSERT_NULL(memmem(apdu, len, entropy, sizeof(entropy)));
}

/* The branch every other v4 case here has stepped around: a certificate the CA in the device really
 * signed. The card is opened and unlocked with nothing asked of the user and, unlike the trusted-card
 * case below, nothing written to the whitelist -- the trust was in the shell all along, which is why
 * a card nobody vouched for cannot borrow it. */
void test_a_v4_card_the_embedded_ca_vouches_for_is_opened_without_a_word_to_the_user(void) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);
  v2_card_cert_sign(&v2, SC_V2_CA_PRIV);

  uint8_t ca[33];
  v2_card_ca_public(ca);
  host_key_set(KEYCARD_CA_KEY, ca);

  uint8_t answer[224];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, v2.cert);
  card_says(answer, len);

  hal_host_rng_seed(RNG_SEED);
  v2_card_draws(&v2);

  v2_card_queue_open(&v2, (uint8_t)card_seq++);

  card_v2_says_name();
  card_v2_says_retries(3, 16);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'7', '8', '9', '0', '1', '2'};
  host_ui_script_pin(PIN);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  card_v2_says_ok(0x20, 0, PIN, sizeof(PIN));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_ok"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_pin_ok"));
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);

  /* What the certificate bought is only this: the store still holds nothing about this card, so a
   * device the CA stops vouching for is asked about again the moment it is reinserted. */
  TEST_ASSERT_NOT_EQUAL(ERR_OK, scv2_whitelist_check(v2.cert));
}

/* The same card, the same certificate shape, signed by a CA the shell does not carry: asked about. The
 * signature is sound and the recovery succeeds -- it is the key that comes back that the shell refuses,
 * which is the difference between checking who signed and merely checking that someone did. */
void test_a_v4_card_whose_certificate_another_ca_signed_is_asked_about(void) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);
  v2_card_cert_sign(&v2, OTHER_CA_PRIV);

  uint8_t ca[33];
  v2_card_ca_public(ca);
  host_key_set(KEYCARD_CA_KEY, ca);

  uint8_t answer[224];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, v2.cert);
  card_says(answer, len);

  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_CANCELLED);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);
  sc_card_assert_no_apdu(1);
}

/* One byte of the identity key changed after the CA signed, which is the only way a certificate means
 * anything about a key: the signature is over the first 33 bytes, so a card presenting someone else's
 * key with someone's valid signature is refused rather than believed. */
void test_a_v4_card_whose_certificate_changed_after_the_ca_signed_it_is_asked_about(void) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);
  v2_card_cert_sign(&v2, SC_V2_CA_PRIV);
  v2.cert[7] ^= 0x01;

  uint8_t ca[33];
  v2_card_ca_public(ca);
  host_key_set(KEYCARD_CA_KEY, ca);

  uint8_t answer[224];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, v2.cert);
  card_says(answer, len);

  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_CANCELLED);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);
  sc_card_assert_no_apdu(1);
}

/* A v4 card whose certificate the shell cannot check against the embedded CA is refused unless the
 * user says to trust it -- and trusting it is durable: the device public key goes on the whitelist,
 * so the same card is not asked about again. The channel it opens is another matter, and this card
 * gets no further than the refusal. */
void test_a_v4_card_accepted_despite_its_certificate_is_whitelisted(void) {
  sc_card_present();

  /* Not a certificate the embedded CA signed, and not a public key either -- the point is only that
   * verification fails and the user is asked. */
  uint8_t cert[APP_INFO_CERT_SIZE];
  memset(cert, 0xa1, sizeof(cert));

  uint8_t answer[192];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, cert);
  card_says(answer, len);

  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_OK);

  /* The v2 channel open, which this card does not answer properly. */
  card_says_status(0x6a81);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);
  TEST_ASSERT_EQUAL_UINT(0x0400, (unsigned)kc.app_version);

  /* Two blocks: the SELECT and the open the card refused. Nothing is retried on a v4 card, since
   * there is no pairing to redo. */
  sc_card_assert_no_apdu(2);

  /* The durable part: from now on the shell believes this device key, so the next activation of the
   * same card will not ask. */
  TEST_ASSERT_EQUAL_INT(ERR_OK, scv2_whitelist_check(cert));
}

/* The other half of that branch: a v4 card whose device key is already in the whitelist is not asked
 * about again, and the activation runs over the v2 channel to the end. Trust in a device key outlives
 * the pass that granted it, which is the whole point of the entry -- and what it buys is a card that
 * opens and unlocks without a word to the user. */
void test_a_v4_card_already_trusted_is_opened_and_unlocked(void) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);
  TEST_ASSERT_EQUAL_INT(ERR_OK, scv2_whitelist_add(v2.cert));

  uint8_t answer[224];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, v2.cert);
  card_says(answer, len);

  /* A v4 card pairs with nothing, so the handshake is the first and only thing the shell draws: its
   * salt and its ephemeral key. */
  hal_host_rng_seed(RNG_SEED);
  v2_card_draws(&v2);

  v2_card_queue_open(&v2, (uint8_t)card_seq++);

  card_v2_says_name();
  card_v2_says_retries(3, 16);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'7', '8', '9', '0', '1', '2'};
  host_ui_script_pin(PIN);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  card_v2_says_ok(0x20, 0, PIN, sizeof(PIN));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_secure_channel_ok"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_pin_ok"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* The name and the open flag are only right if every sealed reply opened under keys the model
   * holds, which is what a v2 channel has to be tested on. */
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_STRING(SC_CARD_NAME, kc.name);
  TEST_ASSERT_EQUAL_UINT(0x0400, (unsigned)kc.app_version);

  /* Five blocks and no sixth: SELECT, the handshake, GET DATA, GET STATUS, VERIFY. */
  sc_card_assert_no_apdu(5);

  /* The VERIFY went out as a SECURED_APDU around the model's seal, with no PIN in it -- and the seal
   * is the one the card would open, since the reply above was read under the same counter. */
  uint8_t apdu[256];
  const size_t sent_len = sc_card_apdu(4, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0x18, apdu[1]);
  TEST_ASSERT_EQUAL_UINT8((uint8_t)sealed_want_len, apdu[4]);
  TEST_ASSERT_EQUAL_UINT(sealed_want_len + 1u, sent_len - 5u); /* the seal, then Le */
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, sent_len, PIN, sizeof(PIN)));
}

/* The other answer to the same question. Declining a card the shell cannot verify stops the
 * activation where it stands -- no handshake, no channel, and above all no whitelist entry, so the
 * next insertion asks again. That is what keeps a card left in a reader from wearing the user down
 * into one yes. */
void test_a_v4_card_declined_by_the_user_is_not_trusted_and_not_opened(void) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);

  uint8_t answer[224];
  const size_t len = sc_card_app_info_v4(answer, sizeof(answer), 0x0400, v2.cert);
  card_says(answer, len);

  host_ui_answer_call("ui_keycard_not_genuine", CORE_EVT_UI_CANCELLED);

  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_not_genuine"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_keycard_secure_channel_ok"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_card_transport_error"));
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);

  /* One block and no second: the SELECT, and nothing after it -- the handshake the card was ready to
   * answer never goes out, so no session is ever established with a device nobody vouched for. */
  sc_card_assert_no_apdu(1);

  TEST_ASSERT_NOT_EQUAL(ERR_OK, scv2_whitelist_check(v2.cert));
}

/* A SLIP-39 seed is sixteen bytes, which is not something the card loads raw: the shell makes a
 * BIP-32 master key out of it first. Splitting it into shards draws on the RNG; what comes back out of
 * the split does not -- it is the first sixteen bytes of SHA-256 over the entropy the card handed back.
 * GENERATE MNEMONIC carries the word count over three in P1, so twenty words means 6. */
void test_a_generated_slip39_seed_is_loaded_as_a_key_template(void) {
  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  card_waiting_for_a_key(PIN);

  host_ui_script_mnemonic(MENU_MNEMO_GENERATE, SLIP39_MNEMO_LEN, false);
  host_ui_answer_prompt(CORE_EVT_UI_OK);
  host_ui_answer_call("ui_read_number", CORE_EVT_UI_OK);
  host_ui_answer_call("ui_backup_mnemonic", CORE_EVT_UI_OK);

  uint8_t entropy[2 * SLIP39_MNEMO_LEN];
  for (size_t i = 0; i < sizeof(entropy); i++) {
    entropy[i] = (uint8_t)(i * 31 + 7);
  }
  card_generates(SLIP39_MNEMO_LEN / 3, entropy, sizeof(entropy));

  uint8_t digest[SHA256_DIGEST_LENGTH];
  sha256_Raw(entropy, sizeof(entropy), digest);

  uint8_t tmpl[70];
  key_template(digest, SLIP39_SEED_STRENGTH, tmpl);
  card_says_ok(0xd0, 2, tmpl, sizeof(tmpl));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_no_keys"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_read_number"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_backup_mnemonic"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_bip39"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_slip39"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);

  /* P1 2 rather than P1 3: a key template, and the seed it was built from nowhere in the block. */
  card_saw_load(2, 10, digest, SLIP39_SEED_STRENGTH);
  sc_card_assert_no_apdu(11);
}

/* A wrong PUK costs a retry and is answered with the count the card chose, and the next attempt goes
 * out under the same session keys -- the loop that lets a user get it wrong is the same one that has to
 * stop somewhere, so both ends of it belong in the same test. */
void test_a_wrong_puk_costs_a_retry_and_the_next_one_goes_out_sealed(void) {
  card_paired_and_open(APP_INFO_KEY_UID_LEN);

  card_says_name();
  card_says_retries(0, 2);

  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'7', '7', '7', '7', '7', '7'};
  static const uint8_t WRONG_PUK[KEYCARD_PUK_LEN] = {'0', '0', '0', '0', '0', '0',
                                                     '0', '0', '0', '0', '0', '0'};
  static const uint8_t PUK[KEYCARD_PUK_LEN] = {'9', '8', '7', '6', '5', '4',
                                               '3', '2', '1', '0', '1', '2'};
  host_ui_script_pin(PIN);
  host_ui_script_puk(PUK);
  host_ui_script_wrong_puk(WRONG_PUK);
  host_ui_answer_call("ui_prompt_try_puk", CORE_EVT_UI_OK);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);
  host_ui_answer_call("ui_read_puk", CORE_EVT_UI_OK);

  uint8_t both[KEYCARD_PUK_LEN + KEYCARD_PIN_LEN];

  memcpy(both, WRONG_PUK, sizeof(WRONG_PUK));
  memcpy(&both[sizeof(WRONG_PUK)], PIN, sizeof(PIN));
  const uint8_t one_retry_left[2] = {0x63, 0xc1};
  card_answer_sealed(0x22, 0, both, sizeof(both), one_retry_left, sizeof(one_retry_left));

  memcpy(both, PUK, sizeof(PUK));
  memcpy(&both[sizeof(PUK)], PIN, sizeof(PIN));
  card_says_ok(0x22, 0, both, sizeof(both));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(2, host_ui_call_count("ui_read_puk"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_wrong_puk"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_keycard_puk_ok"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* The number shown is the card's, not the one the shell started with. */
  TEST_ASSERT_EQUAL_UINT(1, host_ui_wrong_puk_retries());
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);

  /* Ten blocks: the unblocks stand where the VERIFY would have, and the accepted one is the ninth. */
  sc_card_assert_no_apdu(10);

  uint8_t apdu[256];
  const size_t len = sc_card_apdu(9, apdu, sizeof(apdu));
  TEST_ASSERT_EQUAL_UINT8(0x22, apdu[1]);
  TEST_ASSERT_EQUAL_MEMORY(sealed_want, apdu + 5, sealed_want_len);
  TEST_ASSERT_NULL(memmem(apdu, len, PIN, sizeof(PIN)));
  TEST_ASSERT_NULL(memmem(apdu, len, PUK, sizeof(PUK)));
  TEST_ASSERT_NULL(memmem(apdu, len, WRONG_PUK, sizeof(WRONG_PUK)));
}

/* A passphrase is part of the seed rather than a hint attached to it: the same twelve words with one
 * loaded are a different key, and the passphrase itself is asked for out of band and never appears in
 * a block. */
void test_a_mnemonic_passphrase_changes_the_seed_the_card_is_loaded_with(void) {
  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  card_waiting_for_a_key(PIN);

  host_ui_script_mnemonic(MENU_MNEMO_GENERATE, 12, true);
  host_ui_answer_prompt(CORE_EVT_UI_OK);
  host_ui_answer_call("ui_backup_mnemonic", CORE_EVT_UI_OK);
  host_ui_script_string("TREZOR");

  uint8_t entropy[24];
  for (size_t i = 0; i < 12; i++) {
    entropy[2 * i] = (uint8_t)(i % 8);
    entropy[2 * i + 1] = (uint8_t)(i * 7);
  }
  card_generates(4, entropy, sizeof(entropy));

  uint16_t indexes[BIP39_MAX_MNEMONIC_LEN];
  for (size_t i = 0; i < 12; i++) {
    indexes[i] = (uint16_t)((entropy[2 * i] << 8) | entropy[2 * i + 1]);
  }

  uint8_t seed[64];
  uint8_t bare[64];
  mnemonic_indexes_to_seed(indexes, 12, "TREZOR", seed);
  mnemonic_indexes_to_seed(indexes, 12, "", bare);

  card_says_ok(0xd0, 3, seed, sizeof(seed));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_read_string"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* What the card was loaded with is the seed that has the passphrase in it, which the block above
   * pins by matching the model's seal byte for byte. */
  TEST_ASSERT_TRUE(memcmp(seed, bare, sizeof(seed)) != 0);
  card_saw_load(3, 10, seed, sizeof(seed));

  uint8_t apdu[256];
  const size_t len = sc_card_apdu(10, apdu, sizeof(apdu));
  TEST_ASSERT_NULL(memmem(apdu, len, "TREZOR", 6));
  sc_card_assert_no_apdu(11);
}

/* An imported mnemonic, asserted against the published BIP-39 vector: the words the user typed and the
 * passphrase they were encrypted with make a seed nobody here computed -- the card is handed the seed
 * the vector prints, and asks for nothing on the way. */
void test_an_imported_mnemonic_loads_the_seed_its_vector_publishes(void) {
  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  card_waiting_for_a_key(PIN);

  host_ui_script_mnemonic(MENU_MNEMO_IMPORT, 12, true);
  host_ui_script_string("TREZOR"); /* the passphrase the published seeds were made with */

  uint16_t indexes[BIP39_MAX_MNEMONIC_LEN];
  uint32_t len = 0;
  TEST_ASSERT_TRUE(mnemonic_from_string(indexes, &len, BIP39_VECTORS[0].mnemonic));
  TEST_ASSERT_EQUAL_UINT(12, (unsigned)len);
  host_ui_script_indexes(indexes, len);
  host_ui_answer_call("ui_read_bip39", CORE_EVT_UI_OK);

  uint8_t seed[64];
  TEST_ASSERT_EQUAL_UINT(sizeof(seed), test_unhex(BIP39_VECTORS[0].seed, seed, sizeof(seed)));
  card_says_ok(0xd0, 3, seed, sizeof(seed));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_read_bip39"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_scan_mnemonic"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_backup_mnemonic"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* Nine blocks, not ten: nothing was generated, so the load is the ninth. */
  card_saw_load(3, 9, seed, sizeof(seed));
  sc_card_assert_no_apdu(10);
}

/* The third way a mnemonic arrives is scanned, which differs from an import only in where the words
 * came from: the same reader is skipped, the card is asked for nothing, and the seed is what the words
 * make with no passphrase -- because none was asked for. */
void test_a_scanned_mnemonic_loads_its_seed(void) {
  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  card_waiting_for_a_key(PIN);

  host_ui_script_mnemonic(MENU_MNEMO_SCAN, 0, false);

  uint16_t indexes[BIP39_MAX_MNEMONIC_LEN];
  uint32_t len = 0;
  TEST_ASSERT_TRUE(mnemonic_from_string(indexes, &len, BIP39_VECTORS[0].mnemonic));
  host_ui_script_indexes(indexes, len);
  host_ui_answer_call("ui_scan_mnemonic", CORE_EVT_UI_OK);

  uint8_t seed[64];
  mnemonic_indexes_to_seed(indexes, len, "", seed);
  card_says_ok(0xd0, 3, seed, sizeof(seed));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_scan_mnemonic"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_bip39"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_string"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  card_saw_load(3, 9, seed, sizeof(seed));
  sc_card_assert_no_apdu(10);
}

/* An imported SLIP-39 group, from the published vectors: a mnemonic that stands alone, the passphrase
 * it was encrypted with, and the sixteen-byte master secret it opens to. The screen hands back shards
 * plus the encrypted master secret they combine to; the card gets the BIP-32 master key of the secret
 * that comes out the other side. */
void test_an_imported_slip39_group_loads_a_key_template(void) {
  static const uint8_t PIN[KEYCARD_PIN_LEN] = {'1', '2', '3', '4', '5', '6'};
  card_waiting_for_a_key(PIN);

  const slip39_vector_t* vector = &SLIP39_VECTORS[0];

  uint16_t indexes[SLIP39_MNEMO_LEN];
  TEST_ASSERT_EQUAL_UINT(SLIP39_MNEMO_LEN, slip39_words_to_indexes(vector->mnemonics[0], indexes));

  slip39_shard_t shard;
  TEST_ASSERT_TRUE(slip39_decode_mnemonic(indexes, SLIP39_MNEMO_LEN, &shard) >= 0);

  uint8_t ems[SLIP39_SEED_STRENGTH];
  TEST_ASSERT_TRUE(slip39_combine(&shard, 1, ems, sizeof(ems)) >= 0);

  host_ui_script_mnemonic(MENU_MNEMO_IMPORT, SLIP39_MNEMO_LEN, true);
  host_ui_script_string(SLIP39_PASSPHRASE);
  host_ui_script_slip39(&shard, 1, ems);
  host_ui_answer_call("ui_read_slip39", CORE_EVT_UI_OK);

  uint8_t master[SLIP39_SEED_STRENGTH];
  TEST_ASSERT_EQUAL_UINT(sizeof(master),
                         test_unhex(vector->master_secret, master, sizeof(master)));

  uint8_t tmpl[70];
  key_template(master, sizeof(master), tmpl);
  card_says_ok(0xd0, 2, tmpl, sizeof(tmpl));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_read_slip39"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_read_bip39"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_backup_mnemonic"));
  TEST_ASSERT_EQUAL_UINT(1, host_ui_call_count("ui_seed_loaded"));
  TEST_ASSERT_EQUAL_UINT(0, host_ui_call_count("ui_card_transport_error"));

  /* The master secret the vector publishes, and not a byte of it in the clear. */
  card_saw_load(2, 9, master, sizeof(master));
  sc_card_assert_no_apdu(10);
}

#ifdef RAILGUN_RESEARCH_TEST

static void rg_pin_test_identity(void) {
  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);
  memcpy(rg_normal_identity_pin, v2.cert,
         sizeof(rg_normal_identity_pin));
}

/* Synthetic SCv2 card, with or without previously
 * initialized wallet keys. */
static void rg_queue_v4_wallet(bool has_keys) {
  sc_card_present();

  v2_card_init(&v2, V2_ID_PRIV, V2_EPHEM_PRIV);

  uint8_t answer[224];

  const size_t len = sc_card_app_info_v4_with_key_uid(
      answer, sizeof(answer), 0x0400, v2.cert,
      has_keys ? APP_INFO_KEY_UID_LEN : 0);

  card_says(answer, len);

  hal_host_rng_seed(RNG_SEED);
  v2_card_draws(&v2);
  v2_card_queue_open(&v2, (uint8_t)card_seq++);

  card_v2_says_name();

  uint8_t status[32];
  size_t status_len = sc_card_status_plain(status, 3, 16);
  status[10] = has_keys ? 1 : 0;

  card_v2_says(0xf2, 0, NULL, 0, status, status_len);
}

static void test_rg_initialized_wallet_requires_reactivation(void) {
  static const uint8_t pin[KEYCARD_PIN_LEN] = {
      '7', '8', '9', '0', '1', '2'
  };

  rg_pin_test_identity();

  TEST_ASSERT_EQUAL_INT(
      ERR_OK, scv2_whitelist_add(v2.cert));

  /* Even a stale eligibility flag must be discarded. */
  kc.ch.rg_wallet_eligible = 1;

  rg_queue_v4_wallet(false);

  host_ui_script_pin(pin);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  card_v2_says_ok(0x20, 0, pin, sizeof(pin));

  host_ui_script_mnemonic(MENU_MNEMO_GENERATE, 12, false);
  host_ui_answer_prompt(CORE_EVT_UI_OK);
  host_ui_answer_call("ui_backup_mnemonic", CORE_EVT_UI_OK);

  uint8_t entropy[24];
  uint16_t indexes[BIP39_MAX_MNEMONIC_LEN];

  for (unsigned i = 0; i < 12; ++i) {
    entropy[2 * i] = (uint8_t)(i % 8);
    entropy[2 * i + 1] = (uint8_t)(i * 7);

    indexes[i] = (uint16_t)(
        (entropy[2 * i] << 8) | entropy[2 * i + 1]);
  }

  uint8_t generated[26];

  memcpy(generated, entropy, sizeof(entropy));
  generated[24] = 0x90;
  generated[25] = 0x00;

  card_v2_says(
      0xd2, 4, NULL, 0, generated, sizeof(generated));

  uint8_t seed[64];

  mnemonic_indexes_to_seed(indexes, 12, "", seed);

  card_v2_says_ok(0xd0, 3, seed, sizeof(seed));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(
      1, host_ui_call_count("ui_keycard_no_keys"));

  TEST_ASSERT_EQUAL_UINT(
      1, host_ui_call_count("ui_seed_loaded"));

  TEST_ASSERT_EQUAL_UINT(
      0, host_ui_call_count("ui_card_transport_error"));

  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V2, kc.ch.version);

  /* Successful key loading must not establish eligibility. */
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);

  uint8_t apdu[256];
  size_t len = sc_card_apdu(6, apdu, sizeof(apdu));

  TEST_ASSERT_EQUAL_HEX8(0x18, apdu[1]);
  TEST_ASSERT_EQUAL_UINT(6 + sealed_want_len, len);

  TEST_ASSERT_EQUAL_MEMORY(
      sealed_want, apdu + 5, sealed_want_len);

  TEST_ASSERT_NULL(memmem(apdu, len, seed, sizeof(seed)));
  sc_card_assert_no_apdu(7);

  /* Simulate a fresh activation of the same initialized card.
   * Preserve the synthetic identity and whitelist. */
  securechannel_close(&kc.ch);
  smartcard_deactivate(&kc.sc);

  host_ui_reset();
  hal_host_sc_reset();
  hal_host_aes_reset();

  card_seq = 0;
  keycard_init(&kc);

  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);

  rg_queue_v4_wallet(true);

  host_ui_script_pin(pin);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  card_v2_says_ok(0x20, 0, pin, sizeof(pin));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(
      1, host_ui_call_count("ui_keycard_pin_ok"));

  TEST_ASSERT_EQUAL_UINT(
      0, host_ui_call_count("ui_card_transport_error"));

  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V2, kc.ch.version);
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.rg_wallet_eligible);

  sc_card_assert_no_apdu(5);
}

static void test_rg_failed_pin_leaves_no_eligibility(void) {
  static const uint8_t pin[KEYCARD_PIN_LEN] = {
      '7', '8', '9', '0', '1', '2'
  };

  rg_pin_test_identity();

  TEST_ASSERT_EQUAL_INT(
      ERR_OK, scv2_whitelist_add(v2.cert));

  /* Eligibility must not survive a failed PIN, whatever state a previous session left behind. */
  kc.ch.rg_wallet_eligible = 1;

  rg_queue_v4_wallet(true);

  host_ui_script_pin(pin);
  host_ui_answer_call("ui_read_pin", CORE_EVT_UI_OK);

  const uint8_t wrong_pin[] = {0x63, 0xc2};

  card_v2_says(
      0x20, 0, pin, sizeof(pin),
      wrong_pin, sizeof(wrong_pin));

  /* Terminate the second verification with a
   * non-retry authentication failure. */
  const uint8_t denied[] = {0x69, 0x82};

  card_v2_says(
      0x20, 0, pin, sizeof(pin),
      denied, sizeof(denied));

  hal_host_rng_seed(RNG_SEED);
  keycard_activate(&kc);

  TEST_ASSERT_EQUAL_UINT(
      1, host_ui_call_count("ui_keycard_wrong_pin"));

  TEST_ASSERT_EQUAL_UINT8(
      2, host_ui_wrong_pin_retries());

  TEST_ASSERT_EQUAL_UINT(
      0, host_ui_call_count("ui_keycard_pin_ok"));

  TEST_ASSERT_EQUAL_UINT(
      1, host_ui_call_count("ui_card_transport_error"));

  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);
  TEST_ASSERT_EQUAL_INT(SC_DEACTIVATED, kc.sc.state);

  sc_card_assert_no_apdu(6);
}

static void test_rg_ordinary_wallet_remains_ineligible(void) {
  test_a_v4_card_already_trusted_is_opened_and_unlocked();

  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);
}

static void test_rg_authenticated_wallet_becomes_eligible(void) {
  rg_pin_test_identity();

  test_a_v4_card_already_trusted_is_opened_and_unlocked();

  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V2, kc.ch.version);
  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.rg_wallet_eligible);

  securechannel_close(&kc.ch);

  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);
}

static void test_rg_legacy_wallet_remains_ineligible(void) {
  rg_pin_test_identity();

  test_a_card_is_paired_opened_and_unlocked();

  TEST_ASSERT_EQUAL_UINT8(1, kc.ch.open);
  TEST_ASSERT_EQUAL_INT(SC_V1, kc.ch.version);
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);
}

static void test_rg_untrusted_wallet_remains_ineligible(void) {
  rg_pin_test_identity();

  test_a_v4_card_declined_by_the_user_is_not_trusted_and_not_opened();

  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.open);
  TEST_ASSERT_EQUAL_UINT8(0, kc.ch.rg_wallet_eligible);
}

#endif

int main(void) {
  UNITY_BEGIN();

  RUN_TEST(test_a_card_that_is_not_keycard_is_said_so);
  RUN_TEST(test_an_application_info_that_cannot_be_read_is_said_so);
  RUN_TEST(test_a_card_older_than_the_shell_is_said_so);
  RUN_TEST(test_a_channel_refused_on_a_fresh_pairing_is_not_asked_again);
  RUN_TEST(test_a_stale_pairing_is_erased_and_the_card_asked_again);
  RUN_TEST(test_a_card_is_paired_opened_and_unlocked);
  RUN_TEST(test_a_wrong_pin_leaves_the_channel_open_for_the_next_one);
  RUN_TEST(test_the_puk_unblocks_a_pin_with_no_retries_left);
  RUN_TEST(test_declining_the_puk_resets_the_card_and_starts_over);
  RUN_TEST(test_a_card_with_no_keys_is_given_one);
  RUN_TEST(test_a_generated_slip39_seed_is_loaded_as_a_key_template);
  RUN_TEST(test_a_wrong_puk_costs_a_retry_and_the_next_one_goes_out_sealed);
  RUN_TEST(test_a_mnemonic_passphrase_changes_the_seed_the_card_is_loaded_with);
  RUN_TEST(test_an_imported_mnemonic_loads_the_seed_its_vector_publishes);
  RUN_TEST(test_a_scanned_mnemonic_loads_its_seed);
  RUN_TEST(test_an_imported_slip39_group_loads_a_key_template);
  RUN_TEST(test_a_v4_card_the_embedded_ca_vouches_for_is_opened_without_a_word_to_the_user);
  RUN_TEST(test_a_v4_card_whose_certificate_another_ca_signed_is_asked_about);
  RUN_TEST(test_a_v4_card_whose_certificate_changed_after_the_ca_signed_it_is_asked_about);
  RUN_TEST(test_a_v4_card_accepted_despite_its_certificate_is_whitelisted);
  RUN_TEST(test_a_v4_card_already_trusted_is_opened_and_unlocked);
  RUN_TEST(test_a_v4_card_declined_by_the_user_is_not_trusted_and_not_opened);

#ifdef RAILGUN_RESEARCH_TEST
  RUN_TEST(test_rg_ordinary_wallet_remains_ineligible);
  RUN_TEST(test_rg_authenticated_wallet_becomes_eligible);
  RUN_TEST(test_rg_legacy_wallet_remains_ineligible);
  RUN_TEST(test_rg_untrusted_wallet_remains_ineligible);
  RUN_TEST(test_rg_initialized_wallet_requires_reactivation);
  RUN_TEST(test_rg_failed_pin_leaves_no_eligibility);
#endif

  return UNITY_END();
}
