/* Multisig setup files: what arrives from a QR scan, what goes to the store, what goes back out as
 * a QR, and the address a descriptor produces. The accepted files are the one printed on
 * COLDCARD's format page and the exports Sparrow keeps as its own parser's fixtures, so the meaning
 * of each is somebody else's answer.
 *
 * The UR:CRYPTO-OUTPUT rows drive the same checks from the other wire format: the generated
 * zcbor decoder reads the CBOR into a script expression and multisig_parse_output decides
 * which script expressions are wallets. */
#include <stdlib.h>
#include <string.h>

#include "bitcoin/multisig.h"
#include "common.h"
#include "crypto/base58.h"
#include "crypto/segwit_addr.h"
#include "framework/test_util.h"
#include "unity.h"
#include "ur/ur_decode.h"
#include "vectors/vectors_multisig.h"
#include "vectors/vectors_multisig_derive.h"
#include "vectors/vectors_multisig_output.h"

/* Lowercase hex, the way the vectors spell fingerprints and xpubs. */
static void to_hex(const uint8_t* data, size_t len, char* out, size_t cap) {
  static const char digits[] = "0123456789abcdef";
  size_t off = 0;
  for (size_t i = 0; i < len && off + 2 < cap; i++) {
    out[off++] = digits[data[i] >> 4];
    out[off++] = digits[data[i] & 0x0f];
  }
  out[off] = '\0';
}

/* The wallet a derivation row describes; `backwards` takes the cosigners back to front, which
 * BIP-67 says must not change the address. */
static void wallet_from_row(const multisig_derive_t* row, bool backwards, multisig_t* d) {
  memset(d, 0, sizeof(*d));
  d->m = row->m;
  d->n = row->n;
  d->format = (multisig_format_t)row->format;
  d->key_count = row->n;
  for (uint8_t i = 0; i < row->n; i++) {
    uint8_t slot = backwards ? (uint8_t)(row->n - 1 - i) : i;
    TEST_GIVEN(row->xpubs[i], d->keys[slot].xpub, MULTISIG_XPUB_LEN);
  }
}

static multisig_t parsed;
static multisig_t revived;
static uint8_t blob[4096];
static char text[4096];

void setUp(void) {
  memset(&parsed, 0xA5, sizeof(parsed));
  memset(&revived, 0xA5, sizeof(revived));
  memset(blob, 0, sizeof(blob));
  memset(text, 0, sizeof(text));
}

void tearDown(void) {}

/* The descriptor a row says it holds, field by field. */
static void assert_descriptor(const multisig_t* d, const multisig_case_t* row) {
  TEST_ASSERT_EQUAL_STRING_MESSAGE(row->name, d->name, row->label);
  TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->m, d->m, row->label);
  TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->n, d->n, row->label);
  TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->format, d->format, row->label);
  TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->key_count, d->key_count, row->label);

  char hex[3 * MULTISIG_XPUB_LEN + 1];
  for (uint8_t i = 0; i < row->key_count; i++) {
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->path_len[i], d->keys[i].path_len, row->label);
    if (row->path_len[i] > 0) {
      TEST_ASSERT_EQUAL_UINT32_ARRAY_MESSAGE(row->path[i], d->keys[i].path, row->path_len[i],
                                             row->label);
    }
    /* The fingerprint is stored in the order the file spells it, which is the order a master
     * fingerprint is written everywhere else too -- not little-endian like the path. */
    to_hex(d->keys[i].fingerprint, MULTISIG_FP_LEN, hex, sizeof(hex));
    TEST_ASSERT_EQUAL_STRING_LEN_MESSAGE(&row->fingerprints[i * 2 * MULTISIG_FP_LEN], hex,
                                         2 * MULTISIG_FP_LEN, row->label);
    to_hex(d->keys[i].xpub, MULTISIG_XPUB_LEN, hex, sizeof(hex));
    TEST_ASSERT_EQUAL_STRING_LEN_MESSAGE(&row->xpubs[i * 2 * MULTISIG_XPUB_LEN], hex,
                                         2 * MULTISIG_XPUB_LEN, row->label);
  }
}

static void test_parse(void) {
  for (size_t i = 0; i < MULTISIG_CASE_COUNT; i++) {
    const multisig_case_t* row = &MULTISIG_CASES[i];

    /* A scanned QR carries a length and no terminator, so neither is added here: a reader that
     * looked for a NUL would read past the camera buffer. */
    char* file = malloc(row->text_len);
    TEST_ASSERT_NOT_NULL(file);
    memcpy(file, row->text, row->text_len);

    const app_err_t err = multisig_parse_text(file, row->text_len, &parsed);
    free(file);

    TEST_ASSERT_EQUAL_INT_MESSAGE(row->err, err, row->label);
    if (err == ERR_OK) {
      assert_descriptor(&parsed, row);
    }
  }
}

/* The same descriptor arriving as a UR:CRYPTO-OUTPUT: the generated decoder reads the CBOR,
 * multisig_parse_output turns the script expressions that are quorums into wallets. The payload
 * goes to the decoder at its exact length, as it comes off the camera buffer. */
static void test_parse_output(void) {
  for (size_t i = 0; i < MULTISIG_OUTPUT_CASE_COUNT; i++) {
    const multisig_output_case_t* row = &MULTISIG_OUTPUT_CASES[i];

    uint8_t cbor[1024];
    size_t len = test_unhex(row->cbor_hex, cbor, sizeof(cbor));
    TEST_ASSERT_TRUE_MESSAGE(len < sizeof(cbor), row->label);

    struct output_descriptor_r desc;
    memset(&desc, 0xA5, sizeof(desc));
    const int decoded = cbor_decode_output_descriptor(cbor, len, &desc, NULL) == ZCBOR_SUCCESS;

    TEST_ASSERT_EQUAL_INT_MESSAGE(row->decodes, decoded, row->label);
    if (!row->decodes) {
      continue;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(row->choice, (int)desc.output_descriptor_choice, row->label);

    const app_err_t err = multisig_parse_output(&desc, &parsed);
    TEST_ASSERT_EQUAL_INT_MESSAGE(row->err, err, row->label);
    if (err != ERR_OK) {
      continue;
    }

    TEST_ASSERT_EQUAL_STRING_MESSAGE(row->name, parsed.name, row->label);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->m, parsed.m, row->label);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->n, parsed.n, row->label);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->format, parsed.format, row->label);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->n, parsed.key_count, row->label);

    char hex[3 * MULTISIG_XPUB_LEN + 1];
    for (uint8_t k = 0; k < parsed.key_count; k++) {
      TEST_ASSERT_EQUAL_UINT8_MESSAGE(row->path_len[k], parsed.keys[k].path_len, row->label);
      if (row->path_len[k] > 0) {
        TEST_ASSERT_EQUAL_UINT32_ARRAY_MESSAGE(row->path[k], parsed.keys[k].path, row->path_len[k],
                                               row->label);
      }
      to_hex(parsed.keys[k].fingerprint, MULTISIG_FP_LEN, hex, sizeof(hex));
      TEST_ASSERT_EQUAL_STRING_LEN_MESSAGE(&row->fingerprints[k * 2 * MULTISIG_FP_LEN], hex,
                                           2 * MULTISIG_FP_LEN, row->label);
      to_hex(parsed.keys[k].xpub, MULTISIG_XPUB_LEN, hex, sizeof(hex));
      TEST_ASSERT_EQUAL_STRING_LEN_MESSAGE(&row->xpubs[k * 2 * MULTISIG_XPUB_LEN], hex,
                                           2 * MULTISIG_XPUB_LEN, row->label);
    }

    if (row->addr != NULL) {
      char addr[MAX_ADDR_LEN];
      TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_OK, multisig_derive_address(&parsed, row->change, row->index, addr),
                                    row->label);
      TEST_ASSERT_EQUAL_STRING_MESSAGE(row->addr, addr, row->label);
    }
  }
}

static void test_serialize_roundtrip(void) {
  for (size_t i = 0; i < MULTISIG_CASE_COUNT; i++) {
    const multisig_case_t* row = &MULTISIG_CASES[i];
    if (row->err != ERR_OK) {
      continue;
    }
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(row->text, row->text_len, &parsed));

    memset(blob, 0x5A, sizeof(blob));
    size_t len = 0;
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_OK, multisig_serialize(&parsed, blob, sizeof(blob), &len),
                                  row->label);
    /* No byte beyond what it reported. */
    for (size_t off = len; off < len + 8; off++) {
      TEST_ASSERT_EQUAL_UINT8_MESSAGE(0x5A, blob[off], row->label);
    }

    if (row->serialized != NULL) {
      TEST_ASSERT_HEX_MESSAGE(blob, len, row->serialized, row->label);
    }

    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_deserialize(blob, len, &revived));
    TEST_ASSERT_EQUAL_INT(0, memcmp(&parsed, &revived, sizeof(parsed)));

    /* One octet short of what it needs is refused rather than truncated. */
    size_t written = 12345;
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_FULL, multisig_serialize(&parsed, blob, len - 1, &written),
                                  row->label);

    /* Every truncation of the storage form is refused: the lengths inside it are not a hint. */
    for (size_t cut = 0; cut < len; cut++) {
      TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_DATA, multisig_deserialize(blob, cut, &revived),
                                    row->label);
    }
  }
}

/* Fields the store format takes verbatim, checked against the bounds the struct can hold. */
static void test_deserialize_refuses_impossible_shapes(void) {
  const multisig_case_t* row = &MULTISIG_CASES[0];
  TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(row->text, row->text_len, &parsed));
  size_t len = 0;
  TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_serialize(&parsed, blob, sizeof(blob), &len));

  TEST_ASSERT_EQUAL_INT(ERR_DATA, multisig_deserialize(blob, 4, &revived));

  /* name length beyond the field, key count beyond the array, path length beyond a path. */
  for (uint8_t value = MULTISIG_MAX_NAME_LEN; value < MULTISIG_MAX_NAME_LEN + 3; value++) {
    uint8_t poisoned[sizeof(blob)];
    memcpy(poisoned, blob, 5);
    poisoned[4] = value;
    memcpy(poisoned + 5, parsed.name, strlen(parsed.name));
    TEST_ASSERT_EQUAL_INT(ERR_DATA, multisig_deserialize(poisoned, len, &revived));
  }

  uint8_t poisoned[sizeof(blob)];
  memcpy(poisoned, blob, 5);
  poisoned[3] = MULTISIG_MAX_KEYS + 1;
  TEST_ASSERT_EQUAL_INT(ERR_DATA, multisig_deserialize(poisoned, 64, &revived));

  /* The first key's path length, which sits right after the name. */
  const size_t path_len_at = 5 + strlen(parsed.name);
  for (uint8_t value = MULTISIG_MAX_PATH_LEN + 1; value < MULTISIG_MAX_PATH_LEN + 4; value++) {
    memcpy(poisoned, blob, sizeof(poisoned));
    poisoned[path_len_at] = value;
    TEST_ASSERT_EQUAL_INT(ERR_DATA, multisig_deserialize(poisoned, len, &revived));
  }

  /* A format byte outside the three known ones is stored as it arrived: the module that would act
   * on it is the address derivation, which has a default case that refuses. */
  memcpy(poisoned, blob, sizeof(poisoned));
  poisoned[0] = 7;
  TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_deserialize(poisoned, len, &revived));
  TEST_ASSERT_EQUAL_UINT8(7, revived.format);
}

/* The bytes the store hands back are CCM authenticated, which proves who wrote them and not that their
 * keys are keys: a file imported before a key was checked is still in there. So the same predicate runs
 * on the way out as on the way in. */
static void test_deserialize_refuses_a_key_that_is_not_a_point(void) {
  const multisig_case_t* row = &MULTISIG_CASES[0];
  TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(row->text, row->text_len, &parsed));

  for (size_t i = 0; i < parsed.key_count; i++) {
    multisig_t stored = parsed;
    stored.keys[i].xpub[MULTISIG_XPUB_KEY] = 0x04;

    size_t len = 0;
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_serialize(&stored, blob, sizeof(blob), &len));
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_DATA, multisig_deserialize(blob, len, &revived), row->label);
  }
}

static void assert_same_descriptor(const multisig_t* a, const multisig_t* b, const char* label) {
  TEST_ASSERT_EQUAL_INT_MESSAGE(0, memcmp(a, b, sizeof(*a)), label);
}

static void test_reexport(void) {
  for (size_t i = 0; i < MULTISIG_CASE_COUNT; i++) {
    const multisig_case_t* row = &MULTISIG_CASES[i];
    if (row->err != ERR_OK) {
      continue;
    }
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(row->text, row->text_len, &parsed));
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_to_text(&parsed, text, sizeof(text)));

    if (row->reexport != NULL) {
      TEST_ASSERT_EQUAL_STRING_MESSAGE(row->reexport, text, row->label);
    }

    /* Whatever it writes has to mean the same wallet again. This is the only check available on the
     * emitted form: it is our layout, not a published one, so it is the round trip that gives it
     * content rather than a comparison against a document. */
    multisig_t again;
    if (parsed.keys[0].path_len == 0) {
      /* A descriptor whose keys carry no path is accepted on the way in and written back out as
       * "Derivation: m", which this parser refuses: an exported wallet with no path cannot be
       * scanned back. The store keeps the bytes either way, so only the QR round trip is affected. */
      TEST_ASSERT_NOT_NULL_MESSAGE(strstr(text, "Derivation: m\n"), row->label);
      TEST_ASSERT_EQUAL_INT(ERR_DATA, multisig_parse_text(text, strlen(text), &again));
      continue;
    }
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(text, strlen(text), &again));
    assert_same_descriptor(&parsed, &again, row->label);

    /* A buffer that cannot hold the whole thing must not be written past. The text is truncated --
     * to_text reports no error for it, so the caller's cap is the only bound, and the rows below
     * are where that becomes visible. */
    for (size_t cap = 1; cap < 64; cap++) {
      char tight[96];
      memset(tight, 0x5A, sizeof(tight));
      multisig_to_text(&parsed, tight, cap);
      for (size_t off = cap; off < sizeof(tight); off++) {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0x5A, tight[off], row->label);
      }
    }
  }
}

static void test_has_fingerprint(void) {
  for (size_t i = 0; i < MULTISIG_CASE_COUNT; i++) {
    const multisig_case_t* row = &MULTISIG_CASES[i];
    if (row->err != ERR_OK) {
      continue;
    }
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_parse_text(row->text, row->text_len, &parsed));

    for (uint8_t key = 0; key < parsed.key_count; key++) {
      /* The argument is a number, and the stored form is the four octets in the order the file
       * wrote them: 3E 43 D1 6E is 0x3E43D16E, not its byte reversal. */
      uint32_t mfp = 0;
      for (uint8_t off = 0; off < MULTISIG_FP_LEN; off++) {
        mfp = (mfp << 8) | parsed.keys[key].fingerprint[off];
      }
      TEST_ASSERT_TRUE_MESSAGE(multisig_has_fingerprint(&parsed, mfp), row->label);
      /* The same octets read the other way round belong to a different device. */
      uint32_t swapped = ((mfp & 0xffu) << 24) | ((mfp & 0xff00u) << 8) | ((mfp & 0xff0000u) >> 8) |
                         ((mfp >> 24) & 0xffu);
      if (swapped != mfp) {
        TEST_ASSERT_FALSE_MESSAGE(multisig_has_fingerprint(&parsed, swapped), row->label);
      }
    }

    TEST_ASSERT_FALSE(multisig_has_fingerprint(&parsed, 0x00000000u));
    TEST_ASSERT_FALSE(multisig_has_fingerprint(&parsed, 0xFFFFFFFFu));

    multisig_t none;
    memset(&none, 0, sizeof(none));
    TEST_ASSERT_FALSE(multisig_has_fingerprint(&none, 0x0F056943u));
  }
}

/* The address a descriptor produces, in each format and on both chains. The vector header pins
 * where the inputs and the answer come from; what is exercised here is the module's own path --
 * the serialized key, the two public steps, the compression prefix, the BIP-67 sort and the script
 * the format turns into an address. */
static void test_derive_address(void) {
  for (size_t i = 0; i < MULTISIG_DERIVE_COUNT; i++) {
    const multisig_derive_t* row = &MULTISIG_DERIVE[i];
    multisig_t d;
    wallet_from_row(row, false, &d);

    char addr[MAX_ADDR_LEN];
    memset(addr, 0xA5, sizeof(addr));
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_OK, multisig_derive_address(&d, row->change, row->index, addr),
                                  row->label);
    TEST_ASSERT_EQUAL_STRING_MESSAGE(row->addr, addr, row->label);
  }
}

/* BIP-67 exists so that a wallet is one address whatever order the setup file listed its cosigners
 * in. Both wallets below are the same row, so an answer that depends on the order fails here even
 * if nothing pinned the address. */
static void test_derive_address_ignores_the_order_of_the_cosigners(void) {
  for (size_t i = 0; i < MULTISIG_DERIVE_COUNT; i++) {
    const multisig_derive_t* row = &MULTISIG_DERIVE[i];
    multisig_t forwards, backwards;
    wallet_from_row(row, false, &forwards);
    wallet_from_row(row, true, &backwards);

    char a[MAX_ADDR_LEN], b[MAX_ADDR_LEN];
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_derive_address(&forwards, row->change, row->index, a));
    TEST_ASSERT_EQUAL_INT(ERR_OK, multisig_derive_address(&backwards, row->change, row->index, b));
    TEST_ASSERT_EQUAL_STRING_MESSAGE(a, b, row->label);
  }
}

/* BIP-32: an extended public key cannot make a hardened child. Both steps are asked for one,
 * because the module takes them as two separate arguments. */
static void test_derive_refuses_a_hardened_step(void) {
  const multisig_derive_t* row = &MULTISIG_DERIVE[0];
  multisig_t d;
  wallet_from_row(row, false, &d);

  char addr[MAX_ADDR_LEN];
  memset(addr, 0xA5, sizeof(addr));
  TEST_ASSERT_EQUAL_INT(ERR_CRYPTO,
                        multisig_derive_address(&d, row->change, row->index | 0x80000000u, addr));
  TEST_ASSERT_EQUAL_UINT8(0xA5, addr[0]);

  memset(addr, 0xA5, sizeof(addr));
  TEST_ASSERT_EQUAL_INT(ERR_CRYPTO,
                        multisig_derive_address(&d, row->change | 0x80000000u, row->index, addr));
  TEST_ASSERT_EQUAL_UINT8(0xA5, addr[0]);
}

/* The format comes out of storage, where a descriptor could hold anything that passed the shape
 * checks; only the three the header names produce an address. */
static void test_derive_refuses_a_format_it_does_not_have(void) {
  const multisig_derive_t* row = &MULTISIG_DERIVE[0];
  multisig_t d;
  wallet_from_row(row, false, &d);

  char addr[MAX_ADDR_LEN];
  for (int format = 3; format < 6; format++) {
    d.format = (multisig_format_t)format;
    memset(addr, 0xA5, sizeof(addr));
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_CRYPTO,
                                  multisig_derive_address(&d, row->change, row->index, addr),
                                  "a format the header does not name");
    TEST_ASSERT_EQUAL_UINT8(0xA5, addr[0]);
  }
}

/* A descriptor that did not come through parse or deserialize -- built on a caller's stack, as these
 * tests do -- reaches the read itself, where an uncompressed key is a 64 byte copy out of a 33 byte
 * field. The last key of a six is the one that leaves multisig_t. */
static void test_derive_refuses_an_uncompressed_key(void) {
  bool saw_six = false;

  for (size_t i = 0; i < MULTISIG_DERIVE_COUNT; i++) {
    const multisig_derive_t* row = &MULTISIG_DERIVE[i];
    multisig_t d;
    wallet_from_row(row, false, &d);
    saw_six |= (row->n == MULTISIG_MAX_KEYS);

    d.keys[row->n - 1].xpub[MULTISIG_XPUB_KEY] = 0x04;

    char addr[MAX_ADDR_LEN];
    memset(addr, 0xA5, sizeof(addr));
    TEST_ASSERT_EQUAL_INT_MESSAGE(ERR_DATA,
                                  multisig_derive_address(&d, row->change, row->index, addr),
                                  row->label);
    TEST_ASSERT_EQUAL_UINT8(0xA5, addr[0]);
  }

  /* Without a six in the corpus the poisoned key is never the last one in keys[], which is the case
   * that read past the descriptor rather than into its neighbour. */
  TEST_ASSERT_TRUE_MESSAGE(saw_six, "no six-cosigner row left in the derivation corpus");
}

/* The scriptPubKey a PSBT output would carry when paying to a vector's address. */
static size_t scriptpubkey_for(const char* addr, uint8_t* script, size_t cap) {
  if ((addr[0] == 'b') || (addr[0] == 'B')) {
    int ver;
    uint8_t prog[40];
    size_t prog_len;
    if (!segwit_addr_decode(&ver, prog, &prog_len, BTC_BECH32_HRP, addr) || (ver != 0) ||
        (prog_len + 2 > cap)) {
      return 0;
    }
    script[0] = 0x00;
    script[1] = (uint8_t) prog_len;
    memcpy(&script[2], prog, prog_len);
    return prog_len + 2;
  }

  uint8_t decoded[32];
  if ((cap < 23) || (base58_decode_check(addr, decoded, sizeof(decoded)) != 21)) {
    return 0;
  }
  script[0] = 0xa9;
  script[1] = 0x14;
  memcpy(&script[2], &decoded[1], 20);
  script[22] = 0x87;
  return 23;
}

/* The review's change check: the descriptor is asked about the output a wallet says is change, at
 * the chain and index its derivation path names. */
static void test_matches_output(void) {
  for (size_t i = 0; i < MULTISIG_DERIVE_COUNT; i++) {
    const multisig_derive_t* row = &MULTISIG_DERIVE[i];
    multisig_t d;
    wallet_from_row(row, false, &d);

    uint8_t script[64];
    size_t len = scriptpubkey_for(row->addr, script, sizeof(script));
    TEST_ASSERT_TRUE_MESSAGE(multisig_matches_output(&d, script, len, row->change, row->index),
                             row->label);
    TEST_ASSERT_FALSE_MESSAGE(multisig_matches_output(&d, script, len, row->change ^ 1u, row->index),
                              row->label);
    TEST_ASSERT_FALSE_MESSAGE(multisig_matches_output(&d, script, len, row->change, row->index + 1u),
                              row->label);
  }
}

/* Replacing one cosigner's xpub is the attack the check exists for: the output pays to another
 * quorum at the same chain and index. The substitutes are real extended keys -- another row's --
 * so nothing fails but the answer. */
static void test_matches_output_refuses_a_different_quorum(void) {
  const multisig_derive_t* row = &MULTISIG_DERIVE[0];
  const multisig_derive_t* other = &MULTISIG_DERIVE[9];

  uint8_t script[64];
  size_t len = scriptpubkey_for(row->addr, script, sizeof(script));

  for (uint8_t key = 0; key < row->n; key++) {
    multisig_t swapped;
    wallet_from_row(row, false, &swapped);
    TEST_GIVEN(other->xpubs[key + 2], swapped.keys[key].xpub, MULTISIG_XPUB_LEN);
    TEST_ASSERT_FALSE_MESSAGE(multisig_matches_output(&swapped, script, len, row->change, row->index),
                              "one cosigner replaced");
  }

  /* The same wallet's keys under another format pay a different address. */
  multisig_t d;
  wallet_from_row(row, false, &d);
  d.format = (d.format == MULTISIG_FORMAT_P2WSH) ? MULTISIG_FORMAT_P2SH : MULTISIG_FORMAT_P2WSH;
  TEST_ASSERT_FALSE(multisig_matches_output(&d, script, len, row->change, row->index));
}

/* Outputs the check is not for: other script types, scripts with no address at all, and an empty
 * one. None may be called change. */
static void test_matches_output_refuses_other_scripts(void) {
  const multisig_derive_t* row = &MULTISIG_DERIVE[0];
  multisig_t d;
  wallet_from_row(row, false, &d);

  const uint8_t wpkh[] = { 0x00, 0x14, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                           0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 };
  TEST_ASSERT_FALSE(multisig_matches_output(&d, wpkh, sizeof(wpkh), row->change, row->index));

  const uint8_t op_return[] = { 0x6a, 0x50 };
  TEST_ASSERT_FALSE(multisig_matches_output(&d, op_return, sizeof(op_return), row->change, row->index));

  TEST_ASSERT_FALSE(multisig_matches_output(&d, (const uint8_t*)"", 0, row->change, row->index));
}

/* A derivation record writes the master fingerprint as the four octets a setup file would, in the
 * file's order, and the PSBT context packs what it filed into a uint32 in memory order; the
 * descriptor is asked with the byte reversal of that word. */
static void test_fingerprint_of_a_psbt_record(void) {
  multisig_t d;
  memset(&d, 0, sizeof(d));
  d.key_count = 1;
  d.keys[0].fingerprint[0] = 0x44;
  d.keys[0].fingerprint[1] = 0x33;
  d.keys[0].fingerprint[2] = 0x22;
  d.keys[0].fingerprint[3] = 0x11;

  const uint8_t record[MULTISIG_FP_LEN] = { 0x44, 0x33, 0x22, 0x11 };
  uint32_t filed;
  memcpy(&filed, record, sizeof(filed));

  TEST_ASSERT_TRUE(multisig_has_fingerprint(&d, rev32(filed)));
  TEST_ASSERT_FALSE(multisig_has_fingerprint(&d, filed));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_parse);
  RUN_TEST(test_parse_output);
  RUN_TEST(test_serialize_roundtrip);
  RUN_TEST(test_deserialize_refuses_impossible_shapes);
  RUN_TEST(test_deserialize_refuses_a_key_that_is_not_a_point);
  RUN_TEST(test_reexport);
  RUN_TEST(test_has_fingerprint);
  RUN_TEST(test_derive_address);
  RUN_TEST(test_derive_address_ignores_the_order_of_the_cosigners);
  RUN_TEST(test_derive_refuses_a_hardened_step);
  RUN_TEST(test_derive_refuses_a_format_it_does_not_have);
  RUN_TEST(test_derive_refuses_an_uncompressed_key);
  RUN_TEST(test_matches_output);
  RUN_TEST(test_matches_output_refuses_a_different_quorum);
  RUN_TEST(test_matches_output_refuses_other_scripts);
  RUN_TEST(test_fingerprint_of_a_psbt_record);
  return UNITY_END();
}
