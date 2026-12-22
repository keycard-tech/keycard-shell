#include "multisig.h"

#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "crypto/base58.h"
#include "crypto/bip32.h"
#include "crypto/ecdsa.h"
#include "crypto/memzero.h"
#include "crypto/script.h"
#include "crypto/secp256k1.h"
#include "crypto/sha2.h"
#include "crypto/util.h"
#include "ur/ur_types.h"
#include "hal.h"

#define MULTISIG_OP_CHECKMULTISIG 0xae

static bool _parse_u32_dec(const char* s, size_t len, uint32_t* out) {
  if (len == 0 || len > 10) return false;

  uint32_t v = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    const uint32_t digit = (uint32_t) (s[i] - '0');
    if (v > (UINT32_MAX - digit) / 10) return false;
    v = v * 10 + digit;
  }
  *out = v;
  return true;
}

static bool _parse_path(const char* s, uint32_t* path, uint8_t* path_len) {
  uint8_t count = 0;

  if ((s[0] != 'm' && s[0] != 'M') || s[1] != '/') return false;
  size_t i = 2;

  while (i < strlen(s)) {
    size_t j = i;
    while (j < strlen(s) && s[j] != '/') j++;
    bool hardened = false;
    size_t tok_len = j - i;

    if (tok_len > 0 && (s[j - 1] == '\'' || tolower((unsigned char) s[j - 1]) == 'h')) {
      hardened = true;
      tok_len--;
    }

    uint32_t idx;
    if (!_parse_u32_dec(&s[i], tok_len, &idx)) return false;
    if (idx & 0x80000000) return false;
    if (hardened) idx |= 0x80000000;
    if (count >= MULTISIG_MAX_PATH_LEN) return false;

    path[count++] = idx;

    if (j >= strlen(s)) break;
    i = j + 1;
  }

  *path_len = count;
  return count > 0;
}

static size_t _path_to_str(const uint32_t* path, uint8_t path_len, char* out, size_t cap) {
  size_t off = 0;
  if (cap < 2) return 0;

  out[off++] = 'm';
  for (uint8_t i = 0; i < path_len; i++) {
    uint32_t idx = path[i];
    bool hardened = (idx & 0x80000000) != 0;
    uint8_t buf[UINT32_STRING_LEN];
    uint8_t* p = u32toa(idx & 0x7fffffff, buf, sizeof(buf));
    size_t nd = strlen((char*) p);
    if (off + 2 + nd + (hardened ? 1 : 0) > cap) return 0;
    out[off++] = '/';
    memcpy(&out[off], p, nd);
    off += nd;
    if (hardened) out[off++] = '\'';
  }
  out[off] = '\0';
  return off;
}

/* ------------------------------------------------------------------ */
/* header value parsers                                                */
/* ------------------------------------------------------------------ */

static bool _parse_policy(const char* s, uint8_t* m, uint8_t* n) {
  size_t i = 0;
  while (s[i] != '\0' && s[i] != ' ') i++;
  if (i == 0) return false;

  uint32_t mv;
  if (!_parse_u32_dec(s, i, &mv)) return false;

  /* skip " of " */
  i++;
  if (strncasecmp(&s[i], "of ", 3) != 0) return false;
  i += 3;

  uint32_t nv;
  if (!_parse_u32_dec(&s[i], strlen(&s[i]), &nv)) return false;

  *m = (uint8_t) mv;
  *n = (uint8_t) nv;
  return (*m >= 1) && (*n >= 1) && (*m <= *n);
}

static bool _parse_format(const char* s, multisig_format_t* fmt) {
  if (strcasecmp(s, "P2WSH") == 0) { *fmt = MULTISIG_FORMAT_P2WSH; return true; }
  if (strcasecmp(s, "P2SH") == 0) { *fmt = MULTISIG_FORMAT_P2SH; return true; }
  if (strcasecmp(s, "P2SH-P2WSH") == 0 || strcasecmp(s, "P2WSH-P2SH") == 0) { *fmt = MULTISIG_FORMAT_P2WSH_P2SH; return true; }
  return false;
}

/* BIP32 spells the key field of an extended public key compressed. An 0x04 there is not merely a foreign
   encoding: ec_uncompress_key answers it with &pub_key[1], and the caller reads a 64 byte point out of a
   33 byte field. */
static bool _xpub_key_is_compressed(const uint8_t xpub[MULTISIG_XPUB_LEN]) {
  return (xpub[MULTISIG_XPUB_KEY] == 0x02) || (xpub[MULTISIG_XPUB_KEY] == 0x03);
}

/* SEC1 v2.0 2.3.4: an x selects a point only if x^3 + a*x + b has a square root, which ec_uncompress_point
   does not ask -- it returns whatever its exponentiation gave. A descriptor is validated here, at the two
   places a multisig_t is built, so derivation is arithmetic on keys already known to be points. */
static bool _xpub_key_is_point(const uint8_t xpub[MULTISIG_XPUB_LEN]) {
  uint8_t point[ECC256_POINT_SIZE];

  if (!_xpub_key_is_compressed(xpub)) return false;
  const uint8_t* p = ec_uncompress_key(&secp256k1, &xpub[MULTISIG_XPUB_KEY], point);
  return (p != NULL) && (hal_ec_point_check(&secp256k1, p) == HAL_SUCCESS);
}

app_err_t multisig_parse_text(const char* text, size_t len, multisig_t* out) {
  memset(out, 0, sizeof(*out));

  /* The derivation path is not strictly per-key: a "Derivation:" directive can
   * appear anywhere and applies to all following keys until a new directive is
   * seen. We therefore parse line-by-line and carry the current path. */
  bool have_path = false;
  uint32_t cur_path[MULTISIG_MAX_PATH_LEN];
  uint8_t cur_path_len = 0;
  size_t pos = 0;

  while (pos < len) {
    size_t le = pos;
    while (le < len && text[le] != '\n') le++;
    size_t llen = le - pos;

    if (llen >= 256) return ERR_DATA;

    char line[256];
    memcpy(line, &text[pos], llen);
    line[llen] = '\0';
    pos = (le < len) ? le + 1 : le;

    char* s = line;
    size_t slen = strlen(s);
    while (slen && (s[slen - 1] == ' ' || s[slen - 1] == '\t')) s[--slen] = '\0';
    while (*s == ' ' || *s == '\t') s++;

    if (*s == '\0' || *s == '#') continue;

    char* colon = strchr(s, ':');
    if (colon == NULL) return ERR_DATA;
    *colon = '\0';

    char* key = s;
    char* value = colon + 1;
    while (*value == ' ' || *value == '\t') value++;
    size_t vlen = strlen(value);
    while (vlen && (value[vlen - 1] == ' ' || value[vlen - 1] == '\t')) value[--vlen] = '\0';

    if (strcasecmp(key, "Name") == 0) {
      if (strlen(value) >= MULTISIG_MAX_NAME_LEN) return ERR_DATA;
      memcpy(out->name, value, strlen(value) + 1);
    } else if (strcasecmp(key, "Policy") == 0) {
      if (!_parse_policy(value, &out->m, &out->n)) return ERR_DATA;
    } else if (strcasecmp(key, "Format") == 0) {
      if (!_parse_format(value, &out->format)) return ERR_DATA;
    } else if (strcasecmp(key, "Derivation") == 0) {
      /* Sets the path for all following keys until a new directive appears. */
      if (!_parse_path(value, cur_path, &cur_path_len)) return ERR_DATA;
      have_path = true;
    } else {
      /* key line: "<8-hex-fingerprint>: <xpub>" */
      if (out->key_count >= MULTISIG_MAX_KEYS) return ERR_FULL;
      multisig_key_t* k = &out->keys[out->key_count];

      if ((strlen(key) != (2 * MULTISIG_FP_LEN)) || !base16_decode(key, k->fingerprint, 2 * MULTISIG_FP_LEN)) {
        return ERR_DATA;
      }
      if (base58_decode_check(value, k->xpub, MULTISIG_XPUB_LEN) != MULTISIG_XPUB_LEN) {
        return ERR_DATA;
      }
      if (!_xpub_key_is_point(k->xpub)) {
        return ERR_DATA;
      }

      if (have_path) {
        memcpy(k->path, cur_path, (size_t) cur_path_len * sizeof(uint32_t));
        k->path_len = cur_path_len;
      } else {
        k->path_len = 0;
      }

      out->key_count++;
    }
  }

  if (out->n == 0 || out->key_count != out->n || out->m == 0 || out->m > out->n) {
    return ERR_DATA;
  }

  return ERR_OK;
}

/* The wallet's name: a UR:CRYPTO-OUTPUT carries none, and the names on its hdkeys
 * name the cosigner wallets, one of them picked by the exporter's ordering. The hash
 * of the nameless store serialization is the descriptor's fingerprint: stable for this
 * wallet across every export, unique against every other. */
static void _name_from_contents(const multisig_t* d, char* name) {
  uint8_t ser[5 + MULTISIG_MAX_KEYS * (1 + MULTISIG_MAX_PATH_LEN * 4 + MULTISIG_FP_LEN + MULTISIG_XPUB_LEN)];
  size_t len;
  uint8_t h[SHA256_DIGEST_LENGTH];

  multisig_serialize(d, ser, sizeof(ser), &len);
  sha256_Raw(ser, len, h);

  static const char PREFIX[] = "Multisig ";
  memcpy(name, PREFIX, sizeof(PREFIX) - 1);
  base16_encode(h, name + sizeof(PREFIX) - 1, 4);
}

static void _put_u32_be(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t) (v >> 24);
  p[1] = (uint8_t) (v >> 16);
  p[2] = (uint8_t) (v >> 8);
  p[3] = (uint8_t) v;
}

static bool _key_from_hdkey(const struct hd_key* hd, multisig_key_t* key) {
  if (hd->hd_key_is_private) return false;
  if (hd->hd_key_key_data.len != PUBKEY_COMPRESSED_LEN) return false;
  if (hd->hd_key_chain_code.len != BIP32_CHAINCODE_LEN) return false;

  const struct crypto_keypath* origin = &hd->hd_key_origin;
  if (!origin->crypto_keypath_source_fingerprint_present) return false;
  const size_t components = origin->crypto_keypath_components_path_component_m_count;
  if (components > MULTISIG_MAX_PATH_LEN) return false;

  for (size_t i = 0; i < components; i++) {
    const struct path_component* c = &origin->crypto_keypath_components_path_component_m[i];
    if (!c->path_component_child_index_m_present) return false;
    key->path[i] = c->path_component_child_index_m | (c->path_component_is_hardened_m ? 0x80000000 : 0);
  }
  key->path_len = (uint8_t) components;

  const uint32_t mfp = origin->crypto_keypath_source_fingerprint.crypto_keypath_source_fingerprint;
  _put_u32_be(key->fingerprint, mfp);

  uint8_t depth = (uint8_t) components;
  if (origin->crypto_keypath_depth_present) {
    const uint32_t d = origin->crypto_keypath_depth.crypto_keypath_depth;
    if (d > UINT8_MAX) return false;
    depth = (uint8_t) d;
  }

  uint8_t* xpub = key->xpub;
  xpub[0] = 0x04; /* BIP-32 mainnet public version */
  xpub[1] = 0x88;
  xpub[2] = 0xb2;
  xpub[3] = 0x1e;
  xpub[4] = depth;
  _put_u32_be(&xpub[5], hd->hd_key_parent_fingerprint);
  _put_u32_be(&xpub[9], components > 0 ? key->path[components - 1] : 0);
  memcpy(&xpub[MULTISIG_XPUB_CHAIN], hd->hd_key_chain_code.value, BIP32_CHAINCODE_LEN);
  memcpy(&xpub[MULTISIG_XPUB_KEY], hd->hd_key_key_data.value, PUBKEY_COMPRESSED_LEN);

  return _xpub_key_is_point(xpub);
}

app_err_t multisig_parse_output(const struct output_descriptor_r* desc, multisig_t* out) {
  const struct multikey* mk;
  multisig_format_t format;

  switch (desc->output_descriptor_choice) {
  case output_descriptor_sorted_multisig_m_c:
    mk = &desc->output_descriptor_sorted_multisig_m;
    format = MULTISIG_FORMAT_P2SH;
    break;
  case output_descriptor_script_hash_sorted_multisig_m_c:
    mk = &desc->output_descriptor_script_hash_sorted_multisig_m;
    format = MULTISIG_FORMAT_P2SH;
    break;
  case output_descriptor_witness_sorted_multisig_m_c:
    mk = &desc->output_descriptor_witness_sorted_multisig_m;
    format = MULTISIG_FORMAT_P2WSH;
    break;
  case output_descriptor_script_hash_witness_sorted_multisig_m_c:
    mk = &desc->output_descriptor_script_hash_witness_sorted_multisig_m;
    format = MULTISIG_FORMAT_P2WSH_P2SH;
    break;
  default:
    return ERR_DATA;
  }

  memset(out, 0, sizeof(*out));

  const size_t n = mk->multikey_keys_key_exp_m_count;
  const uint32_t m = mk->multikey_threshold;
  if (n < 1 || n > MULTISIG_MAX_KEYS || m < 1 || m > n) return ERR_DATA;

  out->format = format;
  out->m = (uint8_t) m;
  out->n = (uint8_t) n;
  out->key_count = (uint8_t) n;

  for (size_t i = 0; i < n; i++) {
    if (!_key_from_hdkey(&mk->multikey_keys_key_exp_m[i], &out->keys[i])) return ERR_DATA;
  }

  _name_from_contents(out, out->name);

  return ERR_OK;
}

static void _put_u32_le(uint8_t* p, uint32_t v) {
  p[0] = v & 0xff;
  p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff;
  p[3] = (v >> 24) & 0xff;
}

static uint32_t _get_u32_le(const uint8_t* p) {
  return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

app_err_t multisig_serialize(const multisig_t* d, uint8_t* out, size_t cap, size_t* out_len) {
  size_t off = 0;
  uint8_t name_len = (uint8_t) strlen(d->name);

  size_t need = 5 + name_len;
  for (uint8_t i = 0; i < d->key_count; i++) {
    need += 1 + (d->keys[i].path_len * 4) + MULTISIG_FP_LEN + MULTISIG_XPUB_LEN;
  }
  if (cap < need) return ERR_FULL;

  out[off++] = (uint8_t) d->format;
  out[off++] = d->m;
  out[off++] = d->n;
  out[off++] = d->key_count;
  out[off++] = name_len;
  memcpy(&out[off], d->name, name_len);
  off += name_len;

  for (uint8_t i = 0; i < d->key_count; i++) {
    const multisig_key_t* k = &d->keys[i];
    out[off++] = k->path_len;
    for (uint8_t j = 0; j < k->path_len; j++) {
      _put_u32_le(&out[off], k->path[j]);
      off += 4;
    }
    memcpy(&out[off], k->fingerprint, MULTISIG_FP_LEN);
    off += MULTISIG_FP_LEN;
    memcpy(&out[off], k->xpub, MULTISIG_XPUB_LEN);
    off += MULTISIG_XPUB_LEN;
  }

  *out_len = off;
  return ERR_OK;
}

app_err_t multisig_deserialize(const uint8_t* data, size_t len, multisig_t* out) {
  memset(out, 0, sizeof(*out));

  if (len < 5) return ERR_DATA;

  size_t off = 0;
  out->format = (multisig_format_t) data[off++];
  out->m = data[off++];
  out->n = data[off++];
  out->key_count = data[off++];
  uint8_t name_len = data[off++];

  if (name_len >= MULTISIG_MAX_NAME_LEN || out->key_count > MULTISIG_MAX_KEYS) {
    return ERR_DATA;
  }
  if (len < off + name_len) return ERR_DATA;
  memcpy(out->name, &data[off], name_len);
  out->name[name_len] = '\0';
  off += name_len;

  for (uint8_t i = 0; i < out->key_count; i++) {
    multisig_key_t* k = &out->keys[i];
    if (off >= len) return ERR_DATA;
    k->path_len = data[off++];
    if (k->path_len > MULTISIG_MAX_PATH_LEN) return ERR_DATA;
    if (len < off + (size_t) k->path_len * 4) return ERR_DATA;
    for (uint8_t j = 0; j < k->path_len; j++) {
      k->path[j] = _get_u32_le(&data[off]);
      off += 4;
    }
    if (len < off + MULTISIG_FP_LEN) return ERR_DATA;
    memcpy(k->fingerprint, &data[off], MULTISIG_FP_LEN);
    off += MULTISIG_FP_LEN;
    if (len < off + MULTISIG_XPUB_LEN) return ERR_DATA;
    memcpy(k->xpub, &data[off], MULTISIG_XPUB_LEN);
    off += MULTISIG_XPUB_LEN;
    if (!_xpub_key_is_point(k->xpub)) return ERR_DATA;
  }

  return ERR_OK;
}

static size_t _append(char* out, size_t cap, size_t off, const char* s) {
  size_t n = strlen(s);
  if (off + n >= cap) return off;
  memcpy(&out[off], s, n + 1);
  return off + n;
}

app_err_t multisig_to_text(const multisig_t* d, char* out, size_t cap) {
  static const char* const FORMAT_STR[] = { "P2SH", "P2SH-P2WSH", "P2WSH" };
  size_t off = 0;

  off = _append(out, cap, off, "Name: ");
  off = _append(out, cap, off, d->name);
  off = _append(out, cap, off, "\n");

  {
    uint8_t mb[UINT32_STRING_LEN], nb[UINT32_STRING_LEN];
    off = _append(out, cap, off, "Policy: ");
    off = _append(out, cap, off, (const char*) u32toa(d->m, mb, sizeof(mb)));
    off = _append(out, cap, off, " of ");
    off = _append(out, cap, off, (const char*) u32toa(d->n, nb, sizeof(nb)));
    off = _append(out, cap, off, "\n");
  }

  off = _append(out, cap, off, "Format: ");
  off = _append(out, cap, off, FORMAT_STR[d->format]);
  off = _append(out, cap, off, "\n\n");

  for (uint8_t i = 0; i < d->key_count; i++) {
    const multisig_key_t* k = &d->keys[i];

    off = _append(out, cap, off, "Derivation: ");
    if (_path_to_str(k->path, k->path_len, &out[off], cap - off) == 0) break;
    off += strlen(&out[off]);

    char hex[9];
    base16_encode(k->fingerprint, hex, MULTISIG_FP_LEN);

    off = _append(out, cap, off, "\n");
    off = _append(out, cap, off, hex);
    off = _append(out, cap, off, ": ");
    {
      char b58[128];
      base58_encode_check(k->xpub, MULTISIG_XPUB_LEN, b58, sizeof(b58));
      off = _append(out, cap, off, b58);
    }
    off = _append(out, cap, off, "\n\n");
  }

  return ERR_OK;
}

static int _derive_key_pub(const multisig_key_t* key, uint32_t change, uint32_t index, uint8_t out33[33]) {
  uint8_t pub65[BIP32_PUBKEY_LEN];
  uint8_t chain[BIP32_CHAINCODE_LEN];
  uint8_t point[ECC256_POINT_SIZE];
  int err = ERR_CRYPTO;

  if (!_xpub_key_is_compressed(key->xpub)) {
    err = ERR_DATA;
    goto done;
  }

  const uint8_t* p = ec_uncompress_key(&secp256k1, &key->xpub[MULTISIG_XPUB_KEY], point);
  if (p == NULL) goto done;

  memcpy(&pub65[1], p, ECC256_POINT_SIZE);
  pub65[0] = 0x04;
  memcpy(chain, &key->xpub[MULTISIG_XPUB_CHAIN], BIP32_CHAINCODE_LEN);

  if (bip32_ckd_pub(pub65, chain, change, pub65, chain) != 0) goto done;
  if (bip32_ckd_pub(pub65, chain, index, pub65, NULL) != 0) goto done;

  out33[0] = 0x02 | (pub65[BIP32_PUBKEY_LEN - 1] & 1);
  memcpy(&out33[1], &pub65[1], 32);
  err = ERR_OK;

done:
  memzero(pub65, sizeof(pub65));
  memzero(chain, sizeof(chain));
  memzero(point, sizeof(point));
  return err;
}

app_err_t multisig_derive_address(const multisig_t* d, uint32_t change, uint32_t index, char addr[MAX_ADDR_LEN]) {
  uint8_t pubs[MULTISIG_MAX_KEYS][33];
  uint8_t script[2 + MULTISIG_MAX_KEYS * 34 + 2];
  size_t off = 0;
  app_err_t err = ERR_CRYPTO;

  memset(pubs, 0, sizeof(pubs));
  memset(script, 0, sizeof(script));

  for (uint8_t i = 0; i < d->key_count; i++) {
    err = _derive_key_pub(&d->keys[i], change, index, pubs[i]);
    if (err != ERR_OK) goto done;
  }

  /* BIP67: sort the compressed public keys lexicographically so the redeem script matches the reference wallet's address. */
  for (uint8_t i = 1; i < d->key_count; i++) {
    uint8_t j = i;
    while (j > 0 && memcmp(pubs[j - 1], pubs[j], 33) > 0) {
      uint8_t tmp[33];
      memcpy(tmp, pubs[j], 33);
      memcpy(pubs[j], pubs[j - 1], 33);
      memcpy(pubs[j - 1], tmp, 33);
      j--;
    }
  }

  script[off++] = (uint8_t) (0x50 + d->m);
  for (uint8_t i = 0; i < d->key_count; i++) {
    script[off++] = 33;
    memcpy(&script[off], pubs[i], 33);
    off += 33;
  }
  script[off++] = (uint8_t) (0x50 + d->n);
  script[off++] = MULTISIG_OP_CHECKMULTISIG;

  switch (d->format) {
  case MULTISIG_FORMAT_P2WSH: {
    uint8_t h[SHA256_DIGEST_LENGTH];
    sha256_Raw(script, off, h);
    segwit_addr_encode(addr, BTC_BECH32_HRP, 0, h, sizeof(h));
    break;
  }
  case MULTISIG_FORMAT_P2SH: {
    uint8_t h[RIPEMD160_DIGEST_LENGTH];
    hash160(script, off, h);
    bitcoin_legacy_address(h, BTC_P2SH_ADDR_PREFIX, addr);
    break;
  }
  case MULTISIG_FORMAT_P2WSH_P2SH: {
    uint8_t redeem[2 + SHA256_DIGEST_LENGTH];
    uint8_t h[RIPEMD160_DIGEST_LENGTH];
    redeem[0] = 0x00;
    redeem[1] = SHA256_DIGEST_LENGTH;
    sha256_Raw(script, off, &redeem[2]);
    hash160(redeem, sizeof(redeem), h);
    bitcoin_legacy_address(h, BTC_P2SH_ADDR_PREFIX, addr);
    break;
  }
  default:
    err = ERR_CRYPTO;
    goto done;
  }

  err = ERR_OK;

done:
  memzero(pubs, sizeof(pubs));
  memzero(script, sizeof(script));
  return err;
}

bool multisig_has_fingerprint(const multisig_t* d, uint32_t mfp) {
  uint8_t fp[MULTISIG_FP_LEN];
  fp[0] = (uint8_t) (mfp >> 24);
  fp[1] = (uint8_t) (mfp >> 16);
  fp[2] = (uint8_t) (mfp >> 8);
  fp[3] = (uint8_t) mfp;

  for (uint8_t i = 0; i < d->key_count; i++) {
    if (memcmp(d->keys[i].fingerprint, fp, MULTISIG_FP_LEN) == 0) return true;
  }
  return false;
}

bool multisig_matches_output(const multisig_t* d, const uint8_t* script, size_t script_len,
                             uint32_t change, uint32_t index) {
  char derived[MAX_ADDR_LEN];
  char shown[MAX_ADDR_LEN];

  if (multisig_derive_address(d, change, index, derived) != ERR_OK) {
    return false;
  }

  if (!script_output_to_address(script, (int) script_len, shown)) {
    return false;
  }

  return bitcoin_address_eq(derived, shown);
}
