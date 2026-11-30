#include "keycard/research_local/research_activation.h"
#include "crypto/memzero.h"
#include "ui/ui.h"
#include "ui/dialog.h"
#include "task.h"

#include <stddef.h>
#include <stdbool.h>

static void rg_hex(
    const uint8_t *data,
    unsigned len,
    char *out) {

  static const char digits[] = "0123456789abcdef";

  for (unsigned i = 0; i < len; ++i) {
    out[2*i] = digits[data[i] >> 4];
    out[2*i+1] = digits[data[i] & 15];
  }

  out[2*len] = 0;
}


typedef struct {
  char *buffer;
  size_t capacity;
  size_t used;
  bool ok;
} rg_writer_t;

static void rg_put_char(rg_writer_t *w, char c) {
  if (!w->ok)
    return;

  if (w->used + 1 >= w->capacity) {
    w->ok = false;
    return;
  }

  w->buffer[w->used++] = c;
  w->buffer[w->used] = '\0';
}

static void rg_put(rg_writer_t *w, const char *s) {
  while (*s && w->ok)
    rg_put_char(w, *s++);
}

static void rg_put_u32(rg_writer_t *w, uint32_t value) {
  char reverse[10];
  unsigned count = 0;

  do {
    reverse[count++] = '0' + value % 10u;
    value /= 10u;
  } while (value);

  while (count)
    rg_put_char(w, reverse[--count]);
}

static void rg_append_ticks(
    rg_writer_t *w,
    const uint32_t *ticks,
    unsigned first, unsigned last) {

  for (unsigned i = first; i <= last; ++i) {
    if (i != first)
      rg_put_char(w, ',');

    rg_put_u32(w, ticks[i]);
  }
}

static void rg_finish(
    app_err_t err,
    unsigned sample,
    const uint8_t signature[64]) {

  if (sample >= RG_SAMPLE_COUNT)
    return;

  char report[512] = {0};
  char hex[129] = {0};

  rg_writer_t w = {
    .buffer = report,
    .capacity = sizeof(report),
    .used = 0,
    .ok = true
  };

  rg_put(&w, "{\"v\":4,\"mode\":\"");
  rg_put(&w, "hybrid");
  rg_put(&w, "\",\"build\":\"");
  rg_put(&w, RAILGUN_RESEARCH_BUILD_ID);
  rg_put(&w, "\",\"rc\":");
  rg_put_u32(&w, (uint32_t)err);

  rg_put(&w, ",\"i\":");
  rg_put_u32(&w, sample + 1);

  rg_put(&w, ",\"hz\":");
  rg_put_u32(&w, configTICK_RATE_HZ);

  rg_put(&w, ",\"auth\":[");
  rg_append_ticks(
      &w, rg_auth_ticks,
      RG_A_IDENTITY, RG_A_TOTAL);

  rg_put(&w, "],\"sign\":[");
  rg_append_ticks(
      &w, rg_sample_ticks[sample],
      RG_S_B1, RG_S_TOTAL);

  rg_put_char(&w, ']');

  if (err == ERR_OK) {
    rg_hex(signature, 64, hex);
    rg_put(&w, ",\"sig\":\"");
    rg_put(&w, hex);
    rg_put_char(&w, '"');
  }

  rg_put_char(&w, '}');

  if (!w.ok)
    return;

  static const char *const titles[] = {
    "RAILGUN Sample 1/3",
    "RAILGUN Sample 2/3",
    "RAILGUN Sample 3/3"
  };

  ui_display_msg_qr(
      titles[sample], report,
      "Scan evidence before continuing");
}

#include "railgun_research_runner.inc"
