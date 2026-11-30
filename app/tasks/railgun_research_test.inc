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

static bool rg_card_available(void) {
  return !usb_connected() &&
         hal_gpio_get(GPIO_SMARTCARD_PRESENT) != GPIO_RESET;
}

static bool rg_wallet_eligible(void) {
  return g_core.ready &&
         g_core.keycard.ch.open &&
         g_core.keycard.ch.version == SC_V2 &&
         g_core.keycard.ch.rg_wallet_eligible &&
         g_core.keycard.sc.state == SC_READY &&
         rg_card_available();
}

static bool rg_read_research_pin(
    uint8_t pin[KEYCARD_PIN_LEN]) {
  return rg_card_available() &&
         ui_read_pin(pin, 3, 1) == CORE_EVT_UI_OK &&
         rg_card_available();
}

static void rg_run_railgun(void) {
  if (!rg_wallet_eligible())
    return;

  uint8_t signatures[RG_SAMPLE_COUNT][64] = {{0}};

  if (ui_prompt(
          LSTR(MENU_RAILGUN),
          "Sign public test message three times? Shell will shut down afterward.",
          UI_INFO_CANCELLABLE) != CORE_EVT_UI_OK)
    return;

  /* Revalidate after the blocking confirmation UI,
   * before changing the normal wallet session. */
  if (!rg_wallet_eligible())
    return;

  /* Leave normal wallet operation before selecting
   * the dedicated research applets. */
  g_core.ready = false;
  securechannel_close(&g_core.keycard.ch);
  smartcard_deactivate(&g_core.keycard.sc);
  keycard_init(&g_core.keycard);
  smartcard_activate(&g_core.keycard.sc);

  if (g_core.keycard.sc.state != SC_READY ||
      !rg_card_available())
    goto shutdown;

  app_err_t err = rg_research_sign(
      &g_core.keycard, rg_read_research_pin, signatures);

  securechannel_close(&g_core.keycard.ch);
  smartcard_deactivate(&g_core.keycard.sc);

  if (err == ERR_OK) {
    for (unsigned i = 0; i < RG_SAMPLE_COUNT; ++i)
      rg_finish(err, i, signatures[i]);
  } else {
    unsigned failed_sample = 0;

    for (unsigned i = 0; i < RG_SAMPLE_COUNT; ++i) {
      if (rg_active_ticks == rg_sample_ticks[i])
        failed_sample = i;
    }

    rg_finish(err, failed_sample,
              signatures[failed_sample]);
  }

shutdown:
  memzero(signatures, sizeof(signatures));

  for (;;)
    pwr_shutdown();
}
