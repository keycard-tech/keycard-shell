#include "keycard/research_local/research_activation.h"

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
    uint8_t pin[KEYCARD_PIN_LEN], uint8_t retries) {
  /* The gate admits only the contract range; this keeps the int8 conversion defined. */
  if (retries < RG_PIN_RETRIES_MIN || retries > RG_PIN_RETRIES_MAX)
    return false;

  return rg_card_available() &&
         ui_read_pin(pin, (int8_t)retries, 1) == CORE_EVT_UI_OK &&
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
