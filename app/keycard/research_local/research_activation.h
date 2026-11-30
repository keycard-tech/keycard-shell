#ifndef RG_RESEARCH_ACTIVATION_H
#define RG_RESEARCH_ACTIVATION_H

#include "keycard/keycard.h"
#include "research_timing.h"

typedef bool (*rg_pin_reader_t)(
    uint8_t pin[KEYCARD_PIN_LEN], uint8_t retries);

/*
 * Local hardware research only.
 * Requires exclusive card access and a closed channel.
 * Signs only the fixed public research message.
 * PIN collection occurs only after research identity
 * authentication and retry-count validation.
 * Caller must reset or remove the card before
 * returning to normal wallet use.
 */
app_err_t rg_research_sign(
    keycard_t *kc,
    rg_pin_reader_t read_pin,
    uint8_t signatures[RG_SAMPLE_COUNT][64]);

#endif
