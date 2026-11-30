#ifndef RG_RESEARCH_ACTIVATION_H
#define RG_RESEARCH_ACTIVATION_H

#include "keycard/keycard.h"
#include "research_timing.h"

/*
 * Reader contract. retries is the authenticated PIN retry count that the card reported.
 * It is always within RG_PIN_RETRIES_MIN..RG_PIN_RETRIES_MAX when the reader is called.
 * The secret-entry screen does not display it. Only SECRET_NEW_CODE (-1) changes the
 * prompt, so a count must never alias that value; a uint8_t 255 would do so when converted.
 */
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

/*
 * Research eligibility range for the authenticated PIN retry count.
 * Keycard INIT accepts a configurable PIN retry limit of 2..10
 * (docs.keycard.tech/en/developers/apdu/init). GET STATUS reports 0xff for an
 * unavailable counter, so 0xff is refused as well. The research applet's INIT check
 * (PIN_MIN_RETRIES = 2, PIN_MAX_RETRIES = 10) matches this range.
 */
#define RG_PIN_RETRIES_MIN 2
#define RG_PIN_RETRIES_MAX 10

#endif
