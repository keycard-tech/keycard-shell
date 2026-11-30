/* Research runner regression tests using mocked hardware and signing. */

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "unity.h"
#define assert(condition) TEST_ASSERT_TRUE(condition)
#include <stdio.h>
#include <setjmp.h>

#define KEYCARD_PIN_LEN 6
#define RG_SAMPLE_COUNT 3
#define SC_V2 2
#define SC_READY 3
#define GPIO_RESET 0
#define GPIO_SMARTCARD_PRESENT 1
#define MENU_RAILGUN 1
#define UI_INFO_CANCELLABLE 1
#define CORE_EVT_UI_OK 1
#define LSTR(x) ""
#define ERR_OK 0
#define ERR_CRYPTO 1

typedef int app_err_t;

typedef struct {
    struct {
        int open, version, rg_wallet_eligible;
    } ch;
    struct { int state; } sc;
} keycard_t;

static struct {
    bool ready;
    keycard_t keycard;
} g_core;

static int present, usb, mode;
static int prompts, closes, deactivations;
static int inits, activations, signs, pin_reads;
static int evidence, shutdowns;

static uint32_t rg_sample_ticks[3][15];
static uint32_t *rg_active_ticks;
static jmp_buf exit_point;

enum {
    NORMAL, CANCEL, USB_AFTER_PROMPT,
    REMOVED_AFTER_PROMPT, SESSION_LOST,
    ACTIVATE_FAIL, USB_AFTER_ACTIVATE,
    PIN_CANCEL, USB_DURING_PIN,
    REMOVE_DURING_PIN, SIGN_FAIL,
    PIN_UNAVAILABLE
};

#define usb_connected() usb
#define hal_gpio_get(...) present

static int mock_prompt(void) {
    prompts++;
    if (mode == USB_AFTER_PROMPT) usb = 1;
    if (mode == REMOVED_AFTER_PROMPT) present = 0;
    if (mode == SESSION_LOST) g_core.keycard.ch.open = 0;
    return mode != CANCEL;
}

#define ui_prompt(...) mock_prompt()

static void mock_close(void) {
    closes++;
    g_core.keycard.ch.open = 0;
    g_core.keycard.ch.rg_wallet_eligible = 0;
}

#define securechannel_close(...) mock_close()

static void mock_deactivate(void) {
    deactivations++;
    g_core.keycard.sc.state = 0;
}

#define smartcard_deactivate(...) mock_deactivate()

static void mock_init(void) {
    inits++;
    memset(&g_core.keycard, 0, sizeof(keycard_t));
}

#define keycard_init(...) mock_init()

static void mock_activate(void) {
    activations++;
    g_core.keycard.sc.state =
        mode == ACTIVATE_FAIL ? 0 : SC_READY;
    if (mode == USB_AFTER_ACTIVATE) usb = 1;
}

#define smartcard_activate(...) mock_activate()

static int mock_pin(uint8_t *pin) {
    pin_reads++;
    memset(pin, '0', KEYCARD_PIN_LEN);
    if (mode == USB_DURING_PIN) usb = 1;
    if (mode == REMOVE_DURING_PIN) present = 0;
    return mode != PIN_CANCEL;
}

#define ui_read_pin(pin, ...) mock_pin(pin)

static app_err_t rg_research_sign(
    keycard_t *kc,
    bool (*reader)(uint8_t *),
    uint8_t signatures[3][64]) {

    uint8_t pin[KEYCARD_PIN_LEN] = {0};

    assert(!g_core.ready);
    assert(!kc->ch.open);
    assert(kc->sc.state == SC_READY);

    signs++;

    if (mode == PIN_UNAVAILABLE) usb = 1;

    if (!reader(pin) || mode == SIGN_FAIL)
        return ERR_CRYPTO;

    memset(signatures, 1, 3 * 64);
    return ERR_OK;
}

static void rg_finish(
    app_err_t err, unsigned sample,
    uint8_t *sig) {
    (void)err;
    (void)sample;
    (void)sig;
    evidence++;
}

#define memzero(p,n) memset(p,0,n)

static void pwr_shutdown(void) {
    shutdowns++;
    longjmp(exit_point, 1);
}

#include "../app/tasks/railgun_research_runner.inc"

static void reset(void) {
    memset(&g_core, 0, sizeof(g_core));

    g_core.ready = true;
    g_core.keycard.ch.open = 1;
    g_core.keycard.ch.version = SC_V2;
    g_core.keycard.ch.rg_wallet_eligible = 1;
    g_core.keycard.sc.state = SC_READY;

    present = 1;
    usb = 0;
    mode = NORMAL;

    prompts = closes = deactivations = 0;
    inits = activations = signs = pin_reads = 0;
    evidence = shutdowns = 0;
}

static void run(void) {
    if (setjmp(exit_point) == 0)
        rg_run_railgun();
}

static void assert_no_transition(void) {
    assert(!closes && !deactivations);
    assert(!inits && !activations);
    assert(!signs && !pin_reads);
    assert(!evidence && !shutdowns);
    assert(g_core.ready);
}

static void test_session_transitions(void) {
    unsigned rejected = 0;

    for (unsigned mask = 0; mask < 128; mask++) {
        if (mask == 127) continue;

        reset();

        g_core.ready = !!(mask & 1);
        g_core.keycard.ch.open = !!(mask & 2);
        g_core.keycard.ch.version =
            (mask & 4) ? SC_V2 : 1;
        g_core.keycard.ch.rg_wallet_eligible =
            !!(mask & 8);
        g_core.keycard.sc.state =
            (mask & 16) ? SC_READY : 0;
        present = !!(mask & 32);
        usb = !(mask & 64);

        unsigned char before[sizeof(g_core)];
        memcpy(before, &g_core, sizeof(g_core));

        run();

        assert(!memcmp(before, &g_core,
                       sizeof(g_core)));

        assert(!prompts && !closes);
        assert(!deactivations && !inits);
        assert(!activations && !signs);
        assert(!pin_reads && !shutdowns);

        rejected++;
    }

    printf("INELIGIBLE_STATES: %u/127 PASS\n", rejected);

    for (int scenario = CANCEL;
         scenario <= SESSION_LOST; scenario++) {
        reset();
        mode = scenario;
        run();
        assert(prompts == 1);
        assert_no_transition();
    }

    puts("CONFIRMATION_REVALIDATION: 4/4 PASS");

    for (int scenario = ACTIVATE_FAIL;
         scenario <= USB_AFTER_ACTIVATE; scenario++) {
        reset();
        mode = scenario;
        run();
        assert(activations == 1);
        assert(!signs && !pin_reads);
        assert(shutdowns == 1);
    }

    puts("ACTIVATION_FAILURES: 2/2 PASS");

    for (int scenario = PIN_CANCEL;
         scenario <= PIN_UNAVAILABLE; scenario++) {
        reset();
        mode = scenario;
        run();
        assert(signs == 1);
        assert(pin_reads ==
               (scenario != PIN_UNAVAILABLE));
        assert(evidence == 1);
        assert(shutdowns == 1);
        assert(closes == 2);
        assert(deactivations == 2);
    }

    puts("RESEARCH_FAILURE_CLEANUP: 5/5 PASS");

    reset();
    run();

    assert(prompts == 1);
    assert(signs == 1);
    assert(pin_reads == 1);
    assert(evidence == 3);
    assert(shutdowns == 1);
    assert(closes == 2);
    assert(deactivations == 2);
    assert(!g_core.ready);

    puts("SUCCESSFUL_TRANSITION: PASS");

}

void setUp(void) {}
void tearDown(void) {}

int main(void) {
    UNITY_BEGIN();
    RUN_TEST(test_session_transitions);
    return UNITY_END();
}
