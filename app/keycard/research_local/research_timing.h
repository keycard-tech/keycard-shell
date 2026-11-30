#ifndef RG_RESEARCH_TIMING_H
#define RG_RESEARCH_TIMING_H

#ifdef RAILGUN_RESEARCH_TEST

#include <stdint.h>

#ifdef HOST_TEST
uint32_t rg_test_clock(void);

static inline uint32_t rg_clock(void) {
  return rg_test_clock();
}
#else
#include "FreeRTOS.h"
#include "task.h"

_Static_assert(sizeof(TickType_t) == sizeof(uint32_t),
               "Expected 32-bit FreeRTOS ticks");

static inline uint32_t rg_clock(void) {
  return (uint32_t)xTaskGetTickCount();
}
#endif

#define RG_SAMPLE_COUNT 3

typedef enum {
  RG_A_IDENTITY,
  RG_A_SIGNER,
  RG_A_HANDSHAKE,
  RG_A_STATUS,
  RG_A_PIN,
  RG_A_TOTAL,

  RG_S_B1,
  RG_S_B2,
  RG_S_B3,
  RG_S_DECODE,
  RG_S_SUBGROUP,
  RG_S_POSEIDON,
  RG_S_VERIFY,
  RG_S_PACK,
  RG_S_TOTAL,

  RG_STAGE_COUNT
} rg_stage_t;

extern uint32_t rg_auth_ticks[RG_STAGE_COUNT];

extern uint32_t
    rg_sample_ticks[RG_SAMPLE_COUNT][RG_STAGE_COUNT];

extern uint32_t *rg_active_ticks;

static inline void rg_record(
    rg_stage_t stage, uint32_t start) {

  rg_active_ticks[stage] += rg_clock() - start;
}

/* Evaluate the instrumented expression exactly once. */
#define RG_TIME_RET(stage, expr)                         \
  ({                                                    \
    uint32_t rg_start_ = rg_clock();                    \
    __auto_type rg_result_ = (expr);                     \
    rg_record((stage), rg_start_);                       \
    rg_result_;                                         \
  })

#define RG_TIME_VOID(stage, expr)                        \
  ({                                                    \
    uint32_t rg_start_ = rg_clock();                    \
    (expr);                                             \
    rg_record((stage), rg_start_);                       \
  })

#else

/* No clock reads, state, or additional firmware code. */
#define RG_TIME_RET(stage, expr) (expr)
#define RG_TIME_VOID(stage, expr) (expr)

#endif
#endif
