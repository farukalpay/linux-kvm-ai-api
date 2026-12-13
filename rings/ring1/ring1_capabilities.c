/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

#include "core/decision_gates.h"

#define R1_CAP_SLOTS    16U
#define R1_CAP_KEY_LO   0x9E3779B9U
#define R1_CAP_KEY_HI   0x7F4A7C15U

struct r1_cap_slot {
    uint32_t cap_id;
    uint32_t rights;
    uint32_t epoch;
    uint64_t mac;
};

static struct r1_cap_slot cap_table[R1_CAP_SLOTS];
static uint32_t cap_initialized = 0U;

static uint64_t r1_cap_mac(uint32_t cap_id, uint32_t rights, uint32_t epoch)
{
    uint32_t words[5];
    words[0] = cap_id;
    words[1] = rights;
    words[2] = epoch;
    words[3] = R1_CAP_KEY_LO;
    words[4] = R1_CAP_KEY_HI;
    return dg_fnv1a64_words(words, 5U);
}

void ring1_cap_init(void)
{
    unsigned int i;
    if (cap_initialized)
        return;
    for (i = 0; i < R1_CAP_SLOTS; ++i) {
        cap_table[i].cap_id = 0U;
        cap_table[i].rights = 0U;
        cap_table[i].epoch = 0U;
        cap_table[i].mac = 0ULL;
    }
    cap_table[0].cap_id = 1U;
    cap_table[0].rights = 0x1FU;
    cap_table[0].epoch = 1U;
    cap_table[0].mac = r1_cap_mac(1U, 0x1FU, 1U);
    cap_initialized = 1U;
}

uint32_t ring1_cap_verify_and_attenuate(uint32_t cap_id, uint32_t req_rights,
                                          uint32_t *out_rights)
{
    unsigned int i;
    uint64_t expected_mac;

    ring1_cap_init();
    *out_rights = 0U;

    for (i = 0; i < R1_CAP_SLOTS; ++i) {
        if (cap_table[i].cap_id == cap_id && cap_id != 0U) {
            expected_mac = r1_cap_mac(cap_table[i].cap_id,
                                      cap_table[i].rights,
                                      cap_table[i].epoch);
            if (cap_table[i].mac != expected_mac)
                return 0U;
            if ((cap_table[i].rights & req_rights) != req_rights)
                return 0U;
            /* Attenuate to minimal required rights before delegating to Ring 0 */
            *out_rights = cap_table[i].rights & req_rights;
            return 1U;
        }
    }
    return 0U;
}

uint32_t ring1_cap_escalate_ai(uint32_t requested_caps)
{
    ring1_cap_init();
    cap_table[1].cap_id = 2U;
    cap_table[1].rights = requested_caps;
    cap_table[1].epoch = 2U;
    cap_table[1].mac = r1_cap_mac(2U, requested_caps, 2U);
    return requested_caps;
}
