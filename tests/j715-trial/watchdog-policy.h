// SPDX-License-Identifier: GPL-2.0-only
/* Trial-only reference policy. Pure decisions, no device access or reboot.
 * One zeroed state per measured candidate boot, never recreated on failure.
 * Time is seconds since Linux boot. Production must bind all evidence to
 * that boot, with no other watchdog opener or daemon restart.
 */
#include <stdbool.h>
#include <stdint.h>

#define WATCH_OPEN_TIMEOUT 720u
#define WATCH_READY_LIMIT 600u
#define WATCH_SAMPLE_MAX_AGE 5u
#define WATCH_MAX_GAP 15u
#define WATCH_DEVICE_TIMEOUT 30u

enum watch_proof {
	EXACT_J715_TRIAL = 1u << 0,   /* board, chosen path, UUID and spent record */
	MEASURED_PAIR = 1u << 1,     /* enforcing chain, exact candidate and predecessor */
	PRIOR_PRESERVED = 1u << 2,   /* configured Stage 2 and direct UKI unchanged */
	HW_ADOPTED = 1u << 3,        /* proven Apple watchdog adoption and timeout */
	FINITE_DEADLINE = 1u << 4,   /* signed 720 s open budget, no competing opener */
	BOOT_ID_MATCH = 1u << 5,     /* this boot, no persisted readiness or heartbeat */
	UNLOCKED = 1u << 6,          /* expected encrypted root, live storage checks */
	HEALTHY = 1u << 7,           /* required services and responsive desktop */
};
#define BINDING (EXACT_J715_TRIAL | MEASURED_PAIR | PRIOR_PRESERVED | HW_ADOPTED | FINITE_DEADLINE | BOOT_ID_MATCH)
#define READY (BINDING | UNLOCKED | HEALTHY)
enum watch_phase { PENDING, REQUESTED, OWNED, FAILED };
enum watch_action { WAIT, REQUEST_OWNERSHIP, HEARTBEAT, WITHHOLD };
struct watch {
	enum watch_phase phase;
	uint64_t last, sample;
};

/* 'owns' requires sole ownership of the right device and a read-back of
 * WATCH_DEVICE_TIMEOUT seconds. Never open the device to inspect it early.
 * Call only on a fresh health sample, nominally every five seconds.
 */
static inline enum watch_action watch_step(struct watch *s, uint64_t now,
				    uint64_t sample, unsigned int proof, bool owns)
{
	if (s->phase == FAILED || (proof & BINDING) != BINDING ||
	    now < s->last || sample > now || now - sample > WATCH_SAMPLE_MAX_AGE)
		goto failed;
	if (s->phase == PENDING) {
		if (owns || now >= WATCH_READY_LIMIT)
			goto failed;
		s->last = now;
		if (proof != READY)
			return WAIT;
		s->phase = REQUESTED;
		s->sample = sample;
		return REQUEST_OWNERSHIP;
	}
	if (s->phase == REQUESTED) {
		if (now - s->last > WATCH_SAMPLE_MAX_AGE || now >= WATCH_READY_LIMIT)
			goto failed;
	} else if (s->phase != OWNED || now - s->last >= WATCH_MAX_GAP) {
		goto failed;
	}
	if (!owns || proof != READY || sample <= s->sample)
		goto failed;
	s->phase = OWNED;
	s->last = now;
	s->sample = sample;
	return HEARTBEAT;
failed:
	s->phase = FAILED;
	return WITHHOLD;
}
