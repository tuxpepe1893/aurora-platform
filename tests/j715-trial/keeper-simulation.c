// SPDX-License-Identifier: GPL-2.0-only
/* Synthetic snapshots and a virtual clock. No input, device, or OS control. */
#include "keeper.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct sim {
	struct keeper k;
	struct approval a;
	struct evidence e;
	struct observation obs;
	struct device_snapshot d;
	uint64_t now, deadline;
	unsigned int claims, attempts, heartbeats, reads, calls, claim_delay, ping_delay;
	bool fail_clock, fail_read, fail_inspect, fail_observe, fail_claim;
	bool bad_readback, fail_ping, replace_on_ping, expired;
};
static unsigned int latch_checks;
static void advance(struct sim *s, uint64_t when)
{
	s->now = when;
	if (when >= s->deadline) s->expired = true;
}
static bool clock_sim(void *p, uint64_t *now)
{
	struct sim *s = p;
	s->calls++;
	*now = s->now;
	return !s->fail_clock;
}
static bool evidence_sim(void *p, struct evidence *e)
{
	struct sim *s = p;
	s->calls++;
	s->reads++;
	*e = s->e;
	return !s->fail_read;
}
static bool observe_sim(void *p, struct observation *o)
{
	struct sim *s = p;
	s->calls++;
	*o = s->obs;
	return !s->fail_observe;
}
static bool inspect_sim(void *p, struct device_snapshot *d)
{
	struct sim *s = p;
	s->calls++;
	*d = s->d;
	return !s->fail_inspect;
}
static bool claim_sim(void *p, uint64_t *token)
{
	struct sim *s = p;
	s->calls++;
	s->claims++;
	assert(s->claims == 1 && !s->d.owner && !s->expired);
	advance(s, s->now + s->claim_delay);
	if (s->fail_claim || s->expired) return false;
	s->d.owner = *token = 123;
	s->d.opened_before = s->d.exclusive = true;
	s->d.timer = EXCLUSIVE_CLAIM_VERIFIED;
	if (s->bad_readback) s->d.timeout++;
	s->deadline = s->now + s->d.timeout;
	return true;
}
static bool heartbeat_sim(void *p, uint64_t token)
{
	struct sim *s = p;
	s->calls++;
	s->attempts++;
	assert(token == 123 && token == s->d.owner && s->d.exclusive && !s->expired);
	advance(s, s->now + s->ping_delay);
	if (s->fail_ping || s->expired) return false;
	if (s->replace_on_ping) s->d.generation++;
	s->heartbeats++;
	s->deadline = s->now + s->d.timeout;
	return true;
}

static void init(struct sim *s)
{
	memset(s, 0, sizeof(*s));
	s->a.luks.b[0] = 1;
	s->a.esp.b[0] = 2;
	s->a.owner_key_id[0] = 3;
	s->a.release_fingerprint[0] = 4;
	s->a.security_version = s->a.security_floor = 1;
	s->a.dt_generation = 1;
	s->e.inventory = TRIAL_INSPECTION;
	s->a.module_count = s->e.module_count = s->e.modules_verified = 12;
	s->a.tree_count = s->e.tree_count = 16;
	s->a.module_certificate.b[0] = s->e.module_certificate.b[0] = 9;
	strcpy(s->a.prior, "7.4.0-95.fc45.aurora.sprr.aarch64");
	strcpy(s->a.candidate, "7.4.0-96.fixture.fc45.aurora.sprr.aarch64");
	for (unsigned int i = 0; i < ARTIFACT_COUNT; i++) {
		/* Distinct dummy labels. No signing operation. */
		s->a.pin[i].size = (uint64_t)i + 4000;
		memset(s->a.pin[i].digest.b, (int)i + 1, 32);
		s->e.read_back[i] = s->a.pin[i];
	}
	for (unsigned int i = 0; i < MEASUREMENTS; i++) {
		struct measurement *m = &s->e.measurement[i];
		m->component = i;
		m->digest = s->a.pin[i].digest;
		m->enforced = true;
		m->verdict = VERIFIED;
		memcpy(m->key_id, s->a.owner_key_id, sizeof(m->key_id));
		m->security_version = s->a.security_version;
	}
	for (unsigned int i = 0; i < TRUST_COUNT; i++) s->e.trust[i] = VERIFIED;
	s->e.measurement_count = MEASUREMENTS;
	s->e.esp = s->a.esp;
	s->e.boot.b[0] = 6;
	s->e.generation = 7;
	strcpy(s->e.marker, KEEP_SPENT);
	s->e.marker_size = sizeof(KEEP_SPENT) - 1;
	strcpy(s->e.chosen, KEEP_TRIAL_PATH);
	strcpy(s->e.board, "apple,j715");
	strcpy(s->e.predecessor, s->a.prior);
	strcpy(s->e.release, s->a.candidate);
	memcpy(s->e.release_fingerprint, s->a.release_fingerprint,
	       sizeof(s->e.release_fingerprint));
	s->e.dt_generation = s->a.dt_generation;
	s->e.open_timeout = WATCH_OPEN_TIMEOUT;
	s->e.timeout_occurrences = 1;
	s->e.secure_chain = s->e.secure_boot = s->e.lockdown = s->e.full_gl2 = true;
	s->e.no_competing_opener = s->e.transaction_locked = true;
	s->e.atomic_snapshot = s->e.non_lab_cmdline = true;
	s->obs.boot = s->e.boot;
	s->obs.generation = s->e.generation;
	s->obs.luks = s->a.luks;
	s->obs.root = ROOT_UNLOCKED;
	s->obs.seat = DESKTOP;
	s->obs.compositor = RESPONSIVE;
	s->obs.lease_valid = s->obs.healthy_storage = s->obs.services_ready = true;
	s->obs.counters_valid = s->obs.local_session = true;
	s->d.generation = 8;
	s->d.timeout = WATCH_DEVICE_TIMEOUT;
	s->d.counter_hz = 24000000u;
	s->d.wd2_bark_ticks = s->d.counter_hz * WATCH_DEVICE_TIMEOUT;
	s->d.timer = OPEN_WINDOW_INTACT;
	s->d.running = s->d.adopted = s->d.apple_route = true;
	s->deadline = WATCH_OPEN_TIMEOUT;
}
static enum decision invoke(struct sim *s)
{
	const struct interface io = {
		.context = s, .clock = clock_sim, .evidence = evidence_sim,
		.observe = observe_sim, .inspect = inspect_sim,
		.claim = claim_sim, .heartbeat = heartbeat_sim
	};
	return keeper_step(&s->k, &s->a, &io);
}
static enum decision at(struct sim *s, uint64_t when)
{
	advance(s, when);
	s->obs.sampled_at = when;
	assert(!s->expired);
	return invoke(s);
}
static void latched(struct sim *s, enum stop_reason why)
{
	assert(s->k.reason == why);
	unsigned int calls = s->calls;
	for (int j = 0; j < 4; j++) assert(invoke(s) == STOPPED);
	assert(calls == s->calls);
	latch_checks++;
}
static void refuse(struct sim *s, uint64_t when, enum stop_reason why)
{
	assert(at(s, when) == STOPPED);
	latched(s, why);
}
static void ready(struct sim *s)
{
	init(s);
	assert(at(s, 20) == WAITING);
	assert(at(s, 25) == WAITING);
	assert(at(s, 30) == CLAIMED);
	assert(at(s, 35) == FED);
	assert(s->reads == 1 && s->claims == 1 && s->heartbeats == 1);
}
#define PRE_BAD(expr, why) do { init(&s); expr; refuse(&s, 20, why); \
	assert(!s.claims && !s.attempts); } while (0)
#define POST_BAD(expr, why) do { ready(&s); expr; refuse(&s, 40, why); } while (0)

/* Synthetic predecessor evidence must never authorize a new trial. */
static void baseline_fixture(struct evidence *e)
{
	e->inventory = BASELINE_FIXTURE;
	e->trust[APPROVED_RELEASE] = UNAVAILABLE;
	memcpy(e->release, e->predecessor, sizeof(e->release));
}

static void bindings(void)
{
	struct sim s;
	PRE_BAD(baseline_fixture(&s.e), WRONG_IMAGE);
	PRE_BAD(s.e.inventory = BASELINE_FIXTURE, WRONG_IMAGE);
	PRE_BAD(s.e.self_authorized = true, WRONG_IMAGE);
	PRE_BAD(s.e.modules_verified--, WRONG_IMAGE);
	PRE_BAD(s.e.module_count--, WRONG_IMAGE);
	PRE_BAD(s.e.tree_count--, WRONG_IMAGE);
	PRE_BAD(s.e.module_certificate.b[3] ^= 1, WRONG_IMAGE);
	init(&s);
	strcpy(s.a.candidate, s.a.prior);
	memset(s.e.release, 0, sizeof(s.e.release));
	strcpy(s.e.release, s.a.prior);
	memset(s.a.candidate + strlen(s.a.prior), 0, sizeof(s.a.candidate) - strlen(s.a.prior));
	refuse(&s, 20, WRONG_IMAGE);
	assert(!s.claims && !s.attempts);
	puts("Synthetic predecessor inventory refused. The candidate needs separate approval.");
	for (unsigned int i = 0; i < TRUST_COUNT; i++) {
		PRE_BAD(s.e.trust[i] = INVALID, WRONG_IMAGE);
		PRE_BAD(s.e.trust[i] = UNAVAILABLE, WRONG_IMAGE);
	}
	for (unsigned int i = 0; i < ARTIFACT_COUNT; i++) {
		PRE_BAD(s.e.read_back[i].digest.b[31] ^= 1, WRONG_IMAGE);
		PRE_BAD(s.e.read_back[i].size++, WRONG_IMAGE);
	}
	for (unsigned int i = 0; i < MEASUREMENTS; i++) {
		PRE_BAD(s.e.measurement[i].digest.b[0] ^= 1, WRONG_IMAGE);
		PRE_BAD(s.e.measurement[i].enforced = false, WRONG_IMAGE);
		PRE_BAD(s.e.measurement[i].verdict = UNAVAILABLE, WRONG_IMAGE);
	}
	PRE_BAD(s.e.measurement[0].key_id[7]++, WRONG_IMAGE);
	PRE_BAD(s.e.measurement[1].security_version++, WRONG_IMAGE);
	PRE_BAD(s.a.security_floor++, WRONG_IMAGE);
	PRE_BAD(s.e.measurement[1] = s.e.measurement[0], WRONG_IMAGE);
	PRE_BAD(s.e.measurement[0].component = 999, WRONG_IMAGE);
	PRE_BAD(s.e.measurement_count++, WRONG_IMAGE);
	PRE_BAD(s.e.measurement_count--, WRONG_IMAGE);
	PRE_BAD(s.e.release_fingerprint[19] ^= 1, WRONG_IMAGE);
	PRE_BAD(s.e.release[0] = 0, WRONG_IMAGE);
	PRE_BAD(s.e.release[KEEP_RELEASE_LEN - 1] = 'x', WRONG_IMAGE);
	PRE_BAD(s.e.predecessor[2] ^= 1, WRONG_IMAGE);
	PRE_BAD(s.e.esp.b[3]++, WRONG_IMAGE);
	PRE_BAD(s.e.marker_size++, WRONG_IMAGE);
	PRE_BAD(s.e.marker[0] = 'a', WRONG_IMAGE);
	PRE_BAD(s.e.chosen[0] = 0, WRONG_IMAGE);
	PRE_BAD(s.e.board[6] ^= 1, WRONG_IMAGE);
	PRE_BAD(s.e.dt_generation++, WRONG_IMAGE);
	PRE_BAD(s.e.secure_boot = false, WRONG_IMAGE);
	PRE_BAD(s.e.lockdown = false, WRONG_IMAGE);
	PRE_BAD(s.e.full_gl2 = false, WRONG_IMAGE);
	PRE_BAD(s.e.secure_chain = false, WRONG_IMAGE);
	PRE_BAD(s.e.non_lab_cmdline = false, WRONG_IMAGE);
	PRE_BAD(s.e.no_competing_opener = false, WRONG_IMAGE);
	PRE_BAD(s.e.atomic_snapshot = false, WRONG_IMAGE);
	PRE_BAD(s.e.transaction_locked = false, WRONG_IMAGE);
	PRE_BAD(s.e.open_timeout = 0, WRONG_IMAGE);
	PRE_BAD(s.e.timeout_occurrences++, WRONG_IMAGE);
	PRE_BAD(s.fail_read = true, WRONG_IMAGE);
	PRE_BAD(s.d.opened_before = true, WRONG_WATCHDOG);
	PRE_BAD(s.d.owner = 42, WRONG_WATCHDOG);
	PRE_BAD(s.d.adopted = false, WRONG_WATCHDOG);
	PRE_BAD(s.d.apple_route = false, WRONG_WATCHDOG);
	PRE_BAD(s.d.running = false, WRONG_WATCHDOG);
	PRE_BAD(s.d.timeout = 0, WRONG_WATCHDOG);
	PRE_BAD(s.d.timer = TIMER_UNKNOWN, WRONG_WATCHDOG);
	PRE_BAD(s.d.timer = EXCLUSIVE_CLAIM_VERIFIED, WRONG_WATCHDOG);
	PRE_BAD(s.d.counter_hz = 0, WRONG_WATCHDOG);
	PRE_BAD(s.d.counter_hz++, WRONG_WATCHDOG);
	PRE_BAD(s.d.wd2_bark_ticks = 0, WRONG_WATCHDOG);
	PRE_BAD(s.d.wd2_bark_ticks = 150u * s.d.counter_hz, WRONG_WATCHDOG);
	PRE_BAD(s.d.wd2_bark_ticks--, WRONG_WATCHDOG);
	POST_BAD(s.d.timer = TIMER_UNKNOWN, WRONG_WATCHDOG);
	POST_BAD(s.d.timer = OPEN_WINDOW_INTACT, WRONG_WATCHDOG);
	POST_BAD(s.d.counter_hz++, WRONG_WATCHDOG);
	POST_BAD(s.d.wd2_bark_ticks++, WRONG_WATCHDOG);
	POST_BAD(s.d.wd2_bark_ticks = 150u * s.d.counter_hz, WRONG_WATCHDOG);
	puts("Binding checks passed, including signing mismatch and predecessor substitution.");
}

static void startup(void)
{
	struct sim s;
	init(&s);
	advance(&s, 719);
	assert(!s.expired && !s.calls);
	advance(&s, 720);
	assert(s.expired && !s.calls);
	init(&s);
	s.obs.root = ROOT_PENDING;
	for (uint64_t t = 5; t < 600; t += 5) assert(at(&s, t) == WAITING);
	refuse(&s, 600, STARTUP_EXPIRED);
	advance(&s, 720);
	assert(!s.claims && s.expired);
	init(&s);
	assert(at(&s, 585) == WAITING);
	assert(at(&s, 590) == WAITING);
	refuse(&s, 595, STARTUP_EXPIRED);
	assert(!s.claims);
	init(&s);
	s.obs.services_ready = false;
	assert(at(&s, 50) == WAITING);
	s.obs.services_ready = true;
	assert(at(&s, 55) == WAITING);
	assert(at(&s, 60) == WAITING);
	s.obs.compositor = TIMEOUT;
	assert(at(&s, 65) == WAITING);
	s.obs.compositor = RESPONSIVE;
	s.obs.seat = LOCKED;
	assert(at(&s, 70) == WAITING);
	assert(at(&s, 75) == WAITING);
	assert(at(&s, 80) == CLAIMED);
	assert(at(&s, 85) == FED);
	assert(s.claims == 1);
	for (int i = 0; i < 3; i++) {
		init(&s);
		assert(at(&s, 20) == WAITING);
		assert(at(&s, 25) == WAITING);
		s.fail_claim = i == 0;
		s.bad_readback = i == 1;
		s.claim_delay = i == 2 ? 6u : 0u;
		refuse(&s, 30, i == 2 ? TIME_FAILURE : WRONG_WATCHDOG);
		assert(s.claims == 1 && !s.attempts);
	}
	puts("Simulated missing userspace, locked root, interrupted readiness and takeover passed.");
}
static void monitoring(void)
{
	struct sim s;
	ready(&s);
	for (uint64_t t = 40; t <= 7240; t += 5) {
		s.obs.seat = t < 7200 ? LOCKED : DESKTOP;
		assert(at(&s, t) == FED);
	}
	assert(s.claims == 1 && s.reads == 1 && !s.expired);
	s.obs.compositor = TIMEOUT;
	uint64_t deadline = s.deadline;
	assert(at(&s, 7245) == MISSED && s.deadline == deadline);
	s.obs.compositor = RESPONSIVE;
	assert(at(&s, 7250) == FED);
	s.obs.compositor = TIMEOUT;
	assert(at(&s, 7255) == MISSED);
	refuse(&s, 7260, LOST_RESPONSE);
	advance(&s, 7280);
	assert(s.expired);
	POST_BAD(s.fail_ping = true, HEARTBEAT_FAILED);
	assert(s.attempts == 2 && s.heartbeats == 1);
	advance(&s, 65);
	assert(s.expired);
	POST_BAD(s.replace_on_ping = true, WRONG_WATCHDOG);
	POST_BAD(s.ping_delay = 6, TIME_FAILURE);
	POST_BAD(s.d.exclusive = false, WRONG_WATCHDOG);
	POST_BAD(s.d.owner++, WRONG_WATCHDOG);
	POST_BAD(s.d.generation++, WRONG_WATCHDOG);
	POST_BAD(s.obs.boot.b[0] ^= 1, WRONG_BOOT);
	POST_BAD(s.obs.generation++, LEASE_LOST);
	POST_BAD(s.obs.lease_valid = false, LEASE_LOST);
	POST_BAD(s.obs.luks.b[4]++, UNSAFE_STATE);
	POST_BAD(s.obs.gl2_errors++, UNSAFE_STATE);
	POST_BAD(s.obs.oops++, UNSAFE_STATE);
	POST_BAD(s.obs.rcu_stalls++, UNSAFE_STATE);
	POST_BAD(s.obs.soft_lockups++, UNSAFE_STATE);
	POST_BAD(s.obs.healthy_storage = false, UNSAFE_STATE);
	POST_BAD(s.obs.services_ready = false, LOST_RESPONSE);
	POST_BAD(s.fail_clock = true, TIME_FAILURE);
	POST_BAD(s.fail_inspect = true, WRONG_WATCHDOG);
	POST_BAD(s.fail_observe = true, OBSERVATION_ERROR);
	ready(&s);
	refuse(&s, 34, TIME_FAILURE);
	ready(&s);
	refuse(&s, 50, TIME_FAILURE);
	ready(&s);
	advance(&s, 40);
	assert(invoke(&s) == STOPPED);
	latched(&s, TIME_FAILURE);
	ready(&s);
	advance(&s, 65);
	assert(s.expired && s.heartbeats == 1);
	puts("Locked session, repeated missing responses, lost owner and failed write passed.");
}

static void intent(struct sim *s, enum transition kind)
{
	s->obs.intent = kind;
	s->obs.request_cookie = 7;
	s->obs.pid1_confirmed = true;
	s->obs.progress = REQUESTED_STOP;
	s->obs.services_ready = false;
	s->obs.seat = NO_SEAT;
	s->obs.compositor = UNKNOWN;
}
static void shutdown_cases(void)
{
	struct sim s;
	for (int i = 0; i < 2; i++) {
		ready(&s);
		intent(&s, i ? ORDERLY_RESTART : ORDERLY_POWEROFF);
		assert(at(&s, 40) == DRAINING);
		s.obs.progress = SERVICES_STOPPING;
		assert(at(&s, 45) == DRAINING);
		s.obs.progress = SYNCED;
		assert(at(&s, 50) == DRAINING);
		s.obs.progress = FINAL_HANDOFF;
		assert(at(&s, 55) == HANDED_OFF);
		unsigned int calls = s.calls;
		assert(at(&s, 60) == HANDED_OFF && s.calls == calls);
		/* If the final platform transition stalls, the timer is still live. */
		advance(&s, 80);
		assert(s.expired);
	}
	POST_BAD(s.obs.intent = ORDERLY_RESTART, BAD_SHUTDOWN);
	ready(&s);
	intent(&s, ORDERLY_RESTART);
	assert(at(&s, 40) == DRAINING);
	s.obs.intent = ORDERLY_POWEROFF;
	refuse(&s, 45, BAD_SHUTDOWN);
	ready(&s);
	intent(&s, ORDERLY_RESTART);
	assert(at(&s, 40) == DRAINING);
	s.obs.progress = FINAL_HANDOFF;
	refuse(&s, 45, BAD_SHUTDOWN);
	ready(&s);
	intent(&s, ORDERLY_RESTART);
	for (uint64_t t = 40; t < 100; t += 5) assert(at(&s, t) == DRAINING);
	refuse(&s, 100, BAD_SHUTDOWN);
	puts("Orderly power-off and restart, spoofed or changed intent and stalled shutdown passed.");
}

int main(void)
{
	bindings();
	startup();
	monitoring();
	shutdown_cases();
	printf("Exclusive keeper passed %u terminal refusal cases. All I/O was simulated.\n", latch_checks);
	return 0;
}
