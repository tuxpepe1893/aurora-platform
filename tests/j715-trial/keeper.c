// SPDX-License-Identifier: GPL-2.0-only
#include "keeper.h"
#include <string.h>

static bool nonzero(const uint8_t *p, size_t size)
{
	for (size_t i = 0; i < size; i++)
		if (p[i]) return true;
	return false;
}
static bool same_uuid(struct uuid_bytes a, struct uuid_bytes b)
{
	return nonzero(a.b, sizeof(a.b)) && !memcmp(a.b, b.b, sizeof(a.b));
}
static bool same_release(const char *a, const char *b)
{
	const char *end = memchr(a, 0, KEEP_RELEASE_LEN);
	if (!end || end == a || memchr(b, 0, KEEP_RELEASE_LEN) != b + (end - a))
		return false;
	for (const char *s = a; s < end; s++)
		if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
		      (*s >= '0' && *s <= '9') || strchr("._+-", *s)))
			return false;
	size_t n = (size_t)(end - a);
	return !memcmp(a, b, n) &&
	       !nonzero((const uint8_t *)a + n, KEEP_RELEASE_LEN - n) &&
	       !nonzero((const uint8_t *)b + n, KEEP_RELEASE_LEN - n);
}
static bool digest_equal(struct digest a, struct digest b)
{
	return nonzero(a.b, sizeof(a.b)) && !memcmp(a.b, b.b, sizeof(a.b));
}
static bool exact_text(const char *field, size_t n, const char *text)
{
	size_t len = strlen(text);
	return len < n && !memcmp(field, text, len + 1) &&
	       !nonzero((const uint8_t *)field + len + 1, n - len - 1);
}
#define EXACT(field, text) exact_text((field), sizeof(field), (text))

static bool measured(const struct approval *a, const struct evidence *e)
{
	bool seen[MEASUREMENTS] = {0};
	if (e->measurement_count != MEASUREMENTS) return false;
	for (unsigned int i = 0; i < MEASUREMENTS; i++) {
		const struct measurement *m = &e->measurement[i];
		unsigned int id = m->component;
		if (id >= MEASUREMENTS || seen[id] || !m->enforced ||
		    m->verdict != VERIFIED || !digest_equal(m->digest, a->pin[id].digest))
			return false;
		if ((id == STAGE2_BODY || id == PAYLOADS) &&
		    (m->security_version != a->security_version ||
		     memcmp(m->key_id, a->owner_key_id, sizeof(m->key_id))))
			return false;
		seen[id] = true;
	}
	return true;
}

static bool collect(struct keeper *k, const struct approval *a, const struct evidence *e)
{
	if (e->inventory != TRIAL_INSPECTION || e->self_authorized ||
	    !a->module_count || a->module_count > a->tree_count ||
	    a->module_count != e->module_count || a->tree_count != e->tree_count ||
	    a->module_count != e->modules_verified ||
	    !digest_equal(a->module_certificate, e->module_certificate) ||
	    !EXACT(e->board, "apple,j715") || !EXACT(e->chosen, KEEP_TRIAL_PATH) ||
	    e->marker_size != sizeof(KEEP_SPENT) - 1 || !EXACT(e->marker, KEEP_SPENT) ||
	    !same_uuid(e->esp, a->esp) ||
	    !nonzero(e->boot.b, sizeof(e->boot.b)) || !nonzero(a->luks.b, sizeof(a->luks.b)) ||
	    !same_release(a->prior, e->predecessor) || !same_release(a->candidate, e->release) ||
	    same_release(a->prior, a->candidate) || !a->security_floor ||
	    a->security_version < a->security_floor || a->dt_generation != e->dt_generation ||
	    !nonzero(a->owner_key_id, sizeof(a->owner_key_id)) ||
	    !nonzero(a->release_fingerprint, sizeof(a->release_fingerprint)) ||
	    memcmp(a->release_fingerprint, e->release_fingerprint, sizeof(a->release_fingerprint)) ||
	    !e->secure_chain || !e->secure_boot || !e->lockdown || !e->full_gl2 ||
	    !e->transaction_locked || !e->atomic_snapshot || !e->generation ||
	    !e->no_competing_opener || !e->non_lab_cmdline ||
	    e->open_timeout != WATCH_OPEN_TIMEOUT || e->timeout_occurrences != 1)
		return false;
	for (unsigned int i = 0; i < TRUST_COUNT; i++)
		if (e->trust[i] != VERIFIED) return false;
	for (unsigned int i = 0; i < ARTIFACT_COUNT; i++)
		if (!a->pin[i].size || e->read_back[i].size != a->pin[i].size ||
		    !digest_equal(e->read_back[i].digest, a->pin[i].digest)) return false;
	if (digest_equal(a->pin[PRIOR_UKI].digest, a->pin[TRIAL_UKI].digest) ||
	    digest_equal(a->pin[CONFIGURED_STAGE2].digest, a->pin[TRIAL_STAGE2].digest) ||
	    !measured(a, e)) return false;
	k->generation = e->generation;
	k->boot = e->boot;
	k->luks = a->luks;
	k->bound = true;
	return true;
}

static enum decision stop(struct keeper *k, enum stop_reason reason)
{
	k->watch.phase = FAILED;
	k->reason = reason;
	return STOPPED;
}

static bool device_ok(const struct keeper *k, const struct device_snapshot *d)
{
	if (!d->generation || (k->hw_generation && d->generation != k->hw_generation) ||
	    !d->adopted || !d->apple_route || !d->running ||
	    d->counter_hz != 24000000u ||
	    (uint64_t)d->wd2_bark_ticks != (uint64_t)d->counter_hz * WATCH_DEVICE_TIMEOUT ||
	    d->timer != (k->token ? EXCLUSIVE_CLAIM_VERIFIED : OPEN_WINDOW_INTACT) ||
	    d->timeout != WATCH_DEVICE_TIMEOUT || d->owner != k->token)
		return false;
	return k->token ? (d->exclusive && d->opened_before) : (!d->opened_before && !d->exclusive);
}

static bool clock_read(struct keeper *k, const struct interface *io, uint64_t *now)
{
	if (!io->clock(io->context, now) || *now < k->last_clock) return false;
	k->last_clock = *now;
	return true;
}

static enum decision feed(struct keeper *k, const struct interface *io,
			  uint64_t now, enum decision result)
{
	uint64_t after;
	struct device_snapshot d = {0};
	if (!io->heartbeat(io->context, k->token))
		return stop(k, HEARTBEAT_FAILED);
	if (!io->inspect(io->context, &d) || !device_ok(k, &d))
		return stop(k, WRONG_WATCHDOG);
	if (!clock_read(k, io, &after) || after - now > WATCH_SAMPLE_MAX_AGE)
		return stop(k, TIME_FAILURE);
	k->watch.last = now;
	return result;
}

/* The shutdown path keeps the hardware backstop until the final handoff.
 * It cannot bless a boot or restore a failed keeper. The device stays owned.
 */
static enum decision shutdown_step(struct keeper *k, const struct observation *o,
				   const struct interface *io, uint64_t now)
{
	if (k->watch.phase != OWNED || !o->pid1_confirmed || !o->request_cookie ||
	    (o->intent != ORDERLY_RESTART && o->intent != ORDERLY_POWEROFF) ||
	    o->progress < REQUESTED_STOP || o->progress > FINAL_HANDOFF ||
	    now - k->watch.last >= WATCH_MAX_GAP)
		return stop(k, BAD_SHUTDOWN);
	if (!k->request_cookie) {
		if (o->progress != REQUESTED_STOP) return stop(k, BAD_SHUTDOWN);
		k->request_cookie = o->request_cookie;
		k->intent = o->intent;
		k->shutdown_started = now;
	}
	if (o->request_cookie != k->request_cookie || o->intent != k->intent ||
	    o->progress < k->progress || o->progress > k->progress + 1 ||
	    now - k->shutdown_started >= KEEP_SHUTDOWN_LIMIT)
		return stop(k, BAD_SHUTDOWN);
	k->progress = o->progress;
	if (o->progress == FINAL_HANDOFF) {
		k->finished = true;
		return HANDED_OFF;
	}
	return feed(k, io, now, DRAINING);
}

enum decision keeper_step(struct keeper *k, const struct approval *a, const struct interface *io)
{
	struct observation o = {0};
	struct device_snapshot d = {0};
	uint64_t now;
	if (!k) return STOPPED;
	if (k->reason != NO_FAILURE) return STOPPED;
	if (k->finished) return HANDED_OFF;
	if (!a || !io || !io->clock || !io->evidence || !io->inspect || !io->observe ||
	    !io->claim || !io->heartbeat) return stop(k, BAD_INPUT);
	if (!clock_read(k, io, &now)) return stop(k, TIME_FAILURE);
	if (!k->bound) {
		struct evidence e = {0};
		if (!io->evidence(io->context, &e) || !collect(k, a, &e))
			return stop(k, WRONG_IMAGE);
	}
	if (!io->observe(io->context, &o)) return stop(k, OBSERVATION_ERROR);
	if (!same_uuid(k->boot, o.boot)) return stop(k, WRONG_BOOT);
	if (!o.lease_valid || o.generation != k->generation) return stop(k, LEASE_LOST);
	if (!io->inspect(io->context, &d) || !device_ok(k, &d)) return stop(k, WRONG_WATCHDOG);
	k->hw_generation = d.generation;
	if (!clock_read(k, io, &now) || o.sampled_at > now ||
	    now - o.sampled_at > WATCH_SAMPLE_MAX_AGE ||
	    (k->sampled && o.sampled_at <= k->last_sample))
		return stop(k, TIME_FAILURE);
	k->sampled = true;
	k->last_sample = o.sampled_at;
	if (o.intent != RUNNING || k->request_cookie || o.progress != NO_STOP ||
	    o.pid1_confirmed || o.request_cookie)
		return shutdown_step(k, &o, io, now);

	if (k->watch.phase != OWNED && now >= WATCH_READY_LIMIT)
		return stop(k, STARTUP_EXPIRED);
	if (!o.counters_valid || o.gl2_errors || o.soft_lockups || o.rcu_stalls || o.oops ||
	    (o.root != ROOT_PENDING && o.root != ROOT_UNLOCKED) ||
	    (o.root == ROOT_UNLOCKED && (!same_uuid(o.luks, k->luks) || !o.healthy_storage)) ||
	    o.compositor == FAILED_PROBE || (unsigned int)o.compositor > FAILED_PROBE ||
	    (unsigned int)o.seat > LOCKED)
		return stop(k, UNSAFE_STATE);
	bool healthy = o.root == ROOT_UNLOCKED && o.services_ready && o.local_session &&
		       (o.seat == DESKTOP || o.seat == LOCKED) && o.compositor == RESPONSIVE;
	if (k->watch.phase == PENDING) {
		if (!healthy) {
			k->ready_count = 0;
			return WAITING;
		}
		if (!k->ready_count || o.sampled_at - k->ready_since > KEEP_START_WINDOW + 5u) {
			k->ready_since = o.sampled_at;
			k->ready_count = 0;
		}
		k->ready_count++;
		if (k->ready_count < 3 || o.sampled_at - k->ready_since < KEEP_START_WINDOW)
			return WAITING;
	} else if (!healthy) {
		/* One transient session-bus timeout earns no heartbeat. Loss of
		 * storage or identity, explicit failure, or two timeouts latch.
		 */
		if (k->watch.phase == OWNED && !k->missed && o.root == ROOT_UNLOCKED &&
		    o.local_session && o.services_ready && o.seat != NO_SEAT &&
		    o.compositor == TIMEOUT && now - k->watch.last < WATCH_MAX_GAP) {
			k->missed = true;
			return MISSED;
		}
		return stop(k, LOST_RESPONSE);
	}
	k->missed = false;
	enum watch_action action = watch_step(&k->watch, now, o.sampled_at, READY, k->token != 0);
	if (action == REQUEST_OWNERSHIP) {
		if (now >= WATCH_READY_LIMIT - WATCH_SAMPLE_MAX_AGE)
			return stop(k, STARTUP_EXPIRED);
		if (!io->claim(io->context, &k->token) || !k->token ||
		    !io->inspect(io->context, &d) || !device_ok(k, &d))
			return stop(k, WRONG_WATCHDOG);
		uint64_t after;
		if (!clock_read(k, io, &after) || after >= WATCH_READY_LIMIT ||
		    after - now > WATCH_SAMPLE_MAX_AGE)
			return stop(k, TIME_FAILURE);
		return CLAIMED;
	}
	if (action != HEARTBEAT) return stop(k, TIME_FAILURE);
	return feed(k, io, now, FED);
}
