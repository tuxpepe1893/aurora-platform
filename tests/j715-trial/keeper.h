// SPDX-License-Identifier: GPL-2.0-only
/* Host-only model. No system, firmware, key, watchdog or filesystem adapter. */
#ifndef J715_KEEPER_H
#define J715_KEEPER_H
#ifndef J715_MEMORY_SIMULATOR
#error "This incomplete integration is restricted to the in-memory simulator"
#endif

#include <stdbool.h>
#include <stdint.h>
#include "watchdog-policy.h"

#define KEEP_RELEASE_LEN 129
#define KEEP_START_WINDOW 10u
#define KEEP_SHUTDOWN_LIMIT 60u
#define KEEP_TRIAL_PATH "m1n1/j715-try.bin"
#define KEEP_SPENT "spent\n" KEEP_TRIAL_PATH "\n"

struct uuid_bytes { uint8_t b[16]; };
struct digest { uint8_t b[32]; };
struct artifact { struct digest digest; uint64_t size; };

/* The first five pins correspond exactly to the five measured handoffs.
 * The Stage 1 measurement covers the loaded body, not the entire signed file.
 */
enum artifact_id {
	STAGE2_BODY, PAYLOADS, BOARD_DTB, UBOOT, TRIAL_UKI,
	MEASUREMENTS,
	TRIAL_STAGE2 = MEASUREMENTS, CONFIGURED_STAGE2, PRIOR_UKI, VMLINUZ,
	KERNEL_CONFIG, DTB_ABI, INITRD, MODULES, PAYLOAD_TREE, CMDLINE, RPM_INVENTORY,
	ARTIFACT_COUNT
};
struct approval {
	struct artifact pin[ARTIFACT_COUNT];
	struct uuid_bytes esp, luks;
	char prior[KEEP_RELEASE_LEN], candidate[KEEP_RELEASE_LEN];
	uint8_t release_fingerprint[20], owner_key_id[8];
	uint32_t security_version, security_floor, dt_generation;
	struct digest module_certificate;
	uint32_t module_count, tree_count;
};
enum verdict { UNAVAILABLE, INVALID, VERIFIED };
enum trust_check {
	APPROVED_RELEASE, RPM_SIGNATURES, SIGNED_TRIAL_STAGE2, SIGNED_PAYLOADS,
	SIGNED_PRIOR_STAGE2, SIGNED_TRIAL_UKI, SIGNED_PRIOR_UKI, MODULE_SIGNATURES,
	DB_REVOCATION_CHECKED, CURRENT_POLICY, TRUST_COUNT
};
struct measurement {
	unsigned int component;
	enum verdict verdict;
	bool enforced;
	struct digest digest;
	uint8_t key_id[8];
	uint32_t security_version;
};

/* Typed outputs of independent verifiers and the measured-boot parser.
 * Do not accept a manifest's own assertion of approval as a trust result.
 */
enum inventory_kind { NO_INVENTORY, BASELINE_FIXTURE, TRIAL_INSPECTION };
struct evidence {
	enum inventory_kind inventory;
	bool self_authorized;
	struct digest module_certificate;
	uint32_t module_count, tree_count, modules_verified;
	struct artifact read_back[ARTIFACT_COUNT];
	struct measurement measurement[MEASUREMENTS];
	unsigned int measurement_count;
	enum verdict trust[TRUST_COUNT];
	struct uuid_bytes boot, esp;
	char board[32], chosen[128], marker[128];
	unsigned int marker_size;
	char release[KEEP_RELEASE_LEN], predecessor[KEEP_RELEASE_LEN];
	uint8_t release_fingerprint[20];
	uint32_t dt_generation, open_timeout, timeout_occurrences;
	bool secure_chain, secure_boot, lockdown, full_gl2, no_competing_opener;
	bool transaction_locked, atomic_snapshot, non_lab_cmdline;
	uint64_t generation;
};

enum root_state { ROOT_PENDING, ROOT_UNLOCKED, ROOT_FAILURE };
enum seat_state { NO_SEAT, DESKTOP, LOCKED };
enum response { UNKNOWN, RESPONSIVE, TIMEOUT, FAILED_PROBE };
enum transition { RUNNING, ORDERLY_RESTART, ORDERLY_POWEROFF };
enum shutdown_stage { NO_STOP, REQUESTED_STOP, SERVICES_STOPPING, SYNCED, FINAL_HANDOFF };
struct observation {
	struct uuid_bytes boot, luks;
	uint64_t generation, sampled_at;
	enum root_state root;
	enum seat_state seat;
	enum response compositor;
	bool lease_valid, services_ready, local_session, healthy_storage;
	bool counters_valid;
	uint64_t gl2_errors, soft_lockups, rcu_stalls, oops;
	enum transition intent;
	enum shutdown_stage progress;
	bool pid1_confirmed;
	uint64_t request_cookie;
};
/* The descriptor can be 30 s while a WD2 inherited from firmware is
 * programmed for 150 s. Require an independent counter readback and proof
 * of first-owner history across both device aliases, including the initrd.
 * An earlier owner cannot be ruled out from current exclusivity alone.
 */
enum timer_phase { TIMER_UNKNOWN, OPEN_WINDOW_INTACT, EXCLUSIVE_CLAIM_VERIFIED };
struct device_snapshot {
	uint64_t generation, owner;
	uint32_t timeout, counter_hz, wd2_bark_ticks;
	enum timer_phase timer;
	bool adopted, apple_route, exclusive, opened_before, running;
};

/* Every simulation supplies these callbacks. Evidence collection is separated
 * from device ownership. Inspect never opens, feeds, disables, or closes.
 */
struct interface {
	void *context;
	bool (*clock)(void *, uint64_t *);
	bool (*evidence)(void *, struct evidence *);
	bool (*observe)(void *, struct observation *);
	bool (*inspect)(void *, struct device_snapshot *);
	bool (*claim)(void *, uint64_t *);
	bool (*heartbeat)(void *, uint64_t);
};
enum decision { WAITING, CLAIMED, FED, MISSED, DRAINING, HANDED_OFF, STOPPED };
enum stop_reason {
	NO_FAILURE, BAD_INPUT, TIME_FAILURE, WRONG_IMAGE, WRONG_BOOT, LEASE_LOST,
	WRONG_WATCHDOG, STARTUP_EXPIRED, OBSERVATION_ERROR, UNSAFE_STATE,
	HEARTBEAT_FAILED, LOST_RESPONSE, BAD_SHUTDOWN
};

struct keeper {
	struct watch watch;
	struct uuid_bytes boot, luks;
	uint64_t generation, hw_generation, token, last_sample, last_clock;
	uint64_t ready_since, ready_count, shutdown_started, request_cookie;
	enum transition intent;
	enum shutdown_stage progress;
	enum stop_reason reason;
	bool bound, sampled, missed, finished;
};

/* Each simulation starts with one zeroed keeper per boot.
 * Latches are terminal. No close, disarm, reboot or restart operation exists.
 */
enum decision keeper_step(struct keeper *, const struct approval *, const struct interface *);
#endif
