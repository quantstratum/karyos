/* SPDX-License-Identifier: Apache-2.0 */

/*
 * The conformance test kit's fault hook and harness cluster. They exist only in a libkaryos built
 * with the karyos-ffi feature `test-hooks`, which no release enables: a
 * product library has none of these symbols (make test-hooks-absent-check),
 * and karyos.h never declares them. A binding's conformance runner declares
 * the suite's feature `fault-hook` absent unless its library exports them.
 * The harness cluster is a cluster in the process for a Cluster client
 * (karyos_cluster_client_*) to run against, with no transport (karyos#698).
 */

#ifndef KARYOS_TEST_HOOKS_H
#define KARYOS_TEST_HOOKS_H

#include <stddef.h>
#include <stdint.h>

#include "karyos.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Makes `driver`'s next duty cycle panic inside libkaryos while it holds
 * the driver: its caller's next karyos_driver_do_work, which returns
 * KARYOS_E_INTERNAL, or, for a driver on its own thread, that thread's
 * next cycle, which this call waits for (up to 10 s, then
 * KARYOS_E_TIMEOUT, disarmed). Either way the driver and every client it
 * connected then answer KARYOS_E_INTERNAL until closed. Each driver's
 * fault is its own: arming another never cancels it, and arming one twice
 * is one fault. Returns KARYOS_OK, the handle's error for one that names
 * no open driver, or KARYOS_E_RESOURCES_UNAVAILABLE while 16 other
 * drivers are armed.
 */
int32_t karyos_test_panic_next_duty_cycle(uint64_t driver);

/*
 * The harness cluster: real Cluster nodes in the process, with the caller
 * carrying a client's requests and answers. A primary of three nodes
 * (servers 1 to 3) on the custom Raft core, of the 32-byte identity
 * `primary`, and its standby of three (servers 4 to 6) of `standby`, each
 * node's log on disk under the system's temporary directory (removed at
 * the close), their sessions held to `bounds`. Their service echoes each
 * command as its reply. The harness carries the nodes' own messages; it is
 * run until each cluster has a leader. At most 4 are open at once.
 */
int32_t karyos_test_cluster_open(const karyos_cluster_bounds *bounds,
    const uint8_t *primary, const uint8_t *standby, uint64_t *cluster);

int32_t karyos_test_cluster_close(uint64_t cluster);

/*
 * Registers `client_id` (a client's identity: 7 to UINT32_MAX) with the
 * serving cluster's leader and writes what a Cluster client is fed by
 * karyos_cluster_client_registered: the session's epoch, its bounds and the
 * leader's stamp.
 */
int32_t karyos_test_cluster_register(uint64_t cluster, uint64_t client_id,
    uint64_t *epoch, karyos_cluster_bounds *bounds, karyos_cluster_stamp *from);

/*
 * Puts `send` with its command to its server, runs the nodes until that
 * server answers it, and writes what a Cluster client is fed by
 * karyos_cluster_client_replied: the serving cluster's stamp, the
 * KARYOS_CLUSTER_REPLY_* answer and value, and the reply's bytes, at most
 * `capacity` into `buffer` and their full length through `written`. A
 * follower forwards to its leader; KARYOS_E_TIMEOUT when no answer comes (a
 * stopped server); KARYOS_E_FOREIGN_CLUSTER for a request of another
 * identity than its server's cluster, refused unjournalled.
 */
int32_t karyos_test_cluster_deliver(uint64_t cluster,
    const karyos_cluster_send *send, const uint8_t *command, size_t length,
    karyos_cluster_stamp *from, uint32_t *reply, uint64_t *value,
    uint8_t *buffer, size_t capacity, size_t *written);

/*
 * The serving cluster's leader as its cores elected it, announced: what a
 * Cluster client is fed by karyos_cluster_client_leader_changed.
 */
int32_t karyos_test_cluster_leader(uint64_t cluster, uint32_t *has_leader,
    uint64_t *leader, karyos_cluster_stamp *from);

/*
 * Stops `server` as a crash does and runs the nodes until its cluster has a
 * leader again, another when the stopped one led: that leader's
 * announcement. KARYOS_E_TIMEOUT when none is elected.
 */
int32_t karyos_test_cluster_stop(uint64_t cluster, uint64_t server,
    uint32_t *has_leader, uint64_t *leader, karyos_cluster_stamp *from);

/*
 * The manual fenced promotion of the standby: every primary member is
 * stopped and each stop confirmed, the standby's promotion raises the
 * generation, and the standby's cluster serves: its leader's announcement
 * under the standby's identity at the new generation. The standby's log
 * copy is not run: a client registers again with it.
 */
int32_t karyos_test_cluster_promote(uint64_t cluster, uint32_t *has_leader,
    uint64_t *leader, karyos_cluster_stamp *from);

#ifdef __cplusplus
}
#endif

#endif /* KARYOS_TEST_HOOKS_H */
