/* SPDX-License-Identifier: Apache-2.0 */

/*
 * A C program drives the Cluster client of libkaryos (karyos#698) against
 * the test kit's harness cluster of real Cluster nodes on the custom Raft
 * core (karyos_test_hooks.h), carrying every request and answer itself: it
 * submits a request and reads its reply; stops the leader, whose cluster
 * elects another, and retries the request whose answer it lost, answered
 * from the reply the replicas kept; then promotes the standby by a fenced
 * promotion, follows the new generation, registers again after the expiry
 * the promoted cluster answers, and reads a reply there. It prints one line
 * per step and exits 0 when every check holds. Built and run by
 * scripts/check-cluster-c.sh (make cluster-c-check) against a libkaryos
 * built with the karyos-ffi feature `test-hooks`.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "karyos.h"
#include "karyos_test_hooks.h"

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "cluster_client.c:%d: %s\n", __LINE__,            \
                #condition);                                                 \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define MAX_EVENTS 16

struct events {
    uint32_t count;
    karyos_cluster_event event[MAX_EVENTS];
};

static void keep(void *context, const karyos_cluster_event *event) {
    struct events *events = context;
    if (events->count < MAX_EVENTS) {
        events->event[events->count++] = *event;
    }
}

/* Polls every queued event into `events`. */
static int32_t poll_all(uint64_t client, struct events *events) {
    uint32_t delivered = 0;
    events->count = 0;
    int32_t status = karyos_cluster_client_poll(client, keep, events,
        MAX_EVENTS, &delivered);
    return status == KARYOS_OK && delivered == events->count ? KARYOS_OK
                                                             : status;
}

/* What the harness answered a send: the stamp, the reply and its bytes. */
struct answer {
    karyos_cluster_stamp from;
    uint32_t reply;
    uint64_t value;
    uint8_t bytes[64];
    size_t length;
};

static int32_t deliver(uint64_t harness, const karyos_cluster_send *send,
    const char *command, struct answer *answer) {
    karyos_cluster_stamp_init(&answer->from);
    return karyos_test_cluster_deliver(harness, send,
        (const uint8_t *)command, strlen(command), &answer->from,
        &answer->reply, &answer->value, answer->bytes, sizeof answer->bytes,
        &answer->length);
}

static int32_t feed(uint64_t client, const karyos_cluster_send *send,
    const struct answer *answer) {
    return karyos_cluster_client_replied(client, send->epoch, send->sequence,
        send->attempt, &answer->from, answer->reply, answer->value);
}

/* The leader an announcement names, and its stamp. */
struct announced {
    uint32_t has_leader;
    uint64_t leader;
    karyos_cluster_stamp from;
};

static int32_t register_with(uint64_t harness, uint64_t client) {
    uint64_t epoch = 0;
    karyos_cluster_bounds advertised;
    karyos_cluster_stamp from;
    karyos_cluster_bounds_init(&advertised);
    karyos_cluster_stamp_init(&from);
    int32_t status =
        karyos_test_cluster_register(harness, 9, &epoch, &advertised, &from);
    if (status != KARYOS_OK) {
        return status;
    }
    return karyos_cluster_client_registered(client, epoch, &advertised, &from);
}

int main(void) {
    uint32_t major = 0, minor = 0, patch = 0;
    CHECK(karyos_abi_version(&major, &minor, &patch) == KARYOS_OK);
    CHECK(major == KARYOS_ABI_VERSION_MAJOR && minor == KARYOS_ABI_VERSION_MINOR);
    CHECK(patch >= KARYOS_ABI_VERSION_PATCH);

    uint8_t primary[32], standby[32];
    memset(primary, 0x11, sizeof primary);
    memset(standby, 0x22, sizeof standby);
    karyos_cluster_bounds bounds;
    CHECK(karyos_cluster_bounds_init(&bounds) == KARYOS_OK);
    bounds.sessions = 4;
    bounds.window = 4;
    bounds.response_bytes = 64;
    uint64_t harness = 0;
    CHECK(karyos_test_cluster_open(&bounds, primary, standby, &harness)
        == KARYOS_OK);
    struct announced now;
    karyos_cluster_stamp_init(&now.from);
    CHECK(karyos_test_cluster_leader(harness, &now.has_leader, &now.leader,
              &now.from) == KARYOS_OK);
    CHECK(now.has_leader == 1);
    uint64_t first_leader = now.leader;
    printf("primary elected server %llu\n", (unsigned long long)first_leader);

    karyos_cluster_client_options options;
    CHECK(karyos_cluster_client_options_init(&options) == KARYOS_OK);
    CHECK(options.size == sizeof options);
    options.client_id = 9;
    options.has_leader = 1;
    options.leader = first_leader;
    memcpy(options.primary, primary, sizeof primary);
    options.has_standby = 1;
    memcpy(options.standby, standby, sizeof standby);
    uint64_t client = 0;
    CHECK(karyos_cluster_client_open(&options, &client) == KARYOS_OK);
    CHECK(register_with(harness, client) == KARYOS_OK);
    karyos_cluster_bounds held;
    CHECK(karyos_cluster_bounds_init(&held) == KARYOS_OK);
    CHECK(karyos_cluster_client_bounds(client, &held) == KARYOS_OK);
    CHECK(held.window == 4 && held.response_bytes == 64);
    struct events events;
    CHECK(poll_all(client, &events) == KARYOS_OK);

    /* Submit a request and read its reply. */
    karyos_cluster_send send;
    karyos_detail detail = {sizeof detail, 0, 0, 0};
    send.size = sizeof send;
    CHECK(karyos_cluster_client_submit(client, &send, &detail) == KARYOS_OK);
    CHECK(send.to == first_leader && send.client == 9 && send.sequence == 0);
    struct answer answer;
    CHECK(deliver(harness, &send, "hello", &answer) == KARYOS_OK);
    CHECK(answer.reply == KARYOS_CLUSTER_REPLY_APPLIED);
    CHECK(feed(client, &send, &answer) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 1);
    CHECK(events.event[0].kind == KARYOS_CLUSTER_EVENT_COMPLETED);
    CHECK(events.event[0].status == KARYOS_OK);
    CHECK(answer.length == 5 && memcmp(answer.bytes, "hello", 5) == 0);
    printf("reply: %.*s\n", (int)answer.length, (const char *)answer.bytes);

    /* The leader applies a request whose answer is lost, then stops; the
     * cores elect another. The request is unknown, and only this program's
     * retry sends it again: the new leader answers from the replicated log. */
    CHECK(karyos_cluster_client_submit(client, &send, &detail) == KARYOS_OK);
    CHECK(deliver(harness, &send, "again", &answer) == KARYOS_OK);
    CHECK(answer.reply == KARYOS_CLUSTER_REPLY_APPLIED);
    CHECK(karyos_test_cluster_stop(harness, first_leader, &now.has_leader,
              &now.leader, &now.from) == KARYOS_OK);
    CHECK(now.has_leader == 1 && now.leader != first_leader);
    CHECK(karyos_cluster_client_leader_changed(client, 1, now.leader,
              &now.from) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 2);
    CHECK(events.event[0].kind == KARYOS_CLUSTER_EVENT_UNKNOWN);
    CHECK(events.event[0].status == KARYOS_E_OUTCOME_UNKNOWN);
    CHECK(events.event[1].kind == KARYOS_CLUSTER_EVENT_LEADER_CHANGED);
    CHECK(events.event[1].to == now.leader);
    uint64_t unknown = events.event[0].sequence;
    CHECK(poll_all(client, &events) == KARYOS_OK && events.count == 0);
    CHECK(karyos_cluster_client_retry(client, unknown, &send, &detail)
        == KARYOS_OK);
    CHECK(send.to == now.leader && send.attempt == 1);
    CHECK(deliver(harness, &send, "again", &answer) == KARYOS_OK);
    /* Retained when the new leader had applied the old leader's entry,
     * applied when that entry applies on it only now: either way once. */
    CHECK(answer.reply == KARYOS_CLUSTER_REPLY_RETAINED
        || answer.reply == KARYOS_CLUSTER_REPLY_APPLIED);
    CHECK(answer.length == 5 && memcmp(answer.bytes, "again", 5) == 0);
    CHECK(feed(client, &send, &answer) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 1);
    CHECK(events.event[0].kind == KARYOS_CLUSTER_EVENT_COMPLETED);
    printf("leader %llu stopped, server %llu elected: request %llu unknown, "
           "retried, reply %.*s\n",
        (unsigned long long)first_leader, (unsigned long long)now.leader,
        (unsigned long long)unknown, (int)answer.length,
        (const char *)answer.bytes);

    /* The standby's fenced promotion raises the generation; the client
     * follows it, the promoted cluster answers the first request with an
     * expiry, and after a new registration it applies the next. */
    CHECK(karyos_test_cluster_promote(harness, &now.has_leader, &now.leader,
              &now.from) == KARYOS_OK);
    CHECK(now.has_leader == 1 && now.from.generation == 2);
    CHECK(karyos_cluster_client_leader_changed(client, 1, now.leader,
              &now.from) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 2);
    CHECK(events.event[0].kind == KARYOS_CLUSTER_EVENT_GENERATION_CHANGED);
    CHECK(events.event[0].generation == 2 && events.event[0].value == 1);
    CHECK(events.event[1].kind == KARYOS_CLUSTER_EVENT_LEADER_CHANGED);
    uint64_t generation = 0;
    CHECK(karyos_cluster_client_generation(client, &generation) == KARYOS_OK);
    CHECK(generation == 2);
    CHECK(karyos_cluster_client_submit(client, &send, &detail) == KARYOS_OK);
    CHECK(send.to == now.leader);
    CHECK(memcmp(send.cluster, standby, sizeof standby) == 0);
    CHECK(deliver(harness, &send, "third", &answer) == KARYOS_OK);
    CHECK(answer.reply == KARYOS_CLUSTER_REPLY_SESSION_EXPIRED);
    CHECK(feed(client, &send, &answer) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 2);
    CHECK(events.event[1].kind == KARYOS_CLUSTER_EVENT_EXPIRED);
    CHECK(register_with(harness, client) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(karyos_cluster_client_submit(client, &send, &detail) == KARYOS_OK);
    CHECK(deliver(harness, &send, "fourth", &answer) == KARYOS_OK);
    CHECK(answer.reply == KARYOS_CLUSTER_REPLY_APPLIED);
    CHECK(feed(client, &send, &answer) == KARYOS_OK);
    CHECK(poll_all(client, &events) == KARYOS_OK);
    CHECK(events.count == 1 && events.event[0].status == KARYOS_OK);
    printf("generation %llu: leader %llu, reply %.*s\n",
        (unsigned long long)generation, (unsigned long long)now.leader,
        (int)answer.length, (const char *)answer.bytes);

    CHECK(karyos_cluster_client_close(client) == KARYOS_OK);
    CHECK(karyos_cluster_client_close(client) == KARYOS_E_CLOSED);
    CHECK(karyos_test_cluster_close(harness) == KARYOS_OK);
    printf("cluster client: ok\n");
    return 0;
}
