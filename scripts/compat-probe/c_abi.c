/* SPDX-License-Identifier: Apache-2.0 */

/*
 * The compatibility gate's C ABI client (scripts/compat-test.sh, karyos#732):
 * compiled against one tree's karyos.h and linked against the other tree's
 * libkaryos, so a binding of one release meets the library of another. It
 * does what karyos.h tells a caller to do first: karyos_abi_version, and
 * the header's rule (before 1.0, exactly the header's 0.y with at least
 * its patch). A library it accepts then runs a driver through the calls
 * both releases share, with this header's struct sizes. A header of 0.1.9
 * or later also adds a subscription with its own
 * karyos_subscription_options (40 bytes in 0.1.9, 48 since 0.1.10 and its
 * `lanes`, karyos#1433) and reads a message of lane 0 through it: what a
 * struct of an older size asks of a later library. That stream has one
 * lane, so the step cannot tell lane 0 from every lane. A second step
 * can: a karyos:udp channel of four lanes on the same driver, a
 * subscription added with the same options, and messages offered on lane
 * 1 and on lane 0, lane 1 first. The subscription must read lane 0's and
 * none of lane 1's: a library that took an older struct for "every lane"
 * would deliver lane 1's. A third step provokes an overrun (karyos#1455):
 * an optional subscription under KARYOS_REJOIN_AT_HEAD that is not polled
 * while its publisher writes more than four terms. A header that declares
 * karyos_subscription_poll_with polls with it and must read the overrun's
 * report, with lane 0, before any message; an older header polls with
 * karyos_subscription_poll, which must answer KARYOS_OK and deliver
 * nothing: its caller is told nothing of the loss, as before. It prints
 * one line, `c_abi <outcome> library <x.y.z> header <x.y.z>`, with what
 * the subscriptions read after it, and exits 0; any call that fails
 * prints `c_abi misbehave ...`.
 */

/* nanosleep, under -std=c11. */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "karyos.h"

#ifdef KARYOS_POLL_REPORT_SIZE
/*
 * A weak reference, for this probe alone. It is also linked to a library
 * older than the header it is compiled with, to see that header's version
 * rule refuse the library (karyos_abi_version, before any other call),
 * and such a library has no karyos_subscription_poll_with. A client that
 * references the function as the header declares it does not link to
 * that library at all; that is so too of a 0.1.10 library built before
 * karyos#1455, which the version rule would accept and which is no
 * release.
 */
#pragma weak karyos_subscription_poll_with
#endif

/*
 * Whether this header declares what the subscription step calls. Observed
 * with the header of 0.1.9 (0.1.0-alpha.5 to 0.1.0-alpha.8); an older
 * header runs the driver alone, as before.
 */
#define PROBE_SUBSCRIBES \
    (KARYOS_ABI_VERSION_MAJOR > 0 || KARYOS_ABI_VERSION_MINOR > 1 || \
     KARYOS_ABI_VERSION_PATCH >= 9)

static int accepts(uint32_t major, uint32_t minor, uint32_t patch) {
    if (KARYOS_ABI_VERSION_MAJOR == 0) {
        return major == 0 && minor == KARYOS_ABI_VERSION_MINOR &&
               patch >= KARYOS_ABI_VERSION_PATCH;
    }
    return major == KARYOS_ABI_VERSION_MAJOR &&
           (minor > KARYOS_ABI_VERSION_MINOR ||
            (minor == KARYOS_ABI_VERSION_MINOR && patch >= KARYOS_ABI_VERSION_PATCH));
}

#if PROBE_SUBSCRIBES

#define PROBE_STREAM 7320
/* The stream of the overrun step (overruns), with the default terms. */
#define PROBE_OVERRUN_STREAM 7322
/* Each wait: up to 5000 pauses of a millisecond. */
#define PROBE_TRIES 5000

struct seen {
    uint32_t messages;
    uint32_t lane;
    size_t length;
    uint8_t first;
};

static void on_message(void *context, const uint8_t *data, size_t length,
                       const struct karyos_message_info *info) {
    struct seen *seen = context;
    seen->messages += 1;
    seen->lane = info->lane;
    seen->length = length;
    seen->first = length > 0 ? data[0] : 0;
}

static void pause_a_millisecond(void) {
    struct timespec pause = {0, 1000000};
    (void)nanosleep(&pause, NULL);
}

/*
 * A stream on the driver, a client, a publication, and a subscription
 * added with this header's options as karyos_subscription_options_init
 * leaves them; one message offered on lane 0 and read. Writes what it read
 * to said and returns 0, or writes the step that failed and returns 1.
 * It starts the driver, which karyos_driver_close stops.
 */
static int subscribes(uint64_t driver, char *said, size_t room) {
    static const uint8_t payload[] = {'l', 'a', 'n', 'e', ' ', '0'};
    karyos_detail detail;
    memset(&detail, 0, sizeof detail);
    detail.size = (uint32_t)sizeof detail;
    karyos_stream_options stream;
    memset(&stream, 0xA5, sizeof stream);
    karyos_subscription_options options;
    memset(&options, 0xA5, sizeof options);
    uint64_t client = KARYOS_NULL_HANDLE;
    uint64_t publication = KARYOS_NULL_HANDLE;
    uint64_t subscription = KARYOS_NULL_HANDLE;
    struct seen seen;
    memset(&seen, 0, sizeof seen);
    const char *step = "karyos_stream_options_init";
    int32_t status = karyos_stream_options_init(&stream);
    if (status == KARYOS_OK) {
        stream.stream_id = PROBE_STREAM;
        step = "karyos_driver_add_stream";
        status = karyos_driver_add_stream(driver, &stream, &detail);
    }
    if (status == KARYOS_OK) {
        /* The overrun step's stream, added before the driver has a thread. */
        stream.stream_id = PROBE_OVERRUN_STREAM;
        step = "karyos_driver_add_stream (overrun)";
        status = karyos_driver_add_stream(driver, &stream, &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_driver_start";
        status = karyos_driver_start(driver, KARYOS_IDLE_YIELD_THEN_SLEEP, 0);
    }
    if (status == KARYOS_OK) {
        step = "karyos_driver_connect";
        status = karyos_driver_connect(driver, &client, &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_client_add_publication";
        status = karyos_client_add_publication(client, "karyos:ipc", PROBE_STREAM, &publication,
                                               &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_subscription_options_init";
        status = karyos_subscription_options_init(&options);
    }
    if (status == KARYOS_OK) {
        step = "karyos_client_add_subscription_with";
        status = karyos_client_add_subscription_with(client, "karyos:ipc", PROBE_STREAM, &options,
                                                     &subscription, &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_publication_offer";
        for (int tries = 0; tries < PROBE_TRIES; tries++) {
            status = karyos_publication_offer(publication, 0, payload, sizeof payload, NULL);
            if (status != KARYOS_E_BACK_PRESSURED && status != KARYOS_E_NOT_CONNECTED) {
                break;
            }
            pause_a_millisecond();
        }
    }
    for (int tries = 0; status == KARYOS_OK && seen.messages == 0 && tries < PROBE_TRIES;
         tries++) {
        uint32_t served = 0;
        uint32_t delivered = 0;
        step = "karyos_client_poll";
        status = karyos_client_poll(client, &served);
        if (status == KARYOS_OK) {
            step = "karyos_subscription_poll";
            status = karyos_subscription_poll(subscription, on_message, &seen, 1, &delivered);
        }
        if (status == KARYOS_OK && seen.messages == 0) {
            pause_a_millisecond();
        }
    }
    /* Whatever was opened is closed, and the first failure is the one said. */
    const uint64_t opened[] = {subscription, publication, client};
    const char *const closes[] = {"karyos_subscription_close", "karyos_publication_close",
                                  "karyos_client_close"};
    for (size_t index = 0; index < sizeof opened / sizeof opened[0]; index++) {
        if (opened[index] == KARYOS_NULL_HANDLE) {
            continue;
        }
        int32_t closed = index == 0   ? karyos_subscription_close(opened[index])
                         : index == 1 ? karyos_publication_close(opened[index])
                                      : karyos_client_close(opened[index]);
        if (status == KARYOS_OK && closed != KARYOS_OK) {
            step = closes[index];
            status = closed;
        }
    }
    if (status != KARYOS_OK) {
        snprintf(said, room, "%s status %d (%s)", step, status, karyos_status_message(status));
        return 1;
    }
    if (seen.messages != 1 || seen.lane != 0 || seen.length != sizeof payload ||
        seen.first != payload[0]) {
        snprintf(said, room, "subscription options %u bytes read %u messages, lane %u, %zu bytes",
                 (unsigned)sizeof options, seen.messages, seen.lane, seen.length);
        return 1;
    }
    snprintf(said, room, " subscription options %u bytes read lane %u", (unsigned)sizeof options,
             seen.lane);
    return 0;
}

#define PROBE_LANES_STREAM 7321
/* Loopback, on a port the gate's frame step does not use (40501 to 40504). */
#define PROBE_LANES_URI "karyos:udp?endpoint=127.0.0.1:40520|lanes=4"
/* Rounds of offers on both lanes after the first message of lane 0 came. */
#define PROBE_ROUNDS_AFTER 200

struct lanes_seen {
    uint32_t zero;
    uint32_t other;
};

static void on_lane(void *context, const uint8_t *data, size_t length,
                    const struct karyos_message_info *info) {
    struct lanes_seen *seen = context;
    if (info->lane == 0 && length == 1 && data[0] == '0') {
        seen->zero += 1;
    } else {
        seen->other += 1;
    }
}

/*
 * One offer of the byte mark on lane. Returns 1 when it was accepted, 0
 * when the publication had no room or no subscriber yet (status is then
 * KARYOS_OK), and -1 with the answer in status otherwise.
 */
static int offered(uint64_t publication, uint32_t lane, uint8_t mark, int32_t *status) {
    *status = karyos_publication_offer(publication, lane, &mark, 1, NULL);
    if (*status == KARYOS_OK) {
        return 1;
    }
    if (*status == KARYOS_E_BACK_PRESSURED || *status == KARYOS_E_NOT_CONNECTED ||
        *status == KARYOS_E_ADMIN_ACTION) {
        *status = KARYOS_OK;
        return 0;
    }
    return -1;
}

/*
 * The negative control of the lanes: a karyos:udp publication of four
 * lanes, and a subscription of its channel added with this header's
 * options as karyos_subscription_options_init leaves them. Each round
 * offers a message on lane 1, then one on lane 0, and polls. Once lane
 * 0's first message has come the image is attached, and the rounds go on
 * PROBE_ROUNDS_AFTER times more, each counted only if it began after that
 * message: every message read must be lane 0's, at least two of them,
 * with messages of lane 1 accepted in those rounds, and all of those
 * rounds must have run (the tries running out first is a failure). Writes
 * what it read to said and returns 0, or writes what failed and returns
 * 1. The driver is started (subscribes) and has its network on.
 */
static int reads_lane_0_alone(uint64_t driver, char *said, size_t room) {
    karyos_detail detail;
    memset(&detail, 0, sizeof detail);
    detail.size = (uint32_t)sizeof detail;
    karyos_subscription_options options;
    memset(&options, 0xA5, sizeof options);
    uint64_t client = KARYOS_NULL_HANDLE;
    uint64_t publication = KARYOS_NULL_HANDLE;
    uint64_t subscription = KARYOS_NULL_HANDLE;
    struct lanes_seen seen;
    memset(&seen, 0, sizeof seen);
    uint32_t of_lane_1 = 0;
    const char *step = "karyos_driver_connect";
    int32_t status = karyos_driver_connect(driver, &client, &detail);
    if (status == KARYOS_OK) {
        step = "karyos_subscription_options_init";
        status = karyos_subscription_options_init(&options);
    }
    if (status == KARYOS_OK) {
        step = "karyos_client_add_subscription_with (lanes)";
        status = karyos_client_add_subscription_with(client, PROBE_LANES_URI, PROBE_LANES_STREAM,
                                                     &options, &subscription, &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_client_add_publication (lanes)";
        status = karyos_client_add_publication(client, PROBE_LANES_URI, PROBE_LANES_STREAM,
                                               &publication, &detail);
    }
    int after = 0;
    for (int tries = 0; status == KARYOS_OK && tries < PROBE_TRIES && after < PROBE_ROUNDS_AFTER;
         tries++) {
        uint32_t served = 0;
        uint32_t delivered = 0;
        /* Whether the image was attached before this round's offers. */
        const int attached = seen.zero > 0;
        /* Lane 1 first: a reader of every lane would meet it first. */
        step = "karyos_publication_offer (lanes)";
        int one = offered(publication, 1, '1', &status);
        if (one >= 0) {
            (void)offered(publication, 0, '0', &status);
        }
        if (status == KARYOS_OK) {
            step = "karyos_client_poll (lanes)";
            status = karyos_client_poll(client, &served);
        }
        if (status == KARYOS_OK) {
            step = "karyos_subscription_poll (lanes)";
            status = karyos_subscription_poll(subscription, on_lane, &seen, 8, &delivered);
        }
        if (status == KARYOS_OK) {
            if (attached) {
                after += 1;
                if (one > 0) {
                    of_lane_1 += 1;
                }
            }
            pause_a_millisecond();
        }
    }
    const uint64_t opened[] = {subscription, publication, client};
    const char *const closes[] = {"karyos_subscription_close", "karyos_publication_close",
                                  "karyos_client_close"};
    for (size_t index = 0; index < sizeof opened / sizeof opened[0]; index++) {
        if (opened[index] == KARYOS_NULL_HANDLE) {
            continue;
        }
        int32_t closed = index == 0   ? karyos_subscription_close(opened[index])
                         : index == 1 ? karyos_publication_close(opened[index])
                                      : karyos_client_close(opened[index]);
        if (status == KARYOS_OK && closed != KARYOS_OK) {
            step = closes[index];
            status = closed;
        }
    }
    if (status != KARYOS_OK) {
        snprintf(said, room, " %s status %d (%s)", step, status, karyos_status_message(status));
        return 1;
    }
    if (seen.other != 0 || seen.zero < 2 || of_lane_1 == 0 || after != PROBE_ROUNDS_AFTER) {
        snprintf(said, room,
                 " of 4 lanes: %u messages of lane 0 and %u others read, %u of lane 1 offered "
                 "in the %d rounds of %d after lane 0's first",
                 seen.zero, seen.other, of_lane_1, after, PROBE_ROUNDS_AFTER);
        return 1;
    }
    snprintf(said, room,
             " and lane 0 alone of 4 lanes (%u read; %u of lane 1 offered and none read)",
             seen.zero, of_lane_1);
    return 0;
}

/* More than four of the stream's 64 KiB terms, in messages of 1000 bytes. */
#define PROBE_OVERRUN_OFFERS 300

/*
 * An overrun (karyos#1455): an optional subscription of the overrun
 * step's stream under KARYOS_REJOIN_AT_HEAD, added with this header's
 * options and not polled while its publisher writes PROBE_OVERRUN_OFFERS
 * messages, then polled once. With a header that declares
 * karyos_subscription_poll_with that poll must answer KARYOS_OK, deliver
 * nothing and report the overrun: KARYOS_REPORT_OVERRUN, lane 0, no image,
 * KARYOS_OVERRUN_RESUMED and a range that is not empty. With an older
 * header it is karyos_subscription_poll, which must answer KARYOS_OK and
 * deliver nothing. A message offered afterwards is then read through the
 * same call, which reports nothing more. Writes what it read to said and
 * returns 0, or writes what failed and returns 1. The driver is started
 * and holds the stream (subscribes).
 */
static int overruns(uint64_t driver, char *said, size_t room) {
    static const uint8_t lost[1000] = {'x'};
    static const uint8_t after[] = {'a', 'f', 't', 'e', 'r'};
    karyos_detail detail;
    memset(&detail, 0, sizeof detail);
    detail.size = (uint32_t)sizeof detail;
    karyos_subscription_options options;
    memset(&options, 0xA5, sizeof options);
    uint64_t client = KARYOS_NULL_HANDLE;
    uint64_t publication = KARYOS_NULL_HANDLE;
    uint64_t subscription = KARYOS_NULL_HANDLE;
    struct seen seen;
    memset(&seen, 0, sizeof seen);
    uint32_t written = 0;
    uint32_t at_overrun = UINT32_MAX;
    int reported_again = 0;
#ifdef KARYOS_POLL_REPORT_SIZE
    karyos_poll_report report;
    memset(&report, 0xA5, sizeof report);
    report.size = (uint32_t)sizeof report;
#endif
    const char *step = "karyos_driver_connect";
    int32_t status = karyos_driver_connect(driver, &client, &detail);
    if (status == KARYOS_OK) {
        step = "karyos_subscription_options_init";
        status = karyos_subscription_options_init(&options);
    }
    if (status == KARYOS_OK) {
        options.role = KARYOS_ROLE_OPTIONAL;
        options.rejoin = KARYOS_REJOIN_AT_HEAD;
        step = "karyos_client_add_subscription_with (overrun)";
        status = karyos_client_add_subscription_with(client, "karyos:ipc", PROBE_OVERRUN_STREAM,
                                                     &options, &subscription, &detail);
    }
    if (status == KARYOS_OK) {
        step = "karyos_client_add_publication (overrun)";
        status = karyos_client_add_publication(client, "karyos:ipc", PROBE_OVERRUN_STREAM,
                                               &publication, &detail);
    }
    /* The subscription is not polled: an optional reader holds nobody back. */
    for (int tries = 0;
         status == KARYOS_OK && written < PROBE_OVERRUN_OFFERS && tries < 4 * PROBE_TRIES;
         tries++) {
        step = "karyos_publication_offer (overrun)";
        status = karyos_publication_offer(publication, 0, lost, sizeof lost, NULL);
        if (status == KARYOS_OK) {
            written += 1;
        } else if (status == KARYOS_E_BACK_PRESSURED || status == KARYOS_E_NOT_CONNECTED ||
                   status == KARYOS_E_ADMIN_ACTION) {
            status = KARYOS_OK;
            pause_a_millisecond();
        }
    }
    if (status == KARYOS_OK && written == PROBE_OVERRUN_OFFERS) {
        uint32_t delivered = 0;
#ifdef KARYOS_POLL_REPORT_SIZE
        step = "karyos_subscription_poll_with (overrun)";
        status = karyos_subscription_poll_with(subscription, on_message, &seen, 8, &delivered,
                                               &report);
#else
        step = "karyos_subscription_poll (overrun)";
        status = karyos_subscription_poll(subscription, on_message, &seen, 8, &delivered);
#endif
        at_overrun = seen.messages;
    }
    if (status == KARYOS_OK && written == PROBE_OVERRUN_OFFERS) {
        step = "karyos_publication_offer (after the overrun)";
        for (int tries = 0; tries < PROBE_TRIES; tries++) {
            status = karyos_publication_offer(publication, 0, after, sizeof after, NULL);
            if (status != KARYOS_E_BACK_PRESSURED && status != KARYOS_E_ADMIN_ACTION) {
                break;
            }
            pause_a_millisecond();
        }
    }
    for (int tries = 0; status == KARYOS_OK && written == PROBE_OVERRUN_OFFERS &&
                        seen.messages == at_overrun && tries < PROBE_TRIES;
         tries++) {
        uint32_t served = 0;
        uint32_t delivered = 0;
        step = "karyos_client_poll (overrun)";
        status = karyos_client_poll(client, &served);
        if (status == KARYOS_OK) {
#ifdef KARYOS_POLL_REPORT_SIZE
            karyos_poll_report next;
            memset(&next, 0xA5, sizeof next);
            next.size = (uint32_t)sizeof next;
            step = "karyos_subscription_poll_with (after the overrun)";
            status = karyos_subscription_poll_with(subscription, on_message, &seen, 1,
                                                   &delivered, &next);
            if (status == KARYOS_OK && next.kind != KARYOS_REPORT_NONE) {
                reported_again = 1;
            }
#else
            step = "karyos_subscription_poll (after the overrun)";
            status = karyos_subscription_poll(subscription, on_message, &seen, 1, &delivered);
#endif
        }
        if (status == KARYOS_OK && seen.messages == at_overrun) {
            pause_a_millisecond();
        }
    }
    const uint64_t opened[] = {subscription, publication, client};
    const char *const closes[] = {"karyos_subscription_close", "karyos_publication_close",
                                  "karyos_client_close"};
    for (size_t index = 0; index < sizeof opened / sizeof opened[0]; index++) {
        if (opened[index] == KARYOS_NULL_HANDLE) {
            continue;
        }
        int32_t closed = index == 0   ? karyos_subscription_close(opened[index])
                         : index == 1 ? karyos_publication_close(opened[index])
                                      : karyos_client_close(opened[index]);
        if (status == KARYOS_OK && closed != KARYOS_OK) {
            step = closes[index];
            status = closed;
        }
    }
    if (status != KARYOS_OK) {
        snprintf(said, room, " %s status %d (%s)", step, status, karyos_status_message(status));
        return 1;
    }
    /* The poll that met the overrun delivered nothing; the next message came after. */
    if (written != PROBE_OVERRUN_OFFERS || at_overrun != 0 || seen.messages != 1 ||
        seen.length != sizeof after || seen.first != after[0] || reported_again) {
        snprintf(said, room,
                 " overrun: %u of %d written, %u read by the poll that met it, %u in all, the "
                 "last of %zu bytes, reported again %d",
                 written, PROBE_OVERRUN_OFFERS, at_overrun, seen.messages, seen.length,
                 reported_again);
        return 1;
    }
#ifdef KARYOS_POLL_REPORT_SIZE
    if (report.size != (uint32_t)sizeof report || report.kind != KARYOS_REPORT_OVERRUN ||
        report.lane != 0 || report.image_id != 0 || report.detail != KARYOS_OVERRUN_RESUMED ||
        report.to <= report.from || report.resume < report.to || report.reserved != 0) {
        snprintf(said, room,
                 " overrun: report of %u bytes, kind %u lane %u image %llu detail %u [%llu, "
                 "%llu) resume %llu",
                 report.size, report.kind, report.lane, (unsigned long long)report.image_id,
                 report.detail, (unsigned long long)report.from, (unsigned long long)report.to,
                 (unsigned long long)report.resume);
        return 1;
    }
    snprintf(said, room,
             "; an overrun reported by karyos_subscription_poll_with: lane %u, [%llu, %llu) "
             "resume %llu, then 1 read",
             report.lane, (unsigned long long)report.from, (unsigned long long)report.to,
             (unsigned long long)report.resume);
#else
    snprintf(said, room,
             "; an overrun answered KARYOS_OK by karyos_subscription_poll with nothing read, "
             "then 1 read");
#endif
    return 0;
}

#endif

int main(void) {
    uint32_t major = 0, minor = 0, patch = 0;
    char versions[96];
    if (karyos_abi_version(&major, &minor, &patch) != KARYOS_OK) {
        printf("c_abi misbehave karyos_abi_version\n");
        return 0;
    }
    snprintf(versions, sizeof versions, "library %u.%u.%u header %u.%u.%u", major, minor,
             patch, KARYOS_ABI_VERSION_MAJOR, KARYOS_ABI_VERSION_MINOR,
             KARYOS_ABI_VERSION_PATCH);
    if (!accepts(major, minor, patch)) {
        printf("c_abi refused %s\n", versions);
        return 0;
    }
    karyos_driver_options options;
    memset(&options, 0xA5, sizeof options);
    karyos_detail detail;
    memset(&detail, 0, sizeof detail);
    detail.size = (uint32_t)sizeof detail;
    uint64_t driver = KARYOS_NULL_HANDLE;
    uint32_t work = 0;
    char said[640] = "";
    int32_t status = karyos_driver_options_init(&options);
#if PROBE_SUBSCRIBES
    /* The channel of four lanes (reads_lane_0_alone) is a karyos:udp one. */
    if (status == KARYOS_OK) {
        options.network = KARYOS_NETWORK_ON;
    }
#endif
    if (status == KARYOS_OK) {
        status = karyos_driver_create(&options, &driver, &detail);
    }
    if (status == KARYOS_OK) {
        status = karyos_driver_do_work(driver, &work);
    }
#if PROBE_SUBSCRIBES
    if (status == KARYOS_OK && subscribes(driver, said, sizeof said) != 0) {
        printf("c_abi misbehave %s %s\n", versions, said);
        return 0;
    }
    if (status == KARYOS_OK) {
        size_t used = strlen(said);
        if (reads_lane_0_alone(driver, said + used, sizeof said - used) != 0) {
            printf("c_abi misbehave %s%s\n", versions, said);
            return 0;
        }
        used = strlen(said);
        if (overruns(driver, said + used, sizeof said - used) != 0) {
            printf("c_abi misbehave %s%s\n", versions, said);
            return 0;
        }
    }
#endif
    if (status == KARYOS_OK) {
        status = karyos_driver_close(driver);
    }
    if (status != KARYOS_OK) {
        printf("c_abi misbehave %s status %d (%s)\n", versions, status,
               karyos_status_message(status));
        return 0;
    }
    printf("c_abi ok %s%s\n", versions, said);
    return 0;
}
