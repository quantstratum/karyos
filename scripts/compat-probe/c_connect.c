/* SPDX-License-Identifier: Apache-2.0 */

/*
 * The compatibility gate's C client of a running driver
 * (scripts/compat-test.sh, karyos#1497): compiled against one tree's
 * karyos.h and linked against the same tree's libkaryos, it connects to the
 * karyosd of the other. It prints one line in the words of the Rust probe
 * (src/main.rs, `attach`) and exits 0; the script compares the outcome with
 * the matrix:
 *
 *   attach ok
 *   attach incompatible driver <version>, regions mapped <n>
 *   attach error <what>
 *
 * Only KARYOS_E_INCOMPATIBLE_DRIVER is the typed refusal, and only with no
 * handle written. `regions mapped` counts the shared memory mappings this
 * process holds after it (Linux, /proc/self/maps): a refusal leaves none, so
 * any other count is an error.
 */

#include <karyos.h>
#include <stdio.h>
#include <string.h>

/* The mappings of memfd regions; -1 when they cannot be read. */
static int regions_mapped(void) {
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[4096];
    int count = 0;
    if (maps == NULL) {
        return -1;
    }
    while (fgets(line, sizeof line, maps) != NULL) {
        if (strstr(line, "/memfd:") != NULL) {
            count++;
        }
    }
    fclose(maps);
    return count;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        printf("attach error usage: c_connect <dir>\n");
        return 0;
    }
    karyos_client_options options;
    karyos_detail detail;
    uint64_t client = KARYOS_NULL_HANDLE;
    memset(&detail, 0, sizeof detail);
    detail.size = (uint32_t)sizeof detail;
    int32_t status = karyos_client_options_init(&options);
    if (status == KARYOS_OK) {
        options.dir = argv[1];
        status = karyos_client_connect(&options, &client, &detail);
    }
    int mapped = regions_mapped();
    if (status == KARYOS_E_INCOMPATIBLE_DRIVER && client == KARYOS_NULL_HANDLE && mapped == 0) {
        printf("attach incompatible driver %llu, regions mapped 0\n",
               (unsigned long long)detail.value);
        return 0;
    }
    /* A client that connected holds regions: the count is not blind. */
    if (status == KARYOS_OK && mapped > 0) {
        status = karyos_client_close(client);
        if (status == KARYOS_OK) {
            printf("attach ok\n");
            return 0;
        }
    }
    printf("attach error status %d (%s), handle %llu, regions mapped %d\n", status,
           karyos_status_message(status), (unsigned long long)client, mapped);
    return 0;
}
