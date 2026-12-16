/* Sample C parser fixture for crs-resource-oracle POC demonstration.
 * Contains intentional non-crash resource exhaustion (CWE-789) and
 * path traversal (CWE-22) sinks alongside a safe bounded helper.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t hdr_len;
    const char *entry_name;
} ArchiveEntry;

/* Safe bounded helper: should NOT be flagged by static sink scanner. */
int copy_safe_label(char *dst, size_t dst_cap, const char *src) {
    if (!dst || !src || dst_cap == 0) {
        return -1;
    }
    if (strlen(src) >= dst_cap) {
        return -1;
    }
    snprintf(dst, dst_cap, "%s", src);
    return 0;
}

/* CWE-789: Unbounded allocation size derived from untrusted header length. */
void *alloc_entry_buffer(const ArchiveEntry *entry) {
    if (!entry) {
        return NULL;
    }
    uint32_t hdr_len = entry->hdr_len;
    void *buf = malloc(hdr_len);
    return buf;
}

/* CWE-22: Unsanitized entry_name formatted directly into a filesystem path. */
FILE *open_archive_output(const char *out_dir, const ArchiveEntry *entry) {
    char path_buf[256];
    if (!out_dir || !entry || !entry->entry_name) {
        return NULL;
    }
    snprintf(path_buf, sizeof(path_buf), "%s/%s", out_dir, entry->entry_name);
    return fopen(path_buf, "wb");
}
