// Reads a tar archive with libarchive, as bsdtar does, and prints what
// bsdtar's listing does not show of each member.
//
// Usage: libarchive-reader ARCHIVE
//
// The first line is "version" and libarchive's. Then one line per member, its
// fields separated by tabs and every text field in hexadecimal: "member", the modification, access and change times in whole
// seconds (floored), or "-" where the member has none, the uid, the gid, the
// owner's name, the group's name, and the data. The data is "-" for a member
// that is not a regular file or that is larger than LARGEST, and "failed"
// where libarchive fails to read it. Then "end".
//
// The members are those bsdtar lists, in its order: like bsdtar, it reads on
// past a warning, passes over a member with no name, and stops where
// libarchive cannot go on. bsdtar lists members without reading their data,
// and reading it can fail where passing over it does not, so the data is read
// from the archive opened a second time.
//
// Data is what libarchive delivers, holes as zeros, and past what it delivers
// zeros to the member's size, which is how long bsdtar makes the file.

#include <archive.h>
#include <archive_entry.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LARGEST (16 * 1024 * 1024)

static void hex(const char *bytes, size_t length) {
    for (size_t i = 0; i < length; i++)
        printf("%02x", (unsigned char)bytes[i]);
}

static void text(const char *value) {
    putchar('\t');
    if (value != NULL)
        hex(value, strlen(value));
}

static void seconds(int set, time_t value) {
    if (set)
        printf("\t%lld", (long long)value);
    else
        printf("\t-");
}

static struct archive *opened(const char *path) {
    struct archive *archive = archive_read_new();
    archive_read_support_filter_all(archive);
    archive_read_support_format_all(archive);
    if (archive_read_open_filename(archive, path, 10240) == ARCHIVE_FATAL) {
        archive_read_free(archive);
        return NULL;
    }
    return archive;
}

// The next member bsdtar lists, or NULL where it lists no more.
static struct archive_entry *next(struct archive *archive) {
    struct archive_entry *entry;
    for (;;) {
        int status = archive_read_next_header(archive, &entry);
        if (status == ARCHIVE_EOF || status == ARCHIVE_FATAL)
            return NULL;
        const char *name = archive_entry_pathname(entry);
        if (status != ARCHIVE_RETRY && name != NULL && name[0] != '\0')
            return entry;
    }
}

static void data(struct archive *archive, struct archive_entry *entry) {
    static char buffer[65536];
    la_int64_t size = archive_entry_size(entry);
    putchar('\t');
    if (archive_entry_filetype(entry) != AE_IFREG ||
        archive_entry_hardlink(entry) != NULL || size < 0 || size > LARGEST) {
        putchar('-');
        return;
    }
    size_t length = 0;
    char *bytes = calloc(LARGEST + sizeof buffer, 1);
    la_ssize_t got;
    while ((got = archive_read_data(archive, buffer, sizeof buffer)) > 0 &&
           length <= LARGEST) {
        memcpy(bytes + length, buffer, (size_t)got);
        length += (size_t)got;
    }
    if (got < 0)
        printf("failed");
    else
        hex(bytes, length < (size_t)size ? (size_t)size : length);
    free(bytes);
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    setlocale(LC_ALL, "");
    printf("version\t%s\n", archive_version_string());
    struct archive *listing = opened(argv[1]);
    struct archive *extracting = opened(argv[1]);
    struct archive_entry *entry;
    while (listing != NULL && (entry = next(listing)) != NULL) {
        printf("member");
        seconds(archive_entry_mtime_is_set(entry), archive_entry_mtime(entry));
        seconds(archive_entry_atime_is_set(entry), archive_entry_atime(entry));
        seconds(archive_entry_ctime_is_set(entry), archive_entry_ctime(entry));
        printf("\t%lld\t%lld", (long long)archive_entry_uid(entry),
               (long long)archive_entry_gid(entry));
        text(archive_entry_uname(entry));
        text(archive_entry_gname(entry));
        struct archive_entry *again = extracting ? next(extracting) : NULL;
        if (again != NULL)
            data(extracting, again);
        else
            printf("\tfailed");
        putchar('\n');
    }
    printf("end\n");
    archive_read_free(listing);
    archive_read_free(extracting);
    return 0;
}
