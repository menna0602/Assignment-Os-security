#define _POSIX_C_SOURCE 200809L

#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_SAMPLE_BYTES (1024u * 1024u)

typedef struct {
    char *path;
    double last_entropy;
    time_t last_jump_time;
    int has_prev;
} file_state_t;

typedef struct {
    char *dir_path;
    file_state_t *files;
    size_t file_count;
    size_t file_cap;
} dir_monitor_t;

static double compute_file_entropy(const char *path, int *out_err)
{
    if (out_err != NULL) {
        *out_err = 0;
    }
    if (path == NULL) {
        if (out_err != NULL) {
            *out_err = -1;
        }
        return 0.0;
    }

    struct stat st;
    if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        if (out_err != NULL) {
            *out_err = -1;
        }
        return 0.0;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        if (out_err != NULL) {
            *out_err = -1;
        }
        return 0.0;
    }

    if (st.st_size == 0) {
        close(fd);
        return 0.0;
    }

    uint8_t *buf = malloc(MAX_SAMPLE_BYTES);
    if (buf == NULL) {
        close(fd);
        if (out_err != NULL) {
            *out_err = -1;
        }
        return 0.0;
    }

    size_t total_read = 0;
    while (total_read < MAX_SAMPLE_BYTES) {
        ssize_t n = read(fd, buf + total_read, MAX_SAMPLE_BYTES - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            if (out_err != NULL) {
                *out_err = -1;
            }
            return 0.0;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }

    close(fd);

    double h = shannon_entropy(buf, total_read);
    free(buf);
    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double entropy = 0.0;
    double dlen = (double)len;
    for (size_t b = 0; b < 256; b++) {
        if (counts[b] > 0) {
            double p = (double)counts[b] / dlen;
            entropy -= p * log2(p);
        }
    }

    if (entropy == 0.0) {
        return 0.0;
    }
    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    int err = 0;
    double h = compute_file_entropy(path, &err);
    if (err != 0) {
        return -1;
    }
    return (h >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int needs_slash = (dir_len > 0 && dir[dir_len - 1] != '/');

    struct dirent *entry;
    while (count < max && (entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(entry->d_name);
        size_t needed = dir_len + (size_t)needs_slash + name_len + 1;
        char *fullpath = malloc(needed);
        if (fullpath == NULL) {
            break;
        }

        int written = needs_slash
            ? snprintf(fullpath, needed, "%s/%s", dir, entry->d_name)
            : snprintf(fullpath, needed, "%s%s", dir, entry->d_name);

        if (written < 0 || (size_t)written >= needed) {
            free(fullpath);
            continue;
        }

        struct stat st;
        if (lstat(fullpath, &st) == 0 && !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode)) {
            int res = looks_encrypted(fullpath, threshold);
            if (res == 1) {
                size_t len = strlen(fullpath) + 1;
                char *copy = malloc(len);
                if (copy == NULL) {
                    free(fullpath);
                    break;
                }
                memcpy(copy, fullpath, len);
                flagged[count] = copy;
                count++;
            }
        }

        free(fullpath);
    }

    closedir(d);
    return count;
}

/* Bonus*/
static file_state_t *find_or_create_file_state(dir_monitor_t *mon, const char *path)
{
    for (size_t i = 0; i < mon->file_count; i++) {
        if (strcmp(mon->files[i].path, path) == 0) {
            return &mon->files[i];
        }
    }

    if (mon->file_count == mon->file_cap) {
        size_t new_cap = (mon->file_cap == 0) ? 16 : mon->file_cap * 2;
        file_state_t *grown = realloc(mon->files, new_cap * sizeof(file_state_t));
        if (grown == NULL) {
            return NULL;
        }
        mon->files = grown;
        mon->file_cap = new_cap;
    }

    size_t len = strlen(path) + 1;
    char *pdup = malloc(len);
    if (pdup == NULL) {
        return NULL;
    }
    memcpy(pdup, path, len);

    file_state_t *st = &mon->files[mon->file_count++];
    st->path = pdup;
    st->last_entropy = 0.0;
    st->last_jump_time = 0;
    st->has_prev = 0;
    return st;
}

int detect_rapid_entropy_spike(dir_monitor_t *mon,
                               double low_threshold,
                               double high_threshold,
                               time_t window_sec,
                               size_t min_jumps)
{
    if (mon == NULL || mon->dir_path == NULL || window_sec < 0 || min_jumps == 0) {
        return 0;
    }

    DIR *d = opendir(mon->dir_path);
    if (d == NULL) {
        return 0;
    }

    time_t now = time(NULL);
    size_t dir_len = strlen(mon->dir_path);
    int needs_slash = (dir_len > 0 && mon->dir_path[dir_len - 1] != '/');

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(entry->d_name);
        size_t needed = dir_len + (size_t)needs_slash + name_len + 1;
        char *fullpath = malloc(needed);
        if (fullpath == NULL) {
            break;
        }

        int written = needs_slash
            ? snprintf(fullpath, needed, "%s/%s", mon->dir_path, entry->d_name)
            : snprintf(fullpath, needed, "%s%s", mon->dir_path, entry->d_name);

        if (written < 0 || (size_t)written >= needed) {
            free(fullpath);
            continue;
        }

        struct stat st;
        if (lstat(fullpath, &st) == 0 && !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode)) {
            int err = 0;
            double cur_h = compute_file_entropy(fullpath, &err);
            if (err == 0) {
                file_state_t *fs = find_or_create_file_state(mon, fullpath);
                if (fs != NULL) {
                    if (fs->has_prev && fs->last_entropy < low_threshold && cur_h >= high_threshold) {
                        fs->last_jump_time = now;
                    }
                    fs->last_entropy = cur_h;
                    fs->has_prev = 1;
                }
            }
        }

        free(fullpath);
    }

    closedir(d);

    size_t recent_jumps = 0;
    for (size_t i = 0; i < mon->file_count; i++) {
        if (mon->files[i].last_jump_time > 0 && difftime(now, mon->files[i].last_jump_time) <= (double)window_sec) {
            recent_jumps++;
        }
    }

    return (recent_jumps >= min_jumps) ? 1 : 0;
}

void free_dir_monitor(dir_monitor_t *mon)
{
    if (mon == NULL) {
        return;
    }
    free(mon->dir_path);
    for (size_t i = 0; i < mon->file_count; i++) {
        free(mon->files[i].path);
    }
    free(mon->files);
    mon->dir_path = NULL;
    mon->files = NULL;
    mon->file_count = 0;
    mon->file_cap = 0;
}
