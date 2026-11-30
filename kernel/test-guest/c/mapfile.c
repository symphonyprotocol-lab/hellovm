// File mappings end to end: whatever the platform does underneath (maps
// the image file or copies it), the app must see the same. argv[1] is an
// image file of PAGES pages and TAIL bytes whose byte i is BYTE(i).
// Prints one line per check; keep in sync with hellovm/tests/file_maps.rs.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGES 24
#define TAIL 1234
#define BYTE(i) ((unsigned char)((i) * 7 + (i) / 4096 + 3))
#define THREADS 4
#define ROUNDS 150

static const char *path;
static long page;
static size_t size;

static void die(const char *what) {
    printf("%s: %s\n", what, strerror(errno));
    exit(1);
}

static unsigned char *map(size_t offset, size_t len, int prot, int flags) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) die("open");
    unsigned char *p = mmap(NULL, len, prot, flags, fd, (off_t)offset);
    if (p == MAP_FAILED) die("mmap");
    close(fd);
    return p;
}

// Whether p holds the file from offset, and zeros after its end.
static int same(const unsigned char *p, size_t offset, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char want = offset + i < size ? BYTE(offset + i) : 0;
        if (p[i] != want) return 0;
    }
    return 1;
}

static void on_alarm(int sig) { (void)sig; }

static volatile int failed, stop;

static void *mapper(void *arg) {
    unsigned seed = (unsigned)(long)arg;
    for (int i = 0; i < ROUNDS; i++) {
        size_t first = rand_r(&seed) % PAGES;
        size_t offset = first * page, len = size - offset;
        unsigned char *p = map(offset, len, PROT_READ | PROT_WRITE, MAP_PRIVATE);
        if (!same(p, offset, len)) failed = 1;
        memset(p, 0x5a, page);
        if (munmap(p, len) != 0) failed = 1;
    }
    return NULL;
}

static void *forker(void *arg) {
    (void)arg;
    while (!stop) {
        pid_t pid = fork();
        if (pid == 0) {
            unsigned char *p = map(0, size, PROT_READ, MAP_PRIVATE);
            _exit(same(p, 0, size) ? 0 : 1);
        }
        int status;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        if (pid < 0 || status != 0) failed = 1;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    path = argv[1];
    page = sysconf(_SC_PAGESIZE);
    size = (size_t)PAGES * 4096 + TAIL;
    size_t mapped = (size + page - 1) / page * page;

    // The whole file, and the zeros after its end.
    unsigned char *all = map(0, size, PROT_READ, MAP_PRIVATE);
    printf("whole: %d\n", same(all, 0, mapped));
    // From the middle of the file, shared and read-only.
    unsigned char *part = map(page, page, PROT_READ, MAP_SHARED);
    printf("shared: %d\n", same(part, page, page));

    // Over an existing mapping; the memory next to it stays.
    unsigned char *area = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(area, 0xee, 3 * page);
    int fd = open(path, O_RDONLY);
    void *fixed = mmap(area + page, page, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_FIXED, fd, page);
    printf("fixed: %d %d %d\n", fixed == area + page, same(area + page, page, page),
           area[page - 1] == 0xee && area[2 * page] == 0xee);

    // Copy-on-write, across fork and against the file.
    area[page] = 1;
    pid_t pid = fork();
    if (pid == 0) {
        area[page] = 2;
        _exit(area[page + 1] == BYTE(page + 1) ? 0 : 1);
    }
    int status;
    waitpid(pid, &status, 0);
    unsigned char byte;
    if (pread(fd, &byte, 1, page) != 1) die("pread");
    printf("private: %d %d %d\n", status == 0, area[page] == 1,
           byte == BYTE(page) && same(all, 0, size));
    close(fd);

    // Protections: any, also executable; one call across both parts of a
    // mapping (what the platform maps and what the kernel copies).
    int ok = mprotect(all, mapped, PROT_READ | PROT_EXEC) == 0 &&
             mprotect(all, mapped, PROT_READ | PROT_WRITE) == 0;
    all[size - 1] = 9;
    all[0] = 9;
    printf("protect: %d %d\n", ok, all[size - 1] == 9 && all[0] == 9);

    // Threads that map and unmap, children that map, and signals that
    // interrupt all of them.
    struct sigaction action = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
    sigaction(SIGALRM, &action, NULL);
    struct itimerval tick = {{0, 2000}, {0, 2000}};
    setitimer(ITIMER_REAL, &tick, NULL);
    pthread_t threads[THREADS], child_maker;
    for (long i = 0; i < THREADS; i++) pthread_create(&threads[i], NULL, mapper, (void *)(i + 1));
    pthread_create(&child_maker, NULL, forker, NULL);
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], NULL);
    stop = 1;
    pthread_join(child_maker, NULL);
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, NULL);
    printf("stress: %d\n", !failed);

    // The sandbox changes the file: new mappings show the change.
    fd = open(path, O_RDWR);
    byte = 0x77;
    if (fd < 0 || pwrite(fd, &byte, 1, 5) != 1) die("pwrite");
    close(fd);
    unsigned char *changed = map(0, size, PROT_READ, MAP_PRIVATE);
    printf("changed: %d %d\n", changed[5] == 0x77, same(changed + 6, 6, size - 6));
    return 0;
}
