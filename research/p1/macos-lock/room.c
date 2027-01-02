// Does a worker find room for its work under the limit on memory that it sets itself (docs/PORT.md 5.3, step 3;
// crates/sandbox/src/macos/hygiene.rs)? macOS's memory allocator reserves addresses as it likes, and the limit
// counts addresses, not memory in use.
//
//   room free|limited|locked <mebibytes>     <mebibytes>: what the role may take after the lock (memory.rs):
//                                            4096 for a session, 1024 for a helper
//
// free: no limit, the control. limited: the limit alone. locked: the limit, then the lock. It touches no file and
// uses at most 320 MiB of memory; what it reserves beyond that it never touches. Ends with 0 when every question was
// answered.
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <sandbox.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "product.h"

#define MIB (UINT64_C(1) << 20)

static int answered, different;

static void judge(const char *what, int as_designed, const char *answer) {
    answered++;
    different += !as_designed;
    printf("  %s: %s | %s\n", what, answer, as_designed ? "as designed" : "DIFFERENT");
}

static void note(const char *what, const char *answer) {
    answered++;
    printf("  %s: %s | written down\n", what, answer);
}

static uint64_t virtual_size(void) {
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count)) return 0;
    return info.virtual_size;
}

static double milliseconds(uint64_t from) {
    mach_timebase_info_data_t base;
    mach_timebase_info(&base);
    return (double)(mach_absolute_time() - from) * base.numer / base.denom / 1e6;
}

// `count` pieces of `size` bytes, each touched at its start, all given back. Says how many came.
static int pieces(int count, size_t size) {
    char **list = calloc(count, sizeof *list);
    if (!list) return 0;
    int got = 0;
    while (got < count && (list[got] = malloc(size))) *list[got++] = 1;
    for (int one = 0; one < got; one++) free(list[one]);
    free(list);
    return got;
}

static void *in_a_thread(void *unused) {
    (void)unused;
    // A library's thread: small pieces, and a few larger than the allocator keeps together.
    return (void *)(intptr_t)(pieces(10000, 64) == 10000 && pieces(20, 256 * 1024) == 20);
}

// Threads with stacks as Rust makes them (2 MiB), all at the same time.
static int threads(void) {
    pthread_t list[8];
    pthread_attr_t stack;
    int started = 0, worked = 0;
    pthread_attr_init(&stack);
    pthread_attr_setstacksize(&stack, 2 * MIB);
    while (started < 8 && !pthread_create(&list[started], &stack, in_a_thread, NULL)) started++;
    for (int one = 0; one < started; one++) {
        void *result = NULL;
        pthread_join(list[one], &result);
        worked += result != NULL;
    }
    pthread_attr_destroy(&stack);
    return worked;
}

// Reserves blocks of 16 MiB until there is no more or until `most` MiB, gives all back and says how many MiB.
static uint64_t as_far_as_it_goes(uint64_t most, int with_malloc, int *error) {
    static void *blocks[4096];
    uint64_t count = 0, size = 16 * MIB;
    *error = 0;
    while (count < 4096 && count * 16 < most) {
        errno = 0;
        void *block = with_malloc ? malloc(size)
                                  : mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (!block || block == MAP_FAILED) {
            *error = errno;
            break;
        }
        blocks[count++] = block;
    }
    for (uint64_t one = 0; one < count; one++) {
        if (with_malloc) free(blocks[one]);
        else munmap(blocks[one], size);
    }
    return count * 16;
}

int main(int count, char **arguments) {
    uint64_t room = count == 3 ? strtoull(arguments[2], NULL, 10) : 0;
    int limited = count == 3 && strcmp(arguments[1], "free") != 0;
    int locked = count == 3 && !strcmp(arguments[1], "locked");
    if (!room || room > 16384 || (limited && !locked && strcmp(arguments[1], "limited")))
        return fprintf(stderr, "usage: room free|limited|locked <mebibytes>\n"), 64;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(60);
    char text[256];

    if (limited) {
        uint64_t told = virtual_size(), begun = mach_absolute_time();
        int asked, error;
        uint64_t size = limit_memory(room * MIB, &asked);
        error = errno;
        if (!size) {
            judge("the limit is found and set", 0, strerror(error));
            printf("  SUMMARY: the rest was not asked, as there is no limit\n");
            return 1;
        }
        snprintf(text, sizeof text, "%llu MiB, asked %d times in %.2f ms", size / MIB, asked, milliseconds(begun));
        judge("the smallest limit that is taken, which is the size", 1, text);
        snprintf(text, sizeof text, "%llu MiB, %lld MiB less", told / MIB,
                 ((long long)size - (long long)told) / (long long)MIB);
        note("the size that task_info tells", text);
        struct rlimit more = {size + 2 * room * MIB, size + 2 * room * MIB};
        int raised = setrlimit(RLIMIT_AS, &more) == 0;
        judge("raising it again", !raised, raised ? "IT WORKS" : strerror(errno));
    }
    if (locked) {
        char *why = NULL;
        size_t one = 0;
        while (one < PUBLIC_PROFILE_COUNT && sandbox_init(PUBLIC_PROFILES[one], 0, &why)) one++;
        if (one == PUBLIC_PROFILE_COUNT) return printf("  NOT LOCKED: %s\n", why ? why : "no reason given"), 1;
        judge("the product's own profile text", one == 0, one == 0 ? "taken" : "NOT TAKEN, another one was");
    }

    int got = pieces(200000, 256);
    snprintf(text, sizeof text, "%d of 200000", got);
    judge("small pieces, 49 MiB together", got == 200000, text);
    got = pieces(64, MIB);
    snprintf(text, sizeof text, "%d of 64", got);
    judge("pieces of 1 MiB", got == 64, text);
    got = pieces(1, 256 * MIB);
    judge("one piece of 256 MiB, the largest framebuffer", got == 1, got ? "came" : strerror(errno));
    got = threads();
    snprintf(text, sizeof text, "%d of 8", got);
    judge("threads that use memory at the same time", got == 8, text);

    // The honest work goes up to 2,816 MiB of a session's 4,096, and to 700 of a helper's 1,024.
    uint64_t needed = room == 4096 ? 2816 : room * 700 / 1024;
    for (int with_malloc = 1; with_malloc >= 0; with_malloc--) {
        int error;
        uint64_t came = as_far_as_it_goes(2 * room, with_malloc, &error);
        snprintf(text, sizeof text, "%llu MiB, then %s", came, error ? strerror(error) : "I stopped asking");
        int right = limited ? came >= needed && came <= room : came >= 2 * room;
        judge(with_malloc ? "how far malloc goes" : "how far mmap goes", right, text);
    }
    got = pieces(1000, 65536);
    judge("the allocator still works after it was refused", got == 1000, got == 1000 ? "yes" : "NO");
    snprintf(text, sizeof text, "%llu MiB", virtual_size() / MIB);
    note("the size at the end, as task_info tells", text);
    printf("  SUMMARY: %d answered, %d of them different from the design\n", answered, different);
    return 0;
}
