/*
 * Tests for the allocator. No framework: each test is a function that uses
 * CHECK(...), and main() runs them all and prints ok / FAIL per test.
 *
 * stdout uses a static buffer so printing never calls libc malloc (which also
 * moves the program break and would disturb the heap-shrinking tests).
 */

#define _DEFAULT_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../allocator.h"

/* ---------- tiny test harness ---------- */

static int failed_in_test;
static char fail_msg[256];

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            snprintf(fail_msg, sizeof fail_msg, "line %d: %s", __LINE__, #cond); \
            failed_in_test = 1;                                            \
            return;                                                        \
        }                                                                  \
    } while (0)

static int passed, failed;

static void run(const char *name, void (*fn)(void)) {
    failed_in_test = 0;
    fn();
    if (failed_in_test) {
        printf("FAIL %s\n     %s\n", name, fail_msg);
        failed++;
    } else {
        printf("ok   %s\n", name);
        passed++;
    }
    fflush(stdout);
}
#define RUN(fn) run(#fn, fn)

/* ---------- helpers ---------- */

static void fill(void *p, size_t n, unsigned char v) { memset(p, v, n); }

static int all_equal(const void *p, size_t n, unsigned char v) {
    const unsigned char *b = p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != v) return 0;
    return 1;
}

static uintptr_t brk_now(void) { return (uintptr_t)sbrk(0); }

/* After everything is freed, the break must be back where it started
 * (less than one alignment unit of padding may remain). */
static int break_restored(uintptr_t before) {
    uintptr_t after = brk_now();
    return after >= before && after - before < MEM_ALIGNMENT;
}

static uint32_t lcg(uint32_t *s) { *s = *s * 1664525u + 1013904223u; return *s >> 8; }

/* ---------- malloc ---------- */

static void test_alloc_returns_usable_memory(void) {
    unsigned char *p = mem_alloc(100);
    CHECK(p != NULL);
    fill(p, 100, 0xAB);
    CHECK(all_equal(p, 100, 0xAB));
    CHECK(mem_check_heap() == 0);
    mem_free(p);
}

static void test_alloc_zero_returns_null(void) {
    CHECK(mem_alloc(0) == NULL);
}

static void test_alloc_too_large_returns_null(void) {
    CHECK(mem_alloc(MEM_MAX_ALLOC + 1) == NULL);
    CHECK(mem_alloc(SIZE_MAX) == NULL);
    CHECK(mem_alloc(SIZE_MAX - 1) == NULL);
}

static void test_pointers_are_16_byte_aligned(void) {
    void *ptrs[200];
    for (size_t n = 1; n <= 200; n++) {
        ptrs[n - 1] = mem_alloc(n);
        CHECK(ptrs[n - 1] != NULL);
        CHECK((uintptr_t)ptrs[n - 1] % 16 == 0);
    }
    CHECK(mem_check_heap() == 0);
    for (size_t n = 0; n < 200; n++) mem_free(ptrs[n]);
}

static void test_alignment_holds_when_break_is_misaligned(void) {
    CHECK(sbrk(5) != (void *)-1);               /* leave the program break misaligned on purpose */
    void *p = mem_alloc(40);
    CHECK(p != NULL);
    CHECK((uintptr_t)p % 16 == 0);
    CHECK(mem_check_heap() == 0);
    mem_free(p);
}

static void test_blocks_do_not_overlap(void) {
    enum { N = 64 };
    unsigned char *p[N];
    size_t size[N];
    for (int i = 0; i < N; i++) {
        size[i] = 1 + (size_t)i * 7;
        p[i] = mem_alloc(size[i]);
        CHECK(p[i] != NULL);
        fill(p[i], size[i], (unsigned char)(i + 1));
    }
    for (int i = 0; i < N; i++) CHECK(all_equal(p[i], size[i], (unsigned char)(i + 1)));
    CHECK(mem_check_heap() == 0);
    for (int i = 0; i < N; i++) mem_free(p[i]);
}

static void test_large_allocation_and_release(void) {
    uintptr_t before = brk_now();
    size_t size = 64u << 20;
    unsigned char *p = mem_alloc(size);
    CHECK(p != NULL);
    p[0] = 1;
    p[size - 1] = 2;
    CHECK(p[0] == 1 && p[size - 1] == 2);
    mem_free(p);
    CHECK(break_restored(before));
}

/* ---------- free and reuse ---------- */

static void test_free_null_is_noop(void) {
    mem_free(NULL);
    CHECK(mem_check_heap() == 0);
}

static void test_freed_block_is_reused(void) {
    void *a = mem_alloc(64);
    void *guard = mem_alloc(64);            /* keeps a from being the last block */
    mem_free(a);
    void *again = mem_alloc(64);
    CHECK(again == a);
    mem_free(again);
    mem_free(guard);
}

static void test_smaller_request_reuses_bigger_free_block(void) {
    void *a = mem_alloc(200);
    void *guard = mem_alloc(16);
    mem_free(a);
    void *p = mem_alloc(100);
    CHECK(p == a);
    mem_free(p);
    mem_free(guard);
}

static void test_too_small_free_block_is_skipped(void) {
    void *a = mem_alloc(64);
    void *guard = mem_alloc(16);
    mem_free(a);
    void *p = mem_alloc(128);
    CHECK(p != a);
    CHECK(mem_check_heap() == 0);
    mem_free(p);
    mem_free(guard);
}

static void test_first_fit_picks_earliest_block(void) {
    void *a = mem_alloc(64);
    void *b = mem_alloc(64);
    void *c = mem_alloc(64);
    void *guard = mem_alloc(64);
    mem_free(c);
    mem_free(a);
    CHECK(mem_alloc(64) == a);              /* a comes before c in the list */
    CHECK(mem_alloc(64) == c);
    mem_free(a);
    mem_free(b);
    mem_free(c);
    mem_free(guard);
}

static void test_double_free_of_interior_block_is_harmless(void) {
    void *a = mem_alloc(64);
    void *guard = mem_alloc(64);
    mem_free(a);
    mem_free(a);
    CHECK(mem_check_heap() == 0);
    CHECK(mem_get_stats().free_blocks == 1);
    void *x = mem_alloc(64);
    void *y = mem_alloc(64);
    CHECK(x == a);
    CHECK(y != a);                          /* a was handed out only once */
    mem_free(x);
    mem_free(y);
    mem_free(guard);
}

/* ---------- heap shrinking ---------- */

static void test_freeing_last_block_shrinks_heap(void) {
    uintptr_t before = brk_now();
    void *p = mem_alloc(1000);
    CHECK(brk_now() > before);
    mem_free(p);
    CHECK(break_restored(before));
    CHECK(mem_get_stats().blocks == 0);
}

static void test_lifo_free_shrinks_heap(void) {
    uintptr_t before = brk_now();
    void *a = mem_alloc(100), *b = mem_alloc(200), *c = mem_alloc(300);
    mem_free(c);
    mem_free(b);
    mem_free(a);
    CHECK(break_restored(before));
}

static void test_out_of_order_free_still_shrinks_heap(void) {
    uintptr_t before = brk_now();
    void *a = mem_alloc(100), *b = mem_alloc(200), *c = mem_alloc(300);
    mem_free(a);
    mem_free(b);
    CHECK(mem_get_stats().free_blocks == 2);    /* not at the end yet */
    mem_free(c);                                /* last block: everything before it is free too */
    CHECK(break_restored(before));
    CHECK(mem_get_stats().blocks == 0);
}

static void test_used_block_before_tail_keeps_heap(void) {
    void *a = mem_alloc(100), *b = mem_alloc(200);
    mem_free(b);                                /* shrinks, but a must survive */
    CHECK(mem_get_stats().blocks == 1);
    CHECK(mem_get_stats().bytes_in_use == 112);
    CHECK(mem_check_heap() == 0);
    mem_free(a);
}

/* ---------- realloc ---------- */

static void test_realloc_null_acts_like_alloc(void) {
    unsigned char *p = re_alloc(NULL, 50);
    CHECK(p != NULL);
    fill(p, 50, 7);
    mem_free(p);
}

static void test_realloc_zero_frees(void) {
    void *p = mem_alloc(50);
    CHECK(re_alloc(p, 0) == NULL);
    CHECK(mem_get_stats().bytes_in_use == 0);
}

static void test_realloc_grow_preserves_contents(void) {
    unsigned char *p = mem_alloc(100);
    fill(p, 100, 0x5A);
    unsigned char *q = re_alloc(p, 5000);
    CHECK(q != NULL);
    CHECK(all_equal(q, 100, 0x5A));
    fill(q, 5000, 0x11);                        /* the whole new size is writable */
    CHECK(mem_check_heap() == 0);
    mem_free(q);
}

static void test_realloc_shrink_or_same_keeps_pointer(void) {
    void *p = mem_alloc(200);
    CHECK(re_alloc(p, 100) == p);
    CHECK(re_alloc(p, 200) == p);
    mem_free(p);
}

static void test_realloc_failure_keeps_original(void) {
    unsigned char *p = mem_alloc(50);
    fill(p, 50, 0x33);
    CHECK(re_alloc(p, SIZE_MAX) == NULL);
    CHECK(all_equal(p, 50, 0x33));
    CHECK(mem_get_stats().bytes_in_use == 64);
    mem_free(p);
}

/* ---------- calloc ---------- */

static void test_calloc_returns_zeroed_memory(void) {
    unsigned char *p = cal_alloc(10, 10);
    CHECK(p != NULL);
    CHECK(all_equal(p, 100, 0));
    mem_free(p);
}

static void test_calloc_zeroes_reused_dirty_block(void) {
    unsigned char *a = mem_alloc(128);
    void *guard = mem_alloc(16);
    fill(a, 128, 0xFF);
    mem_free(a);
    unsigned char *c = cal_alloc(16, 8);
    CHECK(c == a);                              /* really is the dirty block */
    CHECK(all_equal(c, 128, 0));
    mem_free(c);
    mem_free(guard);
}

static void test_calloc_rejects_overflow_and_zero(void) {
    CHECK(cal_alloc(SIZE_MAX / 2 + 1, 2) == NULL);
    CHECK(cal_alloc((size_t)1 << 40, (size_t)1 << 40) == NULL);
    CHECK(cal_alloc(0, 10) == NULL);
    CHECK(cal_alloc(10, 0) == NULL);
}

/* ---------- stats and heap checker ---------- */

static void test_stats_add_up(void) {
    void *a = mem_alloc(100);                   /* 112-byte payload */
    void *b = mem_alloc(33);                    /* 48-byte payload */
    void *guard = mem_alloc(16);
    mem_free(a);
    mem_stats_t s = mem_get_stats();
    CHECK(s.blocks == 3);
    CHECK(s.free_blocks == 1);
    CHECK(s.bytes_free == 112);
    CHECK(s.bytes_in_use == 48 + 16);
    CHECK(s.overhead_bytes % MEM_ALIGNMENT == 0 && s.overhead_bytes > 0);
    mem_free(b);
    mem_free(guard);
}

/* ---------- out of memory ---------- */

static void test_out_of_memory_returns_null(void) {
    pid_t pid = fork();                         /* limit the data segment in a child process */
    CHECK(pid >= 0);
    if (pid == 0) {
        struct rlimit rl = { 128u << 20, 128u << 20 };
        if (setrlimit(RLIMIT_DATA, &rl) != 0) _exit(2);
        void *p = mem_alloc(512u << 20);        /* sbrk must fail */
        int ok = (p == NULL) && (mem_check_heap() == 0);
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* ---------- randomized stress ---------- */

static void test_random_stress(void) {
    enum { SLOTS = 64, OPS = 5000 };
    uintptr_t before = brk_now();
    unsigned char *ptr[SLOTS] = {0};
    size_t size[SLOTS] = {0};
    unsigned char tag[SLOTS] = {0};
    uint32_t seed = 12345;

    for (int op = 0; op < OPS; op++) {
        int i = (int)(lcg(&seed) % SLOTS);
        unsigned action = lcg(&seed) % 3;
        size_t want = 1 + lcg(&seed) % 2000;

        if (!ptr[i]) {
            ptr[i] = (action == 2) ? cal_alloc(1, want) : mem_alloc(want);
            CHECK(ptr[i] != NULL);
            CHECK((uintptr_t)ptr[i] % 16 == 0);
            size[i] = want;
            tag[i] = (unsigned char)(1 + lcg(&seed) % 250);
            if (action == 2) CHECK(all_equal(ptr[i], want, 0));
            fill(ptr[i], want, tag[i]);
        } else if (action == 0) {
            CHECK(all_equal(ptr[i], size[i], tag[i]));      /* nobody scribbled on it */
            mem_free(ptr[i]);
            ptr[i] = NULL;
        } else {
            CHECK(all_equal(ptr[i], size[i], tag[i]));
            unsigned char *np = re_alloc(ptr[i], want);
            CHECK(np != NULL);
            size_t kept = want < size[i] ? want : size[i];
            CHECK(all_equal(np, kept, tag[i]));             /* contents survive realloc */
            ptr[i] = np;
            size[i] = want;
            fill(np, want, tag[i]);
        }
        if (op % 100 == 0) CHECK(mem_check_heap() == 0);
    }

    for (int i = 0; i < SLOTS; i++) {
        if (ptr[i]) {
            CHECK(all_equal(ptr[i], size[i], tag[i]));
            mem_free(ptr[i]);
        }
    }
    CHECK(mem_check_heap() == 0);
    CHECK(mem_get_stats().bytes_in_use == 0);
    CHECK(break_restored(before));
}

/* ---------- threads ---------- */

#define THREADS 8
#define ITERATIONS 3000
#define LIVE 16

static void *thread_worker(void *arg) {
    unsigned id = (unsigned)(uintptr_t)arg;
    uint32_t seed = 777u + id;
    unsigned char *live[LIVE] = {0};
    size_t live_size[LIVE] = {0};
    void *result = (void *)1;                   /* non-NULL means "all good" */

    for (int it = 0; it < ITERATIONS; it++) {
        int slot = (int)(lcg(&seed) % LIVE);
        unsigned char tag = (unsigned char)(id + 1);

        if (live[slot]) {
            if (!all_equal(live[slot], live_size[slot], tag)) result = NULL;
            if (it % 5 == 0) {
                size_t n = 1 + lcg(&seed) % 700;
                unsigned char *np = re_alloc(live[slot], n);
                if (!np) { result = NULL; continue; }
                size_t kept = n < live_size[slot] ? n : live_size[slot];
                if (!all_equal(np, kept, tag)) result = NULL;
                fill(np, n, tag);
                live[slot] = np;
                live_size[slot] = n;
            } else {
                mem_free(live[slot]);
                live[slot] = NULL;
            }
        } else {
            size_t n = 1 + lcg(&seed) % 700;
            live[slot] = mem_alloc(n);
            if (!live[slot]) { result = NULL; continue; }
            if ((uintptr_t)live[slot] % 16 != 0) result = NULL;
            live_size[slot] = n;
            fill(live[slot], n, tag);
        }
    }
    for (int s = 0; s < LIVE; s++) {
        if (live[s]) {
            if (!all_equal(live[s], live_size[s], (unsigned char)(id + 1))) result = NULL;
            mem_free(live[s]);
        }
    }
    return result;
}

static void test_concurrent_alloc_free(void) {
    pthread_t threads[THREADS];
    for (uintptr_t t = 0; t < THREADS; t++)
        CHECK(pthread_create(&threads[t], NULL, thread_worker, (void *)t) == 0);
    for (int t = 0; t < THREADS; t++) {
        void *r = NULL;
        pthread_join(threads[t], &r);
        CHECK(r != NULL);                       /* no thread saw corrupted data */
    }
    CHECK(mem_check_heap() == 0);
    CHECK(mem_get_stats().bytes_in_use == 0);
}

/* ---------- main ---------- */

int main(void) {
    static char outbuf[1 << 16];
    setvbuf(stdout, outbuf, _IOFBF, sizeof outbuf);

    printf("== malloc ==\n");
    RUN(test_alloc_returns_usable_memory);
    RUN(test_alloc_zero_returns_null);
    RUN(test_alloc_too_large_returns_null);
    RUN(test_pointers_are_16_byte_aligned);
    RUN(test_alignment_holds_when_break_is_misaligned);
    RUN(test_blocks_do_not_overlap);
    RUN(test_large_allocation_and_release);

    printf("\n== free and reuse ==\n");
    RUN(test_free_null_is_noop);
    RUN(test_freed_block_is_reused);
    RUN(test_smaller_request_reuses_bigger_free_block);
    RUN(test_too_small_free_block_is_skipped);
    RUN(test_first_fit_picks_earliest_block);
    RUN(test_double_free_of_interior_block_is_harmless);

    printf("\n== heap shrinking ==\n");
    RUN(test_freeing_last_block_shrinks_heap);
    RUN(test_lifo_free_shrinks_heap);
    RUN(test_out_of_order_free_still_shrinks_heap);
    RUN(test_used_block_before_tail_keeps_heap);

    printf("\n== realloc ==\n");
    RUN(test_realloc_null_acts_like_alloc);
    RUN(test_realloc_zero_frees);
    RUN(test_realloc_grow_preserves_contents);
    RUN(test_realloc_shrink_or_same_keeps_pointer);
    RUN(test_realloc_failure_keeps_original);

    printf("\n== calloc ==\n");
    RUN(test_calloc_returns_zeroed_memory);
    RUN(test_calloc_zeroes_reused_dirty_block);
    RUN(test_calloc_rejects_overflow_and_zero);

    printf("\n== stats and out-of-memory ==\n");
    RUN(test_stats_add_up);
    RUN(test_out_of_memory_returns_null);

    printf("\n== stress and concurrency ==\n");
    RUN(test_random_stress);
    RUN(test_concurrent_alloc_free);

    printf("\n%d passed, %d failed\n", passed, failed);
    fflush(stdout);
    return failed ? 1 : 0;
}
