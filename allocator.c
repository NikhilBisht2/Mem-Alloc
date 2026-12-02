/*
 * A small thread-safe memory allocator built on sbrk().
 *
 * Every allocation is preceded by a block header. Blocks live in a singly
 * linked list ordered by address. Freed blocks are reused first-fit; a freed
 * block at the end of the heap (and any free blocks directly before it) is
 * handed back to the OS by moving the program break down.
 */

#define _DEFAULT_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "allocator.h"

#define ALIGN_UP(n) (((n) + (MEM_ALIGNMENT - 1)) & ~((size_t)MEM_ALIGNMENT - 1))

/* The header is aligned (and therefore sized) to a multiple of 16 bytes, so
 * the payload that follows it is 16-byte aligned too. */
typedef struct block {
    _Alignas(MEM_ALIGNMENT) size_t size; /* payload size, a multiple of 16 */
    struct block *next;
    unsigned is_free;
} block_t;

_Static_assert(sizeof(block_t) % MEM_ALIGNMENT == 0, "header must keep payloads aligned");

static block_t *head = NULL;
static block_t *tail = NULL;
static pthread_mutex_t global_malloc_lock = PTHREAD_MUTEX_INITIALIZER;

/* ---------- helpers (call with the lock held) ---------- */

static int is_safe_allocation(size_t size) {
    if (size == 0) return 0;
    if (size > MEM_MAX_ALLOC) return 0;
    if (SIZE_MAX - size < sizeof(block_t)) return 0;
    return 1;
}

static block_t *find_free_block(size_t payload) {
    for (block_t *curr = head; curr; curr = curr->next)
        if (curr->is_free && curr->size >= payload) return curr;
    return NULL;
}

/* Ask the OS for header + payload bytes, padding first so the block starts on
 * a 16-byte boundary. Returns NULL if sbrk fails. */
static block_t *request_block(size_t payload) {
    for (;;) {
        void *cur = sbrk(0);
        if (cur == (void *)-1) return NULL;

        size_t pad = (MEM_ALIGNMENT - ((uintptr_t)cur % MEM_ALIGNMENT)) % MEM_ALIGNMENT;
        size_t total = pad + sizeof(block_t) + payload;

        char *start = sbrk((intptr_t)total);
        if (start == (void *)-1) return NULL;

        /* If nobody else moved the break between the two calls, start == cur.
         * Otherwise recompute the padding for where we actually landed. */
        size_t actual_pad = (MEM_ALIGNMENT - ((uintptr_t)start % MEM_ALIGNMENT)) % MEM_ALIGNMENT;
        if (actual_pad + sizeof(block_t) + payload <= total)
            return (block_t *)(start + actual_pad);
        /* Not enough room after realigning (very rare): leave the region unused and retry. */
    }
}

/* Give trailing free blocks back to the OS. */
static void release_trailing_blocks(void) {
    while (tail && tail->is_free) {
        char *end = (char *)(tail + 1) + tail->size;
        if (end != (char *)sbrk(0)) break;      /* something else sits after us */

        block_t *victim = tail;
        if (head == tail) {
            head = tail = NULL;
        } else {
            block_t *prev = head;
            while (prev->next != tail) prev = prev->next;
            prev->next = NULL;
            tail = prev;
        }
        sbrk(-(intptr_t)(sizeof(block_t) + victim->size));
    }
}

/* ---------- public API ---------- */

void *mem_alloc(size_t size) {
    if (!is_safe_allocation(size)) return NULL;

    size_t payload = ALIGN_UP(size);

    pthread_mutex_lock(&global_malloc_lock);

    block_t *block = find_free_block(payload);
    if (block) {
        block->is_free = 0;
        pthread_mutex_unlock(&global_malloc_lock);
        return block + 1;
    }

    block = request_block(payload);
    if (!block) {
        pthread_mutex_unlock(&global_malloc_lock);
        return NULL;
    }

    block->size = payload;
    block->is_free = 0;
    block->next = NULL;
    if (!head) head = block;
    else       tail->next = block;
    tail = block;

    pthread_mutex_unlock(&global_malloc_lock);
    return block + 1;
}

void mem_free(void *ptr) {
    if (!ptr) return;

    pthread_mutex_lock(&global_malloc_lock);

    block_t *block = (block_t *)ptr - 1;
    if (!block->is_free) {              /* ignore a repeated free of a block still in the list */
        block->is_free = 1;
        release_trailing_blocks();
    }

    pthread_mutex_unlock(&global_malloc_lock);
}

void *re_alloc(void *ptr, size_t size) {
    if (!ptr) return mem_alloc(size);
    if (size == 0) {
        mem_free(ptr);
        return NULL;
    }

    block_t *old_block = (block_t *)ptr - 1;
    if (old_block->size >= size) return ptr;    /* already big enough */

    void *new_ptr = mem_alloc(size);
    if (!new_ptr) return NULL;                  /* original block is left untouched */

    memcpy(new_ptr, ptr, old_block->size);
    mem_free(ptr);
    return new_ptr;
}

void *cal_alloc(size_t num, size_t size) {
    if (!num || !size) return NULL;

    size_t total = num * size;
    if (total / num != size) return NULL;       /* multiplication overflowed */

    void *ptr = mem_alloc(total);
    if (!ptr) return NULL;

    memset(ptr, 0, total);
    return ptr;
}

/* ---------- introspection ---------- */

mem_stats_t mem_get_stats(void) {
    mem_stats_t s = {0};

    pthread_mutex_lock(&global_malloc_lock);
    for (block_t *b = head; b; b = b->next) {
        s.blocks++;
        if (b->is_free) { s.free_blocks++; s.bytes_free += b->size; }
        else            { s.bytes_in_use += b->size; }
    }
    s.overhead_bytes = s.blocks * sizeof(block_t);
    pthread_mutex_unlock(&global_malloc_lock);

    return s;
}

int mem_check_heap(void) {
    int rc = 0;

    pthread_mutex_lock(&global_malloc_lock);

    if ((head == NULL) != (tail == NULL)) rc = 1;

    block_t *last = NULL;
    for (block_t *b = head; b && rc == 0; b = b->next) {
        if ((uintptr_t)b % MEM_ALIGNMENT != 0)           rc = 2;  /* header misaligned */
        else if ((uintptr_t)(b + 1) % MEM_ALIGNMENT != 0) rc = 3;  /* payload misaligned */
        else if (b->size == 0 || b->size % MEM_ALIGNMENT) rc = 4;  /* bad size */
        else if (b->is_free > 1)                          rc = 5;  /* corrupted flag */
        else if (last && (char *)b < (char *)(last + 1) + last->size) rc = 6;  /* overlap / out of order */
        last = b;
    }
    if (rc == 0 && last != tail) rc = 7;                 /* tail does not match the list */
    if (rc == 0 && tail && (char *)(tail + 1) + tail->size > (char *)sbrk(0)) rc = 8;  /* past the break */

    pthread_mutex_unlock(&global_malloc_lock);
    return rc;
}
