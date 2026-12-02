#ifndef ALLOCATOR_H
#define ALLOCATOR_H

#include <stddef.h>

#define MEM_ALIGNMENT 16                        /* every returned pointer is a multiple of this */
#define MEM_MAX_ALLOC (1024UL * 1024UL * 1024UL) /* largest single request (1 GiB) */

/* malloc / free / realloc / calloc replacements */
void *mem_alloc(size_t size);
void  mem_free(void *ptr);
void *re_alloc(void *ptr, size_t size);
void *cal_alloc(size_t num, size_t size);

/* Introspection, mainly for tests and debugging */
typedef struct {
    size_t blocks;          /* blocks in the heap list (used + free) */
    size_t free_blocks;     /* blocks currently free */
    size_t bytes_in_use;    /* payload bytes in used blocks */
    size_t bytes_free;      /* payload bytes in free blocks */
    size_t overhead_bytes;  /* header bytes (blocks * header size) */
} mem_stats_t;

mem_stats_t mem_get_stats(void);

/* Walks the block list and verifies its invariants (alignment, ordering,
 * sizes, tail pointer). Returns 0 if the heap is consistent. */
int mem_check_heap(void);

#endif
