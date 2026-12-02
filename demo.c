/* Small demo: a few allocations, then the allocator's own view of the heap. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "allocator.h"

static void show(const char *label) {
    mem_stats_t s = mem_get_stats();
    printf("%-28s blocks=%zu free=%zu in_use=%zuB free_bytes=%zuB\n",
           label, s.blocks, s.free_blocks, s.bytes_in_use, s.bytes_free);
}

int main(void) {
    void *a = mem_alloc(100);
    void *b = cal_alloc(10, 10);
    printf("a=%p (aligned to 16: %s)\n", a, (uintptr_t)a % 16 == 0 ? "yes" : "no");
    printf("b=%p (aligned to 16: %s)\n", b, (uintptr_t)b % 16 == 0 ? "yes" : "no");
    show("after alloc a, calloc b");

    void *c = re_alloc(a, 200);
    show("after realloc a -> 200");

    mem_free(b);
    show("after free b");
    mem_free(c);
    show("after free c (heap shrinks)");

    void *d = mem_alloc(100);
    mem_free(d);
    show("after alloc/free d");

    return mem_check_heap();
}
