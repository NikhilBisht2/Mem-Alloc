# Mem-Alloc: a custom memory allocator in C

[![Tests](https://github.com/NikhilBisht2/Mem-Alloc/actions/workflows/test.yml/badge.svg)](https://github.com/NikhilBisht2/Mem-Alloc/actions/workflows/test.yml)

A small, thread-safe memory allocator built directly on `sbrk()`. It provides drop-in equivalents of `malloc`, `free`, `calloc` and `realloc`, returns 16-byte-aligned pointers, reuses freed blocks, and gives memory back to the OS when the end of the heap becomes free.

Built as a learning project to understand what `malloc` does underneath.

## API

| Function | Equivalent | Notes |
| -------- | ---------- | ----- |
| `void *mem_alloc(size_t size)` | `malloc` | Returns `NULL` for size 0, sizes above 1 GiB, or when the OS refuses memory |
| `void mem_free(void *ptr)` | `free` | `NULL` is a no-op; freeing the same interior block twice is ignored |
| `void *re_alloc(void *ptr, size_t size)` | `realloc` | `ptr == NULL` acts like alloc, `size == 0` frees; on failure the original block is untouched |
| `void *cal_alloc(size_t num, size_t size)` | `calloc` | Zeroed memory, with an overflow check on `num * size` |
| `mem_stats_t mem_get_stats(void)` | | Block counts and bytes in use / free |
| `int mem_check_heap(void)` | | Verifies the heap's internal invariants, `0` means consistent |

## Features

- **16-byte alignment**: every returned pointer is a multiple of 16 (the header is padded to 32 bytes, and the break is padded before each new block if needed)
- **Block reuse**: first-fit search over freed blocks
- **Heap shrinking**: when the last block is freed, it and any free blocks directly before it are returned to the OS
- **Thread safety**: one global `pthread_mutex`
- **Safe request checks**: zero-size, oversized and overflowing requests are rejected
- **Heap inspector**: `mem_get_stats` and `mem_check_heap` for tests and debugging
- **Tested**: 29 tests, UBSan and ThreadSanitizer clean, 97% line coverage ([details](TESTING.md))

## How it works

Every allocation is preceded by a header. Blocks form a linked list in address order, and new blocks are carved from the end of the heap with `sbrk`.

```text
 low addresses                                                    high addresses
 ┌────────────┬───────────────┬────────────┬───────────────┬───────────────┐
 │ header 32B │ payload       │ header 32B │ payload       │               │ ◀── program break
 │ size, next,│ (multiple     │ (free)     │ (free)        │               │     (moved by sbrk)
 │ is_free    │  of 16 bytes) │            │               │               │
 └────────────┴───────────────┴────────────┴───────────────┴───────────────┘
      ▲ head                        └── list follows `next` ──▶ tail
```

- **Allocate**: round the request up to a multiple of 16, take the first free block that fits, otherwise grow the heap with `sbrk`.
- **Free**: mark the block free. If the last block is now free and ends exactly at the program break, unlink it and move the break back down, repeating for any free blocks before it.
- **Realloc**: if the existing block is big enough, return it; otherwise allocate, copy, free the old block.
- **Alignment**: the header is aligned to 16 bytes, so payloads are too. Before growing the heap, the allocator checks where the break actually is and pads if it isn't already on a 16-byte boundary.

## Build and run

Linux or WSL (it uses `sbrk`). Needs `gcc` and `make`.

```bash
make              # builds the demo
./demo
```

Example output:

```text
a=0x55e6c9b03020 (aligned to 16: yes)
b=0x55e6c9b030b0 (aligned to 16: yes)
after alloc a, calloc b      blocks=2 free=0 in_use=224B free_bytes=0B
```

To use the allocator in your own code, include `allocator.h` and compile `allocator.c` with `-pthread`.

## Tests

```bash
make test        # 29 tests
make ubsan       # same tests under UndefinedBehaviorSanitizer
make tsan        # same tests under ThreadSanitizer
make coverage    # same tests with gcov coverage
```

See [TESTING.md](TESTING.md) for results and the full test list.

## Known limitations

Deliberate scope cuts, listed so nobody assumes otherwise:

- **No block splitting**: a small request that reuses a large free block wastes the rest of it.
- **No coalescing**: adjacent free blocks are only merged when they sit at the end of the heap and are returned to the OS.
- **First-fit list search** is O(number of blocks), and releasing the tail walks the list to find the previous block.
- **No in-place growth** in `re_alloc`: growing always allocates, copies and frees.
- **Freeing a pointer this allocator did not return, or freeing the last block twice, is undefined behaviour**, as with the C library.
- **One global lock**, so threads serialize on every call.
- **`sbrk` only**: no `mmap` for large blocks, so a huge allocation can't be returned independently of the rest of the heap. Maximum single request is 1 GiB.
- Intended for learning, not for replacing the system allocator.
