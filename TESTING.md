# Testing

[![Tests](https://github.com/NikhilBisht2/Mem-Alloc/actions/workflows/test.yml/badge.svg)](https://github.com/NikhilBisht2/Mem-Alloc/actions/workflows/test.yml)

The allocator is tested with a small framework-free C test program (`tests/test_allocator.c`). Each test calls the real `mem_alloc` / `mem_free` / `re_alloc` / `cal_alloc` and checks the results, using two helpers the allocator exports:

- `mem_check_heap()` walks the block list and verifies its invariants (alignment, sizes, ordering, tail pointer, nothing past the program break).
- `mem_get_stats()` reports block counts and bytes in use / free.

Tests that check heap shrinking compare the program break (`sbrk(0)`) before and after. Output goes through a static stdio buffer so printing never calls libc `malloc`, which would also move the break.

## Running the tests

Needs `gcc` and `make` (on Windows, use WSL).

```bash
make test        # build and run all 29 tests
make ubsan       # same tests under UndefinedBehaviorSanitizer
make tsan        # same tests under ThreadSanitizer (checks the locking)
make coverage    # same tests with gcov line and branch coverage
```

The test program prints `ok` or `FAIL` for each test (with the failing line) and exits non-zero if anything fails.

## Latest results

Ubuntu 24.04, GCC 13.3:

| Metric | Result |
| ------ | ------ |
| Tests | **29 passed, 0 failed** |
| UndefinedBehaviorSanitizer (`make ubsan`) | **0 errors** |
| ThreadSanitizer (`make tsan`) | **0 data races** |
| Line coverage of `allocator.c` | **97.2%** (of 108 lines) |
| Branches executed | **100%** (of 90) |
| Compiler warnings (`-Wall -Wextra -Wpedantic -Werror`) | **0** |
| Repeated runs (30 normal, 10 under TSan) | **no flaky failures** |

CI runs all of this on every push: [Actions tab](https://github.com/NikhilBisht2/Mem-Alloc/actions).

## Test inventory

| Section | Tests | What it checks |
| ------- | ----- | -------------- |
| **malloc** | 7 | Usable memory, size 0 and oversized requests return `NULL`, 16-byte alignment for every size from 1 to 200, alignment even when the program break is misaligned, 64 blocks never overlap, a 64 MiB allocation is returned to the OS |
| **free and reuse** | 6 | `free(NULL)`, a freed block is reused, a smaller request reuses a bigger free block, a too-small free block is skipped, first-fit picks the earliest block, a repeated free of an interior block is harmless |
| **heap shrinking** | 4 | Freeing the last block moves the break back, LIFO frees, out-of-order frees still shrink the heap once the last block goes, a used block before the tail is kept |
| **realloc** | 5 | `NULL` pointer acts like alloc, size 0 frees, growing preserves contents, shrinking or same size keeps the pointer, failure leaves the original block intact |
| **calloc** | 3 | Zeroed memory, zeroes a reused dirty block (not just fresh pages), rejects `num * size` overflow and zero arguments |
| **stats and out-of-memory** | 2 | Stats add up, `NULL` when `sbrk` fails (forced with `RLIMIT_DATA` in a child process) |
| **stress and concurrency** | 2 | 5000 randomized alloc / calloc / realloc / free operations with a per-block fill pattern checked for corruption, 8 threads x 3000 operations with pattern checks |

## Do the tests actually catch bugs?

To check, I deliberately broke the allocator in several ways and confirmed the suite fails each time:

| Deliberate bug | Result |
| -------------- | ------ |
| `cal_alloc` skips the `memset` | 4 tests fail |
| `re_alloc` skips copying the old contents | 5 tests fail |
| Trailing free blocks are never released | 6 tests fail |
| No alignment padding before new blocks | 15 tests fail |
| Header not aligned to 16 bytes | Fails to compile (static assertion) |
| `mem_free` runs without the lock | Caught by `make tsan` (data race reported) |

The threaded test on its own does not reliably expose a missing lock, which is why the ThreadSanitizer job exists.

## What the tests caught

Probing the original version of the allocator found real problems. All are fixed, and the tests keep them fixed:

| Problem in the original | Effect |
| ----------------------- | ------ |
| Header was 24 bytes | Payload pointers came back 8 bytes off a 16-byte boundary, contradicting the README's alignment claim |
| Program break never aligned before growing the heap | Alignment not guaranteed even with an aligned header |
| Only the very last freed block was returned to the OS | Freeing blocks out of order left the heap permanently grown |
| Mutex relied on zero-initialised static storage | Now uses `PTHREAD_MUTEX_INITIALIZER` |
| `head`, `tail` and the lock were exported globals | Now `static` |
| `sbrk(0 - size)` used unsigned wrap-around | Now an explicit signed negation |

## Adding a test

Write a `static void test_something(void)` in `tests/test_allocator.c` using `CHECK(condition)`, free everything it allocates, and add `RUN(test_something);` in `main()`. Run `make test`, `make ubsan` and `make tsan` before pushing.
