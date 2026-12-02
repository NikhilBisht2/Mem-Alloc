CC      ?= gcc
CFLAGS  ?= -std=gnu11 -O2 -g -Wall -Wextra -Wpedantic
CFLAGS  += $(EXTRA_CFLAGS)
LDLIBS  = -pthread

.PHONY: all test ubsan tsan coverage clean

all: demo

demo: demo.c allocator.c allocator.h
	$(CC) $(CFLAGS) demo.c allocator.c -o $@ $(LDLIBS)

test_allocator: tests/test_allocator.c allocator.c allocator.h
	$(CC) $(CFLAGS) tests/test_allocator.c allocator.c -o $@ $(LDLIBS)

# Build and run the test suite
test: test_allocator
	./test_allocator

# Same tests with UndefinedBehaviorSanitizer
ubsan: tests/test_allocator.c allocator.c allocator.h
	$(CC) -std=gnu11 -O1 -g -fsanitize=undefined -fno-sanitize-recover=undefined \
		tests/test_allocator.c allocator.c -o test_allocator_ubsan $(LDLIBS)
	./test_allocator_ubsan

# Same tests with ThreadSanitizer (checks the locking)
tsan: tests/test_allocator.c allocator.c allocator.h
	$(CC) -std=gnu11 -O1 -g -fsanitize=thread \
		tests/test_allocator.c allocator.c -o test_allocator_tsan $(LDLIBS)
	./test_allocator_tsan

# Line and branch coverage of allocator.c (gcov)
coverage: tests/test_allocator.c allocator.c allocator.h
	rm -f test_allocator_cov *.gcda *.gcno *.gcov
	$(CC) -std=gnu11 -O0 -g --coverage tests/test_allocator.c allocator.c -o test_allocator_cov $(LDLIBS)
	./test_allocator_cov
	gcov -b test_allocator_cov-allocator.gcda | sed -n '1,5p'

clean:
	rm -f demo test_allocator test_allocator_ubsan test_allocator_tsan test_allocator_cov *.gcda *.gcno *.gcov
