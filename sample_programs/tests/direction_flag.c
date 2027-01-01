// An interrupt during a backward copy must clear DF for the kernel and
// preserve the user's saved DF when returning to the interrupted instruction.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

enum { PAGE = 4096, LENGTH = 128 * PAGE };

static unsigned char pattern(size_t i) {
    return (i * 29 + 13) % 251 + 1;
}

static unsigned char *mapping(void) {
    unsigned char *p = mmap(NULL, LENGTH, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    return p;
}

int main(void) {
    for (int trial = 0; trial < 32; ++trial) {
        unsigned char *a = mapping(), *b = mapping();
        for (size_t i = 0; i < LENGTH; ++i)
            a[i] = pattern(i);

        // The destination has never been touched. REP MOVSB must fault on
        // every destination page with DF=1, then resume at the correct byte.
        unsigned char *src = a + LENGTH - 1, *dst = b + LENGTH - 1;
        size_t count = LENGTH;
        unsigned long flags;
        __asm__ volatile("std; rep movsb; pushfq; popq %0; cld"
                         : "=r"(flags), "+S"(src), "+D"(dst), "+c"(count)
                         : : "memory", "cc");
        if (!(flags & (1UL << 10)) || count != 0) {
            fputs("direction_flag: interrupted user DF was not preserved\n", stderr);
            return 1;
        }
        for (size_t i = 0; i < LENGTH; ++i) {
            if (a[i] != pattern(i) || b[i] != pattern(i)) {
                fprintf(stderr, "direction_flag: trial %d, offset %zu, "
                        "source %02x, copy %02x, expected %02x\n",
                        trial, i, a[i], b[i], pattern(i));
                return 1;
            }
        }
        if (munmap(a, LENGTH) || munmap(b, LENGTH)) {
            perror("munmap");
            return 1;
        }
    }
    puts("direction flag and lazy page copy passed");
    return 0;
}
