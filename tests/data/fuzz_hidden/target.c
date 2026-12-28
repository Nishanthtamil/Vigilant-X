/* Bugs that hide behind each other. A fuzzer that stops at a crash, or leaves
   the function that crashed unchecked, misses all but the first of a kind. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static volatile int sink;                   /* so that no access is optimised away */

static int order(const unsigned char *s) {
  return s[0] << 24 | s[1] << 16;           /* shifts a sign bit on most inputs */
}

static int one_function(const unsigned char *s, size_t n) {
  if (s[2] == 'A') return s[n];             /* two bugs, neither on the way to the other */
  if (s[2] == 'B') return s[n + 1];
  return 0;
}

static int after_shift(const unsigned char *s, size_t n) {
  if (order(s) < 0 && s[2] == 'C') return s[n + 2];   /* only after the shift */
  return 0;
}

static void in_libc(const unsigned char *s, size_t n) {
  char *p = malloc(4);
  if (!p) return;
  if (s[2] == 'D') memcpy(p, s, 5);         /* two calls of the same libc function */
  if (s[2] == 'E') memcpy(p, s, 6);
  sink = p[0];
  free(p);
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
  if (size < 6) return 0;
  sink = one_function(data, size) + after_shift(data, size);
  in_libc(data, size);
  return 0;
}
