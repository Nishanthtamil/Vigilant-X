/* Two bugs that only a caller can reach; a fuzzer stops at one of them. */
#include "lib.h"
int first(const unsigned char *s, size_t n) {
  if (n > 0 && s[0] == 'A') return s[n];      /* reads one past the end */
  return 0;
}
int second(const unsigned char *s, size_t n) {
  int table[4] = {1, 2, 3, 4};
  if (n > 1 && s[0] == 'B' && s[1] == 'C') return table[n + 3];
  return 0;
}
int unused(int *p) { return *p; }             /* no caller: never a bug */
