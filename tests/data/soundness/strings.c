/* Strings longer than the unwinding bound: code after the call is still reached. */
#include <stdio.h>
#include <stdlib.h>

int after_long_name(void) {
  int a[4] = {0};
  FILE *f = fopen("./a_longer_name.txt", "r");
  if (f) return a[4]; /* TRACE: out-of-bounds */
  return a[3];        /* SAFE: out-of-bounds */
}
int after_long_format(int i) {
  int a[4] = {0};
  char b[64];
  snprintf(b, sizeof b, "the value of it: %d", i);
  return a[i & 7]; /* TRACE: out-of-bounds */
}
int after_long_number(void) {
  int a[4] = {0};
  double d = strtod("3.14159265358979", 0);
  return a[d > 1 ? 4 : 0]; /* TRACE: out-of-bounds */
}
