/* End-to-end replay (test_replay_integration.py). */
#include <stdlib.h>
#include <string.h>
extern int __VERIFIER_nondet_int(void);

static int pick(const int *table, int i) {
  return table[i]; /* crashes for the i that main lets through */
}
int unused_helper(int *p) {
  return *p; /* a CANDIDATE on its own, never called from main: not a bug */
}
int main(void) {
  int table[4] = {1, 2, 3, 4};
  int a = __VERIFIER_nondet_int(), b = __VERIFIER_nondet_int();
  if (b < 0 || b > 3) return 0;
  int safe = table[b];
  if (a < 0 || a > 100 || a * 2 != 8) return 0;
  return pick(table, a) + safe;
}
