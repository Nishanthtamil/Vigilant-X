/* Escalation (tests/test_escalate_integration.py). SAFE: holds in every calling
   context. OPEN: must not be called safe without --closed-program. BUG: never. */
#include <stdlib.h>
static int a[4];
static int get(int i) { return a[i]; }            /* SAFE */
static int get_bad(int i) { return a[i]; }        /* BUG */
static int deep2(int i) { return a[i]; }          /* SAFE */
static int deep1(int i) { return deep2(i); }
static int uncalled(int i) { return a[i]; }       /* BUG */
static int taken(int i) { return a[i]; }          /* BUG */
static int rec(int i, int n) { return n <= 0 ? 0 : a[i] + rec(i, n - 1); } /* SAFE */
int exported(int i) { return a[i]; }              /* OPEN */
static void at_scope_end(int *p) { a[*p] = 1; }        /* BUG */
static int aliased(int i) { return a[i]; }        /* BUG */
int other_name(int i) __attribute__((alias("aliased")));
static int from_ctor(int i) { return a[i]; }      /* BUG */
__attribute__((constructor)) static void setup(void) { a[0] = from_ctor(9); }
int (*table[1])(int) = {taken};
int user(int k) {
  if (k < 0 || k > 3) return 0;
  return get(k) + get_bad(k) + deep1(k) + taken(k) + rec(k, 2) + aliased(k) + from_ctor(k);
}
int user2(int k) { return get(2) + get_bad(k); }
void scoped(void) { __attribute__((cleanup(at_scope_end))) int v = 7; int w = 1; at_scope_end(&w); (void)v; }
int main(void) { return exported(3) + user(1) + user2(5); }
