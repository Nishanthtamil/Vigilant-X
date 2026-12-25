/* Ways to name the function in a call. ESBMC 8.8.0 drops a call whose callee is
 * a comma expression, with everything the callee does, and reports nothing
 * (measured 2026-12-25; 17 other shapes are followed). Annotations: see libc.c. */
static int where;
static void set(void) { where = 5; }
static void same(void) { where = 5; }

int callee_comma(int c) {
  int a[2] = {0};
  where = 0;
  ((void)c, set)();
  return a[where]; /* BUG: out-of-bounds */
}
int callee_comma_nested(int c) {
  int a[2] = {0};
  where = 0;
  (c ? set : (c++, same))();
  return a[where]; /* BUG: out-of-bounds */
}
int callee_comma_cast(int c) {
  int a[2] = {0};
  where = 0;
  ((void (*)(void))(c, *set))();
  return a[where]; /* BUG: out-of-bounds */
}
int callee_plain(int c) {
  int a[6] = {c};
  where = 0;
  (*set)();
  return a[where]; /* SAFE: out-of-bounds */
}
