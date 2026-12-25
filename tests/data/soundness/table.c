/* Calls through constant tables of functions. The only functions such a call can
 * reach are in the initialiser, and ESBMC follows it. Annotations: see libc.c. */
static int at;
static int to_zero(int x) { at = 0; return x; }
static int to_one(int x) { at = 1; return x; }
static int to_five(int x) { at = 5; return x; }
typedef struct { int k; int (*fn)(int); } row;
static const row rows[3] = {{0, to_zero}, {1, to_one}, {2, to_five}};
static int (*const plain[2])(int) = {to_zero, to_one};
static row changeable[2] = {{0, to_zero}, {1, to_one}};

int table_bad(unsigned i) {
  int a[2] = {0};
  if (i > 2) return 0;
  (*(rows[i].fn))(1);
  return a[at]; /* BUG: out-of-bounds */
}
int table_ok(unsigned i) {
  int a[6] = {0};
  if (i > 2) return 0;
  (*(rows[i].fn))(1);
  return a[at]; /* SAFE: out-of-bounds */
}
int table_plain(unsigned i) {
  int a[2] = {0};
  if (i > 1) return 0;
  plain[i](1);
  return a[at]; /* SAFE: out-of-bounds */
}
int table_past_end(unsigned i) {
  return rows[i].fn(1); /* BUG: out-of-bounds */
}
void change(void) { changeable[0].fn = to_five; }
int table_not_const(void) {
  int a[2] = {0};
  changeable[0].fn(1);
  return a[at]; /* BUG: out-of-bounds */
}
