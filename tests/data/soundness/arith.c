#include <stdlib.h>
/* Arithmetic, uninitialised reads, sub-object bounds. Annotations: see libc.c. */
struct pair {
  char b[4];
  char tail[60];
};
int g;

int div_overflow(int a, int b) {
  if (b == 0) return 0;
  return a / b + 1; /* BUG: signed-overflow */
}
int rem_overflow(int a, int b) {
  if (b == 0) return 0;
  return a % b; /* BUG: signed-overflow */
}
int div_zero(int a, int b) {
  return a / b; /* BUG: div-by-zero */
}
int div_ok(int a) {
  return a / 2; /* SAFE: div-by-zero, signed-overflow */
}
int neg_overflow(int a) {
  return -a; /* BUG: signed-overflow */
}
int add_overflow(int a) {
  return a + 1; /* BUG: signed-overflow */
}
int mul_overflow(int a, int b) {
  return a * b; /* BUG: signed-overflow */
}
int inc_overflow(int a) {
  a++; /* BUG: signed-overflow */
  return a;
}
long long long_overflow(long long a) {
  return a - 2; /* BUG: signed-overflow */
}
int add_ok(int a) {
  if (a > 100 || a < 0) return 0;
  return a + 1; /* SAFE: signed-overflow */
}
int shift_count(int n) {
  return 1 << n; /* BUG: invalid-shift */
}
int shift_right_count(int n) {
  return 1 >> n; /* BUG: invalid-shift */
}
int shift_negative_base(int a) {
  return a << 1; /* BUG: invalid-shift */
}
int shift_base_overflow(void) {
  int x = 0x7fffffff;
  return x << 4; /* BUG: invalid-shift */
}
int shift_ok(int n) {
  if (n < 0 || n > 8) return 0;
  return 1 << n; /* SAFE: invalid-shift */
}
int uninit(void) {
  int x;
  return x; /* BUG: uninit-read */
}
int uninit_copy(void) {
  int x;
  int y = x; /* BUG: uninit-read */
  return y;
}
int uninit_branch(int c) {
  int x;
  if (c) x = 1;
  return x; /* BUG: uninit-read */
}
int uninit_ok(void) {
  int x;
  x = 1;
  return x; /* SAFE: uninit-read */
}
int member_array(int i) {
  struct pair p = {{0}, {0}};
  if (i < 0 || i > 40) return 0;
  return p.b[i]; /* BUG: out-of-bounds */
}
int inner_dimension(int i) {
  int m[4][4] = {{0}};
  if (i < 0 || i > 15) return 0;
  return m[0][i]; /* BUG: out-of-bounds */
}
int global_index(void) {
  int a[4] = {0};
  return a[g]; /* BUG: out-of-bounds */
}
int two_on_a_line(int i) {
  int a[4] = {0}, b[4] = {0};
  if (i < 0 || i > 4) return 0;
  return a[0] + b[i]; /* BUG: out-of-bounds */
}
int long_loop(void) {
  int a[100];
  for (int i = 0; i <= 100; i++)
    a[i] = 0; /* DEEP: out-of-bounds */
  return a[0];
}
int abs_overflow(int a, int b) {
  if (b > 9 || b < 0) return 0;
  return abs(a); /* BUG: signed-overflow */
}
