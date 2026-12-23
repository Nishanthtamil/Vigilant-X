#include <stdlib.h>
int f(int i, int x) {
  int a[4];
  a[0] = 1;
  int s = x + 1;
  return a[i] + s;
}
int main(void) { int i, x; return f(i, x); }
