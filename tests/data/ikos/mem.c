#include <stdlib.h>
int k(int *p, int c) {
  int *q = malloc(sizeof(int));
  if (c) free(q);
  free(q);
  return *p << c;
}
int main(void) { int *p; int c; return k(p, c); }
