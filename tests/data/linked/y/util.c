static int pick(int i) {
  int a[4] = {0};
  return a[i]; /* SAFE */
}
int fy(void) { return pick(1); }
