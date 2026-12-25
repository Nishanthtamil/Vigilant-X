static int pick(int i) {
  int a[4] = {0};
  return a[i]; /* BUG */
}
int fx(void) { return pick(9); }
