int g(int i) {
  int a[4] = {0};
  if (i < 0 || i >= 4) return 0;
  return a[i];
}
int main(void) { int i; return g(i); }
