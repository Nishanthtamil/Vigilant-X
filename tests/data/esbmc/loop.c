int h(unsigned n) {
  int a[4] = {0}; int s = 0;
  for (unsigned j = 0; j < n && j < 4; j++) s += a[j] & 1;
  return s;
}
int main(void) { unsigned n; return h(n); }
