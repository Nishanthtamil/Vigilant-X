/* What a domain that relates variables could get wrong, and what it must prove. */

int below(int i, int n) {            /* i < n does not say i < 8 */
  int a[8] = {0};
  if (i >= 0 && i < n) return a[i];  /* BUG: out-of-bounds */
  return 0;
}

int below_known(int i, int n) {
  int a[8] = {0};
  if (n <= 8 && i >= 0 && i < n) return a[i];  /* SAFE: out-of-bounds */
  return 0;
}

int one_too_far(int i, int n) {
  int a[8] = {0};
  if (n <= 8 && i >= 0 && i <= n) return a[i];  /* BUG: out-of-bounds */
  return 0;
}

int wraps_below_zero(unsigned n) {   /* n - 1 >= n for n = 0 */
  int a[8] = {0};
  if (n > 8) return 0;
  return a[n - 1];                   /* BUG: out-of-bounds */
}

int sum_wraps(unsigned i, unsigned n) {   /* i + n <= 8 does not say i <= 8 */
  int a[8] = {0};
  if (i + n <= 8 && n > 0) return a[i];   /* BUG: out-of-bounds */
  return 0;
}

int difference_known(unsigned i, unsigned j) {   /* i is in j..j+3 */
  int a[8] = {0};
  if (j <= 4 && i - j < 4) return a[i];          /* SAFE: out-of-bounds */
  return 0;
}

int difference_too_far(unsigned i, unsigned j) {   /* i = j = 4 */
  int a[8] = {0};
  if (j <= 4 && j - i < 4) return a[i + 4];      /* BUG: out-of-bounds */
  return 0;
}

int narrowed(int n) {                /* (signed char)n <= 8 says nothing of n */
  int a[8] = {0};
  signed char c = (signed char)n;
  if (c >= 0 && c < 8) return a[n];  /* BUG: out-of-bounds */
  return 0;
}

int sign_changes(int n) {            /* n < 8 holds for n = -1 */
  int a[8] = {0};
  unsigned u = (unsigned)n;
  if (n < 8) return a[u];            /* BUG: out-of-bounds */
  return 0;
}

int changed_later(int i, int n, int more) {   /* the relation is of the old n */
  int a[8] = {0};
  if (n > 8 || i < 0 || i >= n) return 0;
  i += more & 1;
  return a[i];                       /* BUG: out-of-bounds */
}

int changed_through_pointer(int i, int n) {
  int a[8] = {0};
  int *p = &i;
  if (n > 8 || i < 0 || i >= n) return 0;
  *p = n;
  return a[i];                       /* BUG: out-of-bounds */
}

int loop_past(int n) {               /* i == n after the loop */
  int a[8] = {0};
  int i;
  if (n < 0 || n > 8) return 0;
  for (i = 0; i < n; i++) a[i] = i;  /* SAFE: out-of-bounds */
  return a[i];                       /* BUG: out-of-bounds */
}

int two_counters(int n) {            /* j runs twice as fast */
  int a[8] = {0};
  int i, j = 0;
  if (n < 0 || n > 8) return 0;
  for (i = 0; i < n; i++) {
    a[j] = i;                        /* BUG: out-of-bounds */
    j += 2;
  }
  return 0;
}
