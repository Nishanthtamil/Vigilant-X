/* Where a check is reported. ESBMC puts it on some line of the statement, not
 * always the first, so each function has a violation next to a safe access of
 * the same kind. Annotations: see libc.c. */
#define GET(p, i) ((p)[(i)])
#define SET_TWO(p, i) \
  do { \
    (p)[0] = 1; \
    (p)[(i)] = 2; \
  } while (0)
#define RUN(...) __VA_ARGS__

static int second(int a, int b) { return b + a * 0; }

int line_return(unsigned i) {
  int a[4] = {0};
  a[0] = 1; /* SAFE: out-of-bounds */
  return
      a[1] +
      a[i]; /* BUG: out-of-bounds */
}
int line_decl(unsigned i) {
  int a[4] = {0};
  int x = 0,
      y = a[1],
      z = a[i]; /* BUG: out-of-bounds */
  a[2] = 0; /* SAFE: out-of-bounds */
  return x + (y ^ z ^ a[2]) * 0;
}
int line_while(unsigned i) {
  int a[4] = {0}, n = 0;
  a[0] = 1; /* SAFE: out-of-bounds */
  while (n < 2 &&
         a[i] == 0) { /* BUG: out-of-bounds */
    n++;
    i = 1;
  }
  return n;
}
int line_while_call(unsigned i) {
  int a[4] = {0}, n = 0;
  a[0] = 1; /* SAFE: out-of-bounds */
  while (second(
             n++,
             a[i++]) == 0) { /* BUG: out-of-bounds */
    if (n > 2)
      break;
    a[1] = 0;
  }
  return n;
}
int line_for(unsigned i) {
  int a[4] = {0}, n = 0;
  for (int k = 0;
       k < 2;
       k++,
           n ^= a[i]) { /* BUG: out-of-bounds */
    if (k)
      continue;
    a[1] = 1;
  }
  a[2] = 0; /* SAFE: out-of-bounds */
  return n;
}
int line_for_condition(unsigned i) {
  int a[4] = {0}, n = 0;
  for (int k = a[0];
       k < 2 &&
       a[i + (unsigned)k] == 0; /* BUG: out-of-bounds */
       k++)
    n = 1;
  a[2] = 0; /* SAFE: out-of-bounds */
  return n;
}
int line_do(unsigned i) {
  int a[4] = {0}, n = 0;
  do {
    a[1] = 1;
    n++;
  } while (n < 2 &&
           a[i]); /* BUG: out-of-bounds */
  a[2] = 0; /* SAFE: out-of-bounds */
  return n;
}
int line_if(unsigned i) {
  int a[4] = {0};
  if (i == 7 ||
      a[i]) /* BUG: out-of-bounds */
    return a[0]; /* SAFE: out-of-bounds */
  else if (i < 4 &&
           a[i + 1]) /* BUG: out-of-bounds */
    return a[1]; /* SAFE: out-of-bounds */
  return 0;
}
int line_if_call(unsigned i) {
  int a[4] = {0};
  if (second(
          1,
          second(2,
                 a[i])) || /* BUG: out-of-bounds */
      i)
    a[2] = 1; /* SAFE: out-of-bounds */
  return 0;
}
int line_switch(unsigned i) {
  int a[4] = {0};
  switch (
      a[i]) { /* BUG: out-of-bounds */
  case 1:
    a[0] = 1; /* SAFE: out-of-bounds */
    break;
  case 2:
  default:
    i =
        (unsigned)a[i + 1]; /* BUG: out-of-bounds */
  }
  return 0;
}
int line_macro(unsigned i) {
  int a[4] = {0};
  int r = GET(a, /* BUG: out-of-bounds */
              i);
  SET_TWO(a, i); /* BUG: out-of-bounds */
  RUN(a[1] = 1;
      a[i] = 2;
      a[2] = 3;)
  a[2] = 0; /* SAFE: out-of-bounds */
  return r;
}
int line_ternary(unsigned i) {
  int a[4] = {0};
  int r;
  r = i < 5 ?
      a[i] : /* BUG: out-of-bounds */
      a[0];
  a[2] = 0; /* SAFE: out-of-bounds */
  return r;
}
int line_statement_expression(unsigned i) {
  int a[4] = {0};
  int r = 5 ^ ({
    int q = a[1];
    q ^= 1;
    a[i]; /* BUG: out-of-bounds */
  });
  a[2] = 0; /* SAFE: out-of-bounds */
  return r;
}
int line_call(unsigned i) {
  int a[4] = {0};
  int r;
  a[2] = 0; /* SAFE: out-of-bounds */
  r = second(
      a[1],
      second(2,
             a[i])); /* BUG: out-of-bounds */
  return r;
}
int line_comma(unsigned i) {
  static const int t[2] = {1, 2};
  int a[4] = {0};
  int x = i == 1 ||
          (i = (unsigned)a[1],
           t[i + 2]); /* BUG: out-of-bounds */
  a[2] = 0; /* SAFE: out-of-bounds */
  return x;
}
int line_initialiser(unsigned i) {
  struct { int v[3]; int w; } q;
  int a[4] = {0};
  __typeof__(q) s = {
      {1,
       a[i], /* BUG: out-of-bounds */
       3},
      a[1]};
  a[2] = 0; /* SAFE: out-of-bounds */
  return s.w;
}
int line_label(unsigned i) {
  int a[4] = {0};
  if (i == 9) goto out;
  a[0] = 1; /* SAFE: out-of-bounds */
out:
  a[1] =
      a[i]; /* BUG: out-of-bounds */
  return 0;
}
int line_nested(unsigned i) {
  int a[4] = {0};
  for (int k = 0; k < 2; k++) {
    while (i > 1)
      if (a[i]) /* BUG: out-of-bounds */
        i = 0;
      else
        i = (unsigned)a[2]; /* SAFE: out-of-bounds */
    a[k] = 1; /* SAFE: out-of-bounds */
  }
  return 0;
}
int line_arithmetic(int i, int j) {
  int r = 3;
  r = r
      + 4; /* SAFE: signed-overflow */
  r = r ^
      (i
       + j) ^ /* BUG: signed-overflow */
      (i
       / j) ^ /* BUG: div-by-zero, signed-overflow */
      (i
       << j); /* BUG: invalid-shift */
  r = 9
      / 3; /* SAFE: div-by-zero */
  r = 1
      << 3; /* SAFE: invalid-shift */
  return r;
}
