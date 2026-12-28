/* Library models for ESBMC (vigilant/engines/libc.py lists what is modelled).
 *
 * Each model does to memory at least what the real function may do: it touches
 * every byte the function requires to be valid, writes arbitrary values
 * wherever the function writes, and returns an arbitrary value. A bad argument
 * therefore fails a check inside the model. What a model cannot judge fails
 * too (vx_give_up, which voids every check of the function under analysis), so
 * the result is UNKNOWN, never "safe".
 *
 * Models exist only where ESBMC 8.8's own are missing or were measured to miss
 * a violation (2026-12-25): sscanf ignores bad destinations and sources, write
 * does not read its buffer, errno never changes, ctype functions accept any
 * int, sprintf misses an overflow by %g, vsnprintf checks nothing, realloc to a
 * size that may be 0 leaves the old block alive when it returns NULL. scanf and
 * printf functions are intercepted by name, so they are renamed (-D); so is
 * realloc, whose model calls ESBMC's own for every other size.
 * Every function here needs a violation in tests/data/soundness/stubs.c.
 *
 * Contiguous buffers are checked at both ends: an object has no holes. */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <wchar.h>

/* Not from <sys/socket.h>: it needs system headers that are missing for -m32,
 * and then no model at all could be used there. */
typedef __PTRDIFF_TYPE__ ssize_t;
typedef unsigned int socklen_t;
struct sockaddr;

/* No body: ESBMC returns an arbitrary value. */
int __vx_nd_int(void);
long __vx_nd_long(void);
double __vx_nd_double(void);

void __ESBMC_havoc_object(void *);

static void vx_give_up(void) { *(volatile int *)0 = 0; }

/* On 32-bit targets ESBMC 8.8.0 reads 0 from a va_list that another function
 * passes (measured 2026-12-27), and `long` has not the size of `long long`. */
#define VX_VARARGS_WORK (sizeof(long) == 8)

static void vx_readable(const void *p, size_t n) {
  if (n) {
    volatile char c = ((const char *)p)[0];
    c = ((const char *)p)[n - 1];
  }
}

static void vx_havoc(void *p, size_t n) {
  if (n) {
    ((char *)p)[0] = 0;
    ((char *)p)[n - 1] = 0;
    __ESBMC_havoc_object(p);
  }
}

static void vx_string(const char *s) { while (*s) s++; }
static void vx_wstring(const wchar_t *s) { while (*s) s++; }

/* errno: any library call may have set it, so every use sees any value. */
int *__errno_location(void) {
  static int e;
  e = __vx_nd_int();
  return &e;
}

/* ── memory ── */
#undef realloc
void *malloc(size_t);
void *realloc(void *, size_t);
void free(void *);
/* realloc(p, 0): glibc frees p and returns NULL, others return a new empty block. */
void *__vx_realloc(void *p, size_t n) {
  if (p && n == 0) {
    free(p);
    return malloc(0);
  }
  return realloc(p, n);
}

/* ── input and output ── */
#undef getc
#undef feof
#undef ferror
ssize_t write(int fd, const void *p, size_t n) { vx_readable(p, n); return __vx_nd_long(); }
ssize_t send(int fd, const void *p, size_t n, int f) { vx_readable(p, n); return __vx_nd_long(); }
size_t fwrite(const void *p, size_t s, size_t n, FILE *f) {
  vx_readable(p, s * n);
  size_t r = __vx_nd_long();
  return r <= n ? r : n;
}
ssize_t recv(int fd, void *p, size_t n, int f) {
  ssize_t r = __vx_nd_long();
  vx_havoc(p, n);
  return r >= -1 && (r < 0 || (size_t)r <= n) ? r : -1;
}
int accept(int fd, struct sockaddr *addr, socklen_t *len) {
  if (addr) {
    vx_havoc(addr, *len);
    *len = __vx_nd_int();
  }
  return __vx_nd_int();
}
int bind(int fd, const struct sockaddr *addr, socklen_t len) {
  vx_readable(addr, len);
  return __vx_nd_int();
}
int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  vx_readable(addr, len);
  return __vx_nd_int();
}
int close(int fd) { return __vx_nd_int(); }
int socket(int a, int b, int c) { return __vx_nd_int(); }
int listen(int a, int b) { return __vx_nd_int(); }
#if __SIZEOF_LONG__ == 8   /* else off_t has either width; no body: an arbitrary off_t */
long lseek(int fd, long o, int w) { return __vx_nd_long(); }
long lseek64(int fd, long o, int w) { return __vx_nd_long(); }
#endif
int unlink(const char *path) { vx_string(path); return __vx_nd_int(); }
void perror(const char *s) { if (s) vx_string(s); }
int open(const char *path, int flags, ...) { vx_string(path); return __vx_nd_int(); }
unsigned inet_addr(const char *s) { vx_string(s); return __vx_nd_int(); }

static FILE vx_file;
FILE *fopen(const char *path, const char *mode) {
  vx_string(path);
  vx_string(mode);
  return __vx_nd_int() ? &vx_file : (FILE *)0;
}
int fclose(FILE *f) { vx_readable(f, 1); return __vx_nd_int(); }
int fileno(FILE *f) { return __vx_nd_int(); }
int fgetc(FILE *f) { return __vx_nd_int(); }
int getc(FILE *f) { return __vx_nd_int(); }
int feof(FILE *f) { return __vx_nd_int(); }
int ferror(FILE *f) { return __vx_nd_int(); }
int fflush(FILE *f) { return __vx_nd_int(); }

/* ── strings the library owns ── */
char *strerror(int e) {
  static char s[64];          /* assumption: messages are shorter than 64 */
  __ESBMC_havoc_object(s);
  s[sizeof s - 1] = 0;
  return s;
}

#if __SIZEOF_LONG__ == 8   /* else <locale.h> may be missing; no body: an arbitrary pointer */
#include <locale.h>
/* Every string is the same one: a program must not write to any (C17 7.11.2.1p8).
 * Only decimal_point cannot be empty. Assumption: they are shorter than 16. */
struct lconv *localeconv(void) {
  static struct lconv l;
  static char point[16], s[16];
  __ESBMC_havoc_object(point);
  __ESBMC_havoc_object(s);
  __ESBMC_havoc_object(&l);
  if (!point[0]) point[0] = '.';
  point[sizeof point - 1] = s[sizeof s - 1] = 0;
  l.decimal_point = point;
  l.thousands_sep = l.grouping = l.int_curr_symbol = l.currency_symbol = l.mon_decimal_point =
      l.mon_thousands_sep = l.mon_grouping = l.positive_sign = l.negative_sign = s;
  return &l;
}
#endif

long time(long *t) {
  long r = __vx_nd_long();
  if (t) *t = r;
  return r;
}

/* ── ctype: the argument must be EOF or an unsigned char (C17 7.4p1). glibc
      also allows -128..-1, reading a table of 384 entries. ── */
static int vx_ctype(int c) {
  static const char table[384];
  volatile char x = table[c + 128];
  return __vx_nd_int();
}
/* What the macros tolower() and toupper() index, from -128 to 255. */
static int vx_case[384];
static const int *vx_case_at;
static const int **vx_case_loc(void) {
  __ESBMC_havoc_object(vx_case);
  vx_case_at = vx_case + 128;
  return &vx_case_at;
}
const int **__ctype_tolower_loc(void) { return vx_case_loc(); }
const int **__ctype_toupper_loc(void) { return vx_case_loc(); }
#define VX_CTYPE(name) int name(int c) { return vx_ctype(c); }
#undef isalnum
#undef isalpha
#undef iscntrl
#undef isdigit
#undef isgraph
#undef islower
#undef isprint
#undef ispunct
#undef isspace
#undef isupper
#undef isxdigit
VX_CTYPE(isalnum) VX_CTYPE(isalpha) VX_CTYPE(iscntrl) VX_CTYPE(isdigit) VX_CTYPE(isgraph)
VX_CTYPE(islower) VX_CTYPE(isprint) VX_CTYPE(ispunct) VX_CTYPE(isspace) VX_CTYPE(isupper)
VX_CTYPE(isxdigit)

/* ── scanf: destinations by conversion. `%s` and `%[` without a width may write
      any number of bytes. ── */
#define VX_SCAN(NAME, CHAR)                                                             \
  static int NAME(const CHAR *f, va_list ap) {                                          \
    for (; *f; f++) {                                                                   \
      if (*f != '%') continue;                                                          \
      if (!VX_VARARGS_WORK) vx_give_up();                                               \
      f++;                                                                              \
      if (*f == '%') continue;                                                          \
      int skip = 0, longs = 0, halves = 0;                                              \
      size_t width = 0;                                                                 \
      if (*f == '*') { skip = 1; f++; }                                                 \
      while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');                 \
      while (*f == 'l') { longs++; f++; }                                               \
      while (*f == 'h') { halves++; f++; }                                              \
      if (*f == 'd' || *f == 'i' || *f == 'u' || *f == 'x' || *f == 'X' || *f == 'o') { \
        if (skip) continue;                                                             \
        if (longs) *va_arg(ap, long *) = __vx_nd_long();                                \
        else if (halves == 2) *va_arg(ap, char *) = __vx_nd_int();                      \
        else if (halves) *va_arg(ap, short *) = __vx_nd_int();                          \
        else *va_arg(ap, int *) = __vx_nd_int();                                        \
      } else if (*f == 'f' || *f == 'g' || *f == 'e') {                                 \
        if (skip) continue;                                                             \
        if (longs) *va_arg(ap, double *) = __vx_nd_double();                            \
        else *va_arg(ap, float *) = __vx_nd_double();                                   \
      } else if (*f == 's' && !longs && !halves && sizeof(CHAR) == 1) {                 \
        if (skip) continue;                                                             \
        if (!width) vx_give_up();                                                       \
        char *s = va_arg(ap, char *);                                                   \
        vx_havoc(s, width + 1);                                                         \
        s[width] = 0;                                                                   \
      } else {                                                                          \
        vx_give_up();                                                                   \
      }                                                                                 \
    }                                                                                   \
    return __vx_nd_int();                                                               \
  }
VX_SCAN(vx_scan, char)
VX_SCAN(vx_wscan, wchar_t)

/* The result is at most the number of conversions, but may be EOF. */
#define VX_CALL(SCAN)      \
  va_list ap;              \
  va_start(ap, f);         \
  int r = SCAN(f, ap);     \
  va_end(ap);              \
  return r
int __vx_sscanf(const char *s, const char *f, ...) { vx_string(s); VX_CALL(vx_scan); }
int __vx_fscanf(FILE *s, const char *f, ...) { VX_CALL(vx_scan); }
int __vx_scanf(const char *f, ...) { VX_CALL(vx_scan); }
int __vx_swscanf(const wchar_t *s, const wchar_t *f, ...) { vx_wstring(s); VX_CALL(vx_wscan); }

/* ── strtod: *end is somewhere in s. ESBMC's own model rarely finishes. ── */
static size_t vx_length(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}
#define VX_STRTOF(NAME, TYPE)                     \
  TYPE NAME(const char *s, char **end) {          \
    size_t n = vx_length(s), k = __vx_nd_long();  \
    if (end) *end = (char *)s + (k <= n ? k : n); \
    return __vx_nd_double();                      \
  }
VX_STRTOF(strtod, double)
VX_STRTOF(strtof, float)
double atof(const char *s) { vx_string(s); return __vx_nd_double(); }

/* ── printf into a buffer: the longest output the format allows. `%s` arguments
      are read up to their end or precision. ── */
#define VX_MAX(a, b) ((a) > (b) ? (a) : (b))
static size_t vx_format(const char *f, va_list ap) {
  size_t total = 0;
  for (; *f; f++) {
    if (*f != '%') { total++; continue; }
    if (!VX_VARARGS_WORK) vx_give_up();
    f++;
    if (*f == '%') { total++; continue; }
    size_t width = 0, prec = 0, len = 0;
    int has_prec = 0, wide = 0;
    while (*f == '-' || *f == '+' || *f == ' ' || *f == '#' || *f == '0') f++;
    if (*f == '*') {
      int w = va_arg(ap, int);
      if (w == -2147483647 - 1) vx_give_up();
      width = w < 0 ? -w : w;
      f++;
    }
    while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
    if (*f == '.') {
      f++;
      has_prec = 1;
      if (*f == '*') {
        int p = va_arg(ap, int);
        has_prec = p >= 0;
        prec = p < 0 ? 0 : p;
        f++;
      }
      while (*f >= '0' && *f <= '9') prec = prec * 10 + (*f++ - '0');
    }
    while (*f == 'h') f++;
    while (*f == 'l' || *f == 'z' || *f == 'j' || *f == 't') { wide = 1; f++; }
    if (*f == 'd' || *f == 'i' || *f == 'u' || *f == 'x' || *f == 'X' || *f == 'o') {
      if (wide) (void)va_arg(ap, long);
      else (void)va_arg(ap, int);
      /* 22 octal digits, or the precision; sign or 0x */
      len = VX_MAX(prec, *f == 'o' ? (wide ? 22 : 11) : *f == 'x' || *f == 'X'
                             ? (wide ? 16 : 8) : (wide ? 20 : 10)) +
            (*f == 'x' || *f == 'X' ? 2 : 1);
    } else if (*f == 'c' && !wide) {
      (void)va_arg(ap, int);
      len = 1;
    } else if (*f == 's' && !wide) {
      const char *s = va_arg(ap, const char *);
      while ((!has_prec || len < prec) && s[len]) len++;
    } else if (*f == 'p') {
      (void)va_arg(ap, void *);
      len = 18;
    } else if ((*f == 'g' || *f == 'G' || *f == 'e' || *f == 'E' || *f == 'f') && !wide) {
      (void)va_arg(ap, double);
      if (!has_prec) prec = 6;
      /* -d.ddde+308; %g has one digit less; %f of DBL_MAX has 309 digits */
      len = prec + (*f == 'f' ? 311 : 8);
      if ((*f == 'g' || *f == 'G') && prec > 0) len--;
    } else {
      vx_give_up();
    }
    total += VX_MAX(width, len);
  }
  return total;
}

static int vx_print(char *out, size_t n, const char *f, va_list ap) {
  size_t max = vx_format(f, ap);
  size_t stored = n == 0 ? 0 : max < n ? max + 1 : n;
  if (max > 2147483647) vx_give_up();
  if (stored) {
    vx_havoc(out, stored);
    out[stored - 1] = 0;
  }
  int r = __vx_nd_int();
  if (r < -1 || r > (int)max) r = max;
  if (r >= 0 && (size_t)r < stored) out[r] = 0;
  return r;
}
int __vx_sprintf(char *out, const char *f, ...) {
  va_list ap;
  va_start(ap, f);
  int r = vx_print(out, (size_t)-1, f, ap);
  va_end(ap);
  return r;
}
int __vx_snprintf(char *out, size_t n, const char *f, ...) {
  va_list ap;
  va_start(ap, f);
  int r = vx_print(out, n, f, ap);
  va_end(ap);
  return r;
}
int __vx_vsnprintf(char *out, size_t n, const char *f, va_list ap) {
  return vx_print(out, n, f, ap);
}
int __vx_vsprintf(char *out, const char *f, va_list ap) {
  return vx_print(out, (size_t)-1, f, ap);
}
