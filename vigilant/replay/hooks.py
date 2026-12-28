"""
vigilant/replay/hooks.py
────────────────────────
C code linked into the fuzzing binary, so that one run finds many bugs.

libFuzzer stops at its first crash. Here an error saves its input, by the place
in the project where it was seen, and the run goes on with the next input.
Nothing here is evidence: a saved input is only a proposal that runner.py runs
again, on a build and in a fresh process without any of this.

A replay stops at its first report, so what an input does after its first memory
error is not worth knowing, and it could damage the fuzzer. The input is left
there, by a jump out of the target, and what it allocated is freed. Arithmetic
errors (shift, signed overflow) count apart and do not end an input, because the
replay can check memory alone.

The linker sends the calls that the compiler makes at a failed check to the
functions here (`--wrap`). That also saves the 0.1 ms a sanitizer report takes:
fuzzing old libexif versions got 4 to 7 times as fast (measured 2026-12-28).
"""

HANG_S = 1          # CPU seconds after which an input is given up
PER_SITE = 3        # inputs saved per place: the first may not replay

# The project's objects are linked between these two, so that an address tells
# whether it is the project's code (the sanitizer runtime is in the same binary).
FIRST = "void vx_begin(void) {}\n"
LAST = "void vx_end(void) {}\n"

_SIZES = ("1", "2", "4", "8", "16")
WRAPPED = [
    "LLVMFuzzerTestOneInput", "abort", "exit", "__assert_fail",
    *(f"__asan_report_{access}{size}_noabort" for access in ("load", "store")
      for size in (*_SIZES, "_n")),
    "__asan_memcpy", "__asan_memmove", "__asan_memset",
    *(f"__ubsan_handle_{check}" for check in (
        "out_of_bounds", "type_mismatch_v1", "divrem_overflow", "shift_out_of_bounds",
        "add_overflow", "sub_overflow", "mul_overflow", "negate_overflow")),
]

HOOKS = r"""
#define _GNU_SOURCE
#include <execinfo.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

void vx_begin(void);
void vx_end(void);
int __real_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
void __sanitizer_set_report_fd(void *fd);
int __sanitizer_install_malloc_and_free_hooks(void (*allocated)(const volatile void *, size_t),
                                              void (*freed)(const volatile void *));
void *__asan_region_is_poisoned(void *begin, size_t size);

enum { SITES = 1024, FRAMES = 128, LIVE = 1 << 14, PROBES = 16 };
static struct { uintptr_t at; int saved; } sites[SITES];
static struct { uintptr_t block; unsigned long owner; } live[LIVE];
static const uint8_t *input;        /* 0 while the target does not run */
static size_t length;
static unsigned long number;        /* of the input */
static int memory, arithmetic;      /* whether this input had such an error */
static sigjmp_buf target;
static struct sigaction before_segv, before_fpe;
static timer_t timer;

static void save(char group, uintptr_t at) {
  unsigned i = 0;
  while (i < SITES && sites[i].saved && sites[i].at != at) i++;
  if (i == SITES || sites[i].saved == PER_SITE) return;
  sites[i].at = at;
  char name[64];
  snprintf(name, sizeof name, "site-%c-%lx-%d", group, (unsigned long)at, sites[i].saved++);
  int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return;
  for (size_t done = 0; done < length;) {
    ssize_t n = write(fd, input + done, length - done);
    if (n <= 0) break;
    done += (size_t)n;
  }
  close(fd);
}

static int is_project(uintptr_t at) {
  return (uintptr_t)vx_begin <= at && at < (uintptr_t)vx_end;
}

/* Blocks of this input. One that finds no room is not freed: that only leaks. */
static void on_malloc(const volatile void *block, size_t size) {
  (void)size;
  if (!input || !block) return;
  uintptr_t p = (uintptr_t)block;
  for (unsigned i = 0; i < PROBES; i++) {
    unsigned at = (unsigned)((p >> 4) + i) % LIVE;
    if (live[at].block && live[at].owner == number) continue;
    live[at].block = p;
    live[at].owner = number;
    return;
  }
}

static void on_free(const volatile void *block) {
  if (!input || !block) return;
  uintptr_t p = (uintptr_t)block;
  for (unsigned i = 0; i < PROBES; i++) {
    unsigned at = (unsigned)((p >> 4) + i) % LIVE;
    if (live[at].block == p && live[at].owner == number) {
      live[at].block = 0;
      return;
    }
  }
}

static void leave(void) {
  siglongjmp(target, 1);
}

/* Only called from the project's code, where no lock of libc is held. */
static void memory_error(uintptr_t at) {
  if (!input) return;
  if (!memory++) save('m', at);
  leave();
}

#define HERE ((uintptr_t)__builtin_return_address(0))
#define REPORT(name) \
  void __wrap___asan_report_##name##_noabort(uintptr_t address) { \
    (void)address; memory_error(HERE); \
  }
#define REPORT_N(name) \
  void __wrap___asan_report_##name##_n_noabort(uintptr_t address, size_t size) { \
    (void)address; (void)size; memory_error(HERE); \
  }
REPORT(load1) REPORT(load2) REPORT(load4) REPORT(load8) REPORT(load16) REPORT_N(load)
REPORT(store1) REPORT(store2) REPORT(store4) REPORT(store8) REPORT(store16) REPORT_N(store)

#define UBSAN_MEMORY(name) void __wrap___ubsan_handle_##name(void) { memory_error(HERE); }
#define UBSAN_ARITHMETIC(name) \
  void __wrap___ubsan_handle_##name(void) { if (input && !arithmetic++) save('a', HERE); }
UBSAN_MEMORY(out_of_bounds) UBSAN_MEMORY(type_mismatch_v1) UBSAN_MEMORY(divrem_overflow)
UBSAN_ARITHMETIC(shift_out_of_bounds) UBSAN_ARITHMETIC(add_overflow)
UBSAN_ARITHMETIC(sub_overflow) UBSAN_ARITHMETIC(mul_overflow) UBSAN_ARITHMETIC(negate_overflow)

static int is_bad(const void *block, size_t size) {
  return size && __asan_region_is_poisoned((void *)block, size) != 0;
}
void *__real___asan_memcpy(void *to, const void *from, size_t size);
void *__real___asan_memmove(void *to, const void *from, size_t size);
void *__real___asan_memset(void *to, int byte, size_t size);
void *__wrap___asan_memcpy(void *to, const void *from, size_t size) {
  if (is_bad(from, size) || is_bad(to, size)) memory_error(HERE);
  return __real___asan_memcpy(to, from, size);
}
void *__wrap___asan_memmove(void *to, const void *from, size_t size) {
  if (is_bad(from, size) || is_bad(to, size)) memory_error(HERE);
  return __real___asan_memmove(to, from, size);
}
void *__wrap___asan_memset(void *to, int byte, size_t size) {
  if (is_bad(to, size)) memory_error(HERE);
  return __real___asan_memset(to, byte, size);
}

/* The target ends the process: not an error of a checked kind. */
void __real_abort(void) __attribute__((noreturn));
void __real_exit(int status) __attribute__((noreturn));
void __wrap_abort(void) { if (input) leave(); __real_abort(); }
void __wrap_exit(int status) { if (input) leave(); __real_exit(status); }
void __wrap___assert_fail(const char *what, const char *file, unsigned line, const char *in) {
  (void)what; (void)file; (void)line; (void)in;
  __wrap_abort();
}

/* The other functions of libc that ASan checks (strlen, free, ...). It holds a
   lock here, so the input goes on. */
void __asan_on_error(void) {
  void *frames[FRAMES];
  if (!input || memory++) return;
  int n = backtrace(frames, FRAMES);
  for (int i = 0; i < n; i++)
    if (is_project((uintptr_t)frames[i])) {
      save('m', (uintptr_t)frames[i]);
      return;
    }
  save('m', 0);
}

/* A wild access, or HANG_S seconds of CPU time. Outside the project's code a
   wild access ends the run, and the clock ticks again. */
static void on_signal(int signal, siginfo_t *info, void *context) {
  uintptr_t at = (uintptr_t)((ucontext_t *)context)->uc_mcontext.gregs[REG_RIP];
  (void)info;
  if (input && is_project(at)) {
    if (signal != SIGRTMIN) memory_error(at);
    save('h', 0);
    leave();
  }
  if (signal == SIGSEGV) sigaction(SIGSEGV, &before_segv, 0);
  if (signal == SIGFPE) sigaction(SIGFPE, &before_fpe, 0);
}

static void set_timer(int seconds) {
  struct itimerspec when = {{0, seconds ? 10000000 : 0}, {seconds, 0}};
  timer_settime(timer, 0, &when, 0);
}

static void start(void) {
  void *frame;
  backtrace(&frame, 1);             /* loads libgcc now, not inside a report */
  __sanitizer_set_report_fd((void *)(intptr_t)open("/dev/null", O_WRONLY));
  __sanitizer_install_malloc_and_free_hooks(on_malloc, on_free);
  struct sigaction action = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO | SA_ONSTACK};
  struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN};
  sigaction(SIGSEGV, &action, &before_segv);
  sigaction(SIGFPE, &action, &before_fpe);
  sigaction(SIGRTMIN, &action, 0);
  timer_create(CLOCK_PROCESS_CPUTIME_ID, &event, &timer);
}

int __wrap_LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!number++) start();
  length = size;
  memory = arithmetic = 0;
  if (!sigsetjmp(target, 1)) {
    set_timer(HANG_S);
    input = data;
    __real_LLVMFuzzerTestOneInput(data, size);
    input = 0;
  } else {
    input = 0;
    for (unsigned i = 0; i < LIVE; i++)
      if (live[i].block && live[i].owner == number) free((void *)live[i].block);
  }
  set_timer(0);
  return 0;
}
""".replace("PER_SITE", str(PER_SITE)).replace("HANG_S", str(HANG_S))
