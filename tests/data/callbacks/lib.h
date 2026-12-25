#include <stddef.h>
typedef struct stream {
  void *(*alloc)(void *, unsigned, unsigned);
  void (*release)(void *, void *);
  void *(*grow)(void *, size_t);
  void *opaque;
  int n;
} stream;
#define ALLOC(s, items, size) (*((s)->alloc))((s)->opaque, (items), (size))
#define RELEASE(s, p) (*((s)->release))((s)->opaque, (void *)(p))
