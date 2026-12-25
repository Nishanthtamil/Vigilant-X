/* libexif: parse the bytes as EXIF data, read every entry, write it back. */
#include <stdint.h>
#include <stdlib.h>
#include <libexif/exif-data.h>

static void entry(ExifEntry *e, void *unused) {
  static const unsigned sizes[] = {1, 7, 64, 1024};
  (void)unused;
  for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
    char *text = malloc(sizes[i]);
    if (!text) return;
    exif_entry_get_value(e, text, sizes[i]);
    free(text);
  }
}

static void content(ExifContent *c, void *unused) {
  exif_content_foreach_entry(c, entry, unused);
}

static void maker_note(ExifMnoteData *m) {
  unsigned n = exif_mnote_data_count(m);
  for (unsigned i = 0; i < n && i < 100; i++) {
    char text[1024];
    exif_mnote_data_get_name(m, i);
    exif_mnote_data_get_title(m, i);
    exif_mnote_data_get_description(m, i);
    exif_mnote_data_get_value(m, i, text, sizeof text);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ExifData *d = exif_data_new_from_data(data, (unsigned)size);
  if (!d) return 0;
  exif_data_foreach_content(d, content, NULL);
  ExifMnoteData *m = exif_data_get_mnote_data(d);
  if (m) maker_note(m);
  unsigned char *out = NULL;
  unsigned length = 0;
  exif_data_save_data(d, &out, &length);
  free(out);
  exif_data_unref(d);
  return 0;
}
