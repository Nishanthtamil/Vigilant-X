/* stb_vorbis: decode the bytes as an Ogg Vorbis file. */
#include <stdint.h>
#include <stdlib.h>
#define STB_VORBIS_HEADER_ONLY
#include "stb_vorbis.c"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  int error = 0;
  stb_vorbis *v = stb_vorbis_open_memory(data, (int)size, &error, NULL);
  if (!v) return 0;
  float **output;
  int channels;
  while (stb_vorbis_get_frame_float(v, &channels, &output) > 0)
    ;
  stb_vorbis_seek_start(v);
  short samples[512];
  stb_vorbis_get_samples_short_interleaved(v, 2, samples, 512);
  stb_vorbis_close(v);
  return 0;
}
