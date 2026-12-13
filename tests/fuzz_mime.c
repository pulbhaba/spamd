/* libFuzzer harness: the first byte splits the input into header and body. */
#include <stddef.h>
#include <stdint.h>

#include "mime.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    size_t hl = (size_t)data[0] * (size - 1) / 255;
    static Mail m;
    mime_parse((const char *)data + 1, hl, (const char *)data + 1 + hl, size - 1 - hl, &m);
    return 0;
}
