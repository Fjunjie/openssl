/* Standalone static analysis input. Compile without linking or running. */
#include <stdlib.h>
#include "cross_file_memory.h"

unsigned char *fixture_allocate(void)
{
    unsigned char *bytes = malloc(4);

    if (bytes != NULL)
        bytes[0] = 1;
    return bytes;
}

void fixture_release(unsigned char *bytes)
{
    free(bytes);
}

const unsigned char *fixture_fixed_bytes(void)
{
    static const unsigned char bytes[4] = { 1, 2, 3, 4 };

    return bytes;
}
