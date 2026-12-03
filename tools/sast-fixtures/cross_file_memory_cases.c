/* Standalone static analysis input. Compile without linking or running. */
#include <stddef.h>
#include "cross_file_memory.h"

static int fixture_cross_file_leak(void)
{
    unsigned char *bytes = fixture_allocate();

    if (bytes == NULL)
        return 0;
    return bytes[0];
}

static int fixture_cross_file_bounds_read(void)
{
    const unsigned char *bytes = fixture_fixed_bytes();

    return bytes[4];
}

static int fixture_cross_file_use_after_free(void)
{
    unsigned char *bytes = fixture_allocate();

    if (bytes == NULL)
        return 0;
    fixture_release(bytes);
    return bytes[0];
}

static int fixture_cross_file_valid(void)
{
    unsigned char *bytes = fixture_allocate();
    int value;

    if (bytes == NULL)
        return 0;
    value = bytes[0] + fixture_fixed_bytes()[3];
    fixture_release(bytes);
    return value;
}
