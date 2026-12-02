/* Static analysis input only. Compile to an object without linking or running. */
#include <stdlib.h>

static int fixture_heap_leak(void)
{
    unsigned char *bytes = malloc(4);

    if (bytes == NULL)
        return 0;
    bytes[0] = 1;
    return bytes[0];
}

static int fixture_bounds_read(void)
{
    unsigned char bytes[4] = { 1, 2, 3, 4 };

    return bytes[4];
}

static int fixture_released_and_in_bounds(void)
{
    unsigned char *bytes = malloc(4);
    int value;

    if (bytes == NULL)
        return 0;
    bytes[3] = 1;
    value = bytes[3];
    free(bytes);
    return value;
}
