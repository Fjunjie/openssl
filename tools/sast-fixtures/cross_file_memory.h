#ifndef OPENSSL_SAST_FIXTURES_CROSS_FILE_MEMORY_H
# define OPENSSL_SAST_FIXTURES_CROSS_FILE_MEMORY_H

unsigned char *fixture_allocate(void);
void fixture_release(unsigned char *bytes);
const unsigned char *fixture_fixed_bytes(void);

#endif
