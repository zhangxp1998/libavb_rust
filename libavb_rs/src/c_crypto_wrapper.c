#define AVB_COMPILATION 1
#define AVB_DISABLE_MLDSA 1

#include "libavb/avb_sha.h"
#include "libavb/avb_rsa.h"

// Declarations of renamed symbols
void c_avb_sha256_init(AvbSHA256Ctx* ctx);
void c_avb_sha256_update(AvbSHA256Ctx* ctx, const uint8_t* data, size_t len);
uint8_t* c_avb_sha256_final(AvbSHA256Ctx* ctx);

void c_avb_sha512_init(AvbSHA512Ctx* ctx);
void c_avb_sha512_update(AvbSHA512Ctx* ctx, const uint8_t* data, size_t len);
uint8_t* c_avb_sha512_final(AvbSHA512Ctx* ctx);

bool c_avb_rsa_public_key_header_validate_and_byteswap(
    const AvbRSAPublicKeyHeader* src,
    AvbRSAPublicKeyHeader* dest);

bool c_avb_rsa_verify(
    AvbAlgorithmType algorithm,
    const uint8_t* key,
    size_t key_num_bytes,
    const uint8_t* sig,
    size_t sig_num_bytes,
    const uint8_t* hash,
    size_t hash_num_bytes);

// Map the original names inside the C implementation files to the renamed ones
#define avb_sha256_init c_avb_sha256_init
#define avb_sha256_update c_avb_sha256_update
#define avb_sha256_final c_avb_sha256_final

#define avb_sha512_init c_avb_sha512_init
#define avb_sha512_update c_avb_sha512_update
#define avb_sha512_final c_avb_sha512_final

#define avb_rsa_public_key_header_validate_and_byteswap c_avb_rsa_public_key_header_validate_and_byteswap
#define avb_rsa_verify c_avb_rsa_verify
#define avb_get_algorithm_hash_size c_avb_get_algorithm_hash_size

// Include the C implementations
#include "libavb/avb_crypto.c"
#include "libavb/crypto/sha256_impl.c"
#include "libavb/crypto/sha512_impl.c"
#include "libavb/avb_rsa.c"
