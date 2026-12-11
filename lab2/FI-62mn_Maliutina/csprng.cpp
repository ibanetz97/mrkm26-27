#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <cstdio>
#include <cstdlib>
#include <vector>

using namespace std;

constexpr int KEY_COUNT = 4;
constexpr int KEY_LEN = 32;   

void check(int ok, const char *what) {
    if (ok != 1) {
        fprintf(stderr, "%s failed\n", what);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

void print_hex(const vector<unsigned char> &k) {
    for (auto b : k) printf("%02x", b);
    printf("\n");
}

void print_drbg_info() {
    EVP_RAND_CTX *primary = RAND_get0_primary(nullptr);
    if (!primary) return;
    const char *name = EVP_RAND_get0_name(EVP_RAND_CTX_get0_rand(primary));

    char cipher[64] = "";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_DRBG_PARAM_CIPHER, cipher, sizeof cipher),
        OSSL_PARAM_construct_end()
    };
    EVP_RAND_CTX_get_params(primary, params);

    printf("OpenSSL version : %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("primary DRBG    : %s", name ? name : "unknown");
    if (cipher[0]) printf(" (%s)", cipher);
    printf("\n\n");
}

int main() {
    print_drbg_info();

    for (int i = 0; i < KEY_COUNT; ++i) {
        vector<unsigned char> key(KEY_LEN);
        check(RAND_bytes(key.data(), KEY_LEN), "RAND_bytes");
        printf("key %d: ", i + 1);
        print_hex(key);
    }
    return 0;
}