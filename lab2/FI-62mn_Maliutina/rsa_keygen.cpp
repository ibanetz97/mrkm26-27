#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <numeric>
#include <vector>

using namespace std;

using Clock = chrono::steady_clock;
using PkeyPtr = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using MdCtxPtr = unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

constexpr int RUNS = 10;         
constexpr int SIGN_RUNS = 100;   

void check(int ok, const char *what) {
    if (ok != 1) {
        fprintf(stderr, "%s failed\n", what);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

double ms_since(Clock::time_point t0) {
    return chrono::duration<double, milli>(Clock::now() - t0).count();
}

PkeyPtr generate_rsa(int bits) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr, "EVP_PKEY_CTX_new_from_name");
    check(EVP_PKEY_keygen_init(ctx.get()), "keygen_init");
    check(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits), "set_rsa_keygen_bits");
    EVP_PKEY *raw = nullptr;
    check(EVP_PKEY_keygen(ctx.get(), &raw), "keygen");
    return PkeyPtr(raw, EVP_PKEY_free);
}

double sign_time_ms(EVP_PKEY *key) {
    const unsigned char msg[] = "Test message for RSA signature";
    vector<unsigned char> sig(EVP_PKEY_get_size(key));
    auto t0 = Clock::now();
    for (int i = 0; i < SIGN_RUNS; ++i) {
        MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        size_t siglen = sig.size();
        check(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key), "DigestSignInit");
        check(EVP_DigestSign(ctx.get(), sig.data(), &siglen, msg, sizeof msg - 1), "DigestSign");
    }
    return ms_since(t0) / SIGN_RUNS;
}

void experiment(int bits) {
    printf("RSA-%d, %d runs\n", bits, RUNS);
    vector<double> times;
    PkeyPtr last(nullptr, EVP_PKEY_free);

    for (int i = 0; i < RUNS; ++i) {
        auto t0 = Clock::now();
        last = generate_rsa(bits);
        double t = ms_since(t0);
        times.push_back(t);
        printf("  run %2d: %9.1f ms\n", i + 1, t);
    }

    auto [mn, mx] = minmax_element(times.begin(), times.end());
    double avg = accumulate(times.begin(), times.end(), 0.0) / times.size();
    printf("  min %.1f ms | max %.1f ms | avg %.1f ms\n", *mn, *mx, avg);
    printf("  one signature (avg of %d): %.3f ms\n\n", SIGN_RUNS, sign_time_ms(last.get()));
}

int main() {
    experiment(2048);
    experiment(4096);
    return 0;
}