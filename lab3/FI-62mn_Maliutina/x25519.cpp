#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;
using PkeyPtr = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

void check(int ok, const char *what) {
    if (ok != 1) {
        fprintf(stderr, "%s failed\n", what);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

void print_hex(const char *title, const Bytes &b) {
    printf("%s: ", title);
    for (auto c : b) printf("%02x", c);
    printf("\n");
}

PkeyPtr generate_x25519() {
    PkeyCtxPtr kctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    check(kctx != nullptr, "EVP_PKEY_CTX_new_id");
    check(EVP_PKEY_keygen_init(kctx.get()), "keygen_init");
    EVP_PKEY *raw = nullptr;
    check(EVP_PKEY_keygen(kctx.get(), &raw), "keygen");
    return PkeyPtr(raw, EVP_PKEY_free);
}

Bytes public_bytes(EVP_PKEY *key) {
    size_t len = 0;
    check(EVP_PKEY_get_raw_public_key(key, nullptr, &len), "get_raw_public_key");
    Bytes out(len);
    check(EVP_PKEY_get_raw_public_key(key, out.data(), &len), "get_raw_public_key");
    return out;
}

PkeyPtr public_from_bytes(const Bytes &pub) {
    EVP_PKEY *raw = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, pub.data(), pub.size());
    check(raw != nullptr, "new_raw_public_key");
    return PkeyPtr(raw, EVP_PKEY_free);
}

Bytes derive(EVP_PKEY *own_priv, EVP_PKEY *peer_pub) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new(own_priv, nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr, "EVP_PKEY_CTX_new");
    check(EVP_PKEY_derive_init(ctx.get()), "derive_init");
    check(EVP_PKEY_derive_set_peer(ctx.get(), peer_pub), "derive_set_peer");
    size_t len = 0;
    check(EVP_PKEY_derive(ctx.get(), nullptr, &len), "derive (size)");
    Bytes secret(len);
    check(EVP_PKEY_derive(ctx.get(), secret.data(), &len), "derive");
    return secret;
}

Bytes hkdf_sha256(const Bytes &secret, const char *info) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    check(ctx != nullptr, "EVP_PKEY_CTX_new_id HKDF");
    check(EVP_PKEY_derive_init(ctx.get()), "hkdf init");
    check(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()), "hkdf md");
    check(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), secret.data(), secret.size()), "hkdf key");
    check(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(),
          reinterpret_cast<const unsigned char *>(info), strlen(info)), "hkdf info");
    Bytes key(32);
    size_t len = key.size();
    check(EVP_PKEY_derive(ctx.get(), key.data(), &len), "hkdf derive");
    return key;
}

int main() {
    auto alice = generate_x25519();
    auto bob = generate_x25519();

    Bytes alice_pub = public_bytes(alice.get());
    Bytes bob_pub = public_bytes(bob.get());
    printf("--- sent over the network ---\n");
    print_hex("Alice -> Bob, Alice public key", alice_pub);
    print_hex("Bob -> Alice, Bob public key  ", bob_pub);

    auto bob_pub_at_alice = public_from_bytes(bob_pub);
    auto alice_pub_at_bob = public_from_bytes(alice_pub);

    Bytes s_alice = derive(alice.get(), bob_pub_at_alice.get());
    Bytes s_bob = derive(bob.get(), alice_pub_at_bob.get());
    printf("\n--- computed locally ---\n");
    print_hex("Alice shared secret", s_alice);
    print_hex("Bob   shared secret", s_bob);

    printf("shared secrets equal: %s\n", s_alice == s_bob ? "YES" : "NO");

    auto eve = generate_x25519();
    Bytes s_eve1 = derive(eve.get(), alice_pub_at_bob.get());
    Bytes s_eve2 = derive(eve.get(), bob_pub_at_alice.get());
    printf("\n--- passive observer Eve ---\n");
    print_hex("Eve (own key + Alice public)", s_eve1);
    print_hex("Eve (own key + Bob public)  ", s_eve2);
    printf("Eve got the shared secret: %s\n",
           (s_eve1 == s_alice || s_eve2 == s_alice) ? "YES" : "NO");

    printf("\n--- session key (HKDF-SHA256) ---\n");
    print_hex("Alice session key", hkdf_sha256(s_alice, "lab3 session key"));
    print_hex("Bob   session key", hkdf_sha256(s_bob, "lab3 session key"));
    return 0;
}