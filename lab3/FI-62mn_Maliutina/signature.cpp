#include <openssl/err.h>
#include <openssl/evp.h>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

using namespace std;

using Bytes = vector<unsigned char>;
using PkeyPtr = unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using MdCtxPtr = unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void check(int ok, const char *what) {
    if (ok != 1) {
        fprintf(stderr, "%s failed\n", what);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

void print_hex(const char *title, const Bytes &b) {
    printf("%s (%zu bytes): ", title, b.size());
    for (auto c : b) printf("%02x", c);
    printf("\n");
}

PkeyPtr generate_ed25519() {
    PkeyCtxPtr kctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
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

Bytes sign(EVP_PKEY *priv, const string &msg) {
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, priv), "DigestSignInit");
    size_t siglen = 0;
    auto m = reinterpret_cast<const unsigned char *>(msg.data());
    check(EVP_DigestSign(ctx.get(), nullptr, &siglen, m, msg.size()), "DigestSign (size)");
    Bytes sig(siglen);
    check(EVP_DigestSign(ctx.get(), sig.data(), &siglen, m, msg.size()), "DigestSign");
    return sig;
}

bool verify(EVP_PKEY *pub, const string &msg, const Bytes &sig) {
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pub), "DigestVerifyInit");
    auto m = reinterpret_cast<const unsigned char *>(msg.data());
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), m, msg.size()) == 1;
}

const char *verdict(bool ok) { return ok ? "VALID" : "INVALID"; }

int main() {
    auto signer = generate_ed25519();
    auto other = generate_ed25519();
    print_hex("signer public key", public_bytes(signer.get()));
    print_hex("other  public key", public_bytes(other.get()));

    string msg = "Contract #42: transfer 100 UAH to Bob";
    auto sig = sign(signer.get(), msg);
    printf("\nmessage : \"%s\"\n", msg.c_str());
    print_hex("signature", sig);

    printf("\n[1] original message, signer's public key : %s\n",
           verdict(verify(signer.get(), msg, sig)));

    string modified = msg;
    modified[modified.find("100")] = '9';
    printf("[2] modified message \"%s\", signer's public key : %s\n",
           modified.c_str(), verdict(verify(signer.get(), modified, sig)));

    printf("[3] original message, other public key : %s\n",
           verdict(verify(other.get(), msg, sig)));
    return 0;
}