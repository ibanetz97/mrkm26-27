#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

using namespace std;

constexpr uint32_t SEED = 12345;
constexpr int COUNT = 8;      
constexpr int KEY_LEN = 32;   

vector<uint32_t> sequence(uint32_t seed) {
    mt19937 gen(seed);
    vector<uint32_t> out(COUNT);
    for (auto &v : out) v = gen();
    return out;
}

vector<uint8_t> weak_key(uint32_t seed) {
    mt19937 gen(seed);
    uniform_int_distribution<int> dist(0, 255);
    vector<uint8_t> key(KEY_LEN);
    for (auto &b : key) b = static_cast<uint8_t>(dist(gen));
    return key;
}

void print_seq(const char *title, const vector<uint32_t> &s) {
    printf("%s:", title);
    for (auto v : s) printf(" %u", v);
    printf("\n");
}

void print_hex(const char *title, const vector<uint8_t> &k) {
    printf("%s: ", title);
    for (auto b : k) printf("%02x", b);
    printf("\n");
}

int main() {
    printf("mt19937, seed = %u\n\n", SEED);

    auto run1 = sequence(SEED);
    auto run2 = sequence(SEED);
    print_seq("run 1", run1);
    print_seq("run 2", run2);
    printf("sequences equal: %s\n\n", run1 == run2 ? "YES" : "NO");

    auto key1 = weak_key(SEED);
    auto key2 = weak_key(SEED);
    print_hex("key from run 1", key1);
    print_hex("key from run 2", key2);
    printf("keys equal: %s\n", key1 == key2 ? "YES" : "NO");
    return 0;
}