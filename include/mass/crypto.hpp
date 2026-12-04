#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mass::crypto {

struct KeyPairPem {
    std::string private_pem;
    std::string public_pem;
};

void secure_zero(void* data, std::size_t len) noexcept;
void secure_zero_string(std::string& s) noexcept;
bool constant_time_equals(std::string_view a, std::string_view b) noexcept;

struct SecureStringGuard {
    std::string& ref;
    explicit SecureStringGuard(std::string& s) noexcept : ref(s) {}
    ~SecureStringGuard() { secure_zero_string(ref); }
    SecureStringGuard(const SecureStringGuard&) = delete;
    SecureStringGuard& operator=(const SecureStringGuard&) = delete;
};

std::string sha256_hex(std::span<const uint8_t> data);
std::string sha256_hex(const std::string& text);
std::optional<std::string> sha256_file_hex(const std::filesystem::path& path);

std::string generate_nonce_hex(std::size_t num_bytes = 32);
std::string generate_pair_code_6digit();

std::string base64_encode(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> base64_decode(const std::string& encoded);

std::string bytes_to_hex(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> hex_to_bytes(const std::string& hex);

std::optional<KeyPairPem> generate_ed25519_keypair();
std::optional<std::vector<uint8_t>> sign_ed25519(
    const std::string& private_key_pem,
    std::span<const uint8_t> message);
bool verify_ed25519(
    const std::string& public_key_pem,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature);

std::optional<KeyPairPem> generate_ecdsa_p256_keypair();
std::optional<std::vector<uint8_t>> sign_ecdsa_p256(
    const std::string& private_key_pem,
    std::span<const uint8_t> message);
bool verify_ecdsa_p256(
    const std::string& public_key_pem,
    std::span<const uint8_t> message,
    std::span<const uint8_t> signature_der);
bool is_valid_ecdsa_p256_public_key_pem(const std::string& public_key_pem);

// E2E payload encryption: ECDH P-256 + HKDF-SHA256 + AES-256-GCM
struct E2eEnvelopeResult {
    std::string envelope_json;
    std::string ephemeral_priv_pem;
    std::string ephemeral_pub_pem;
};

struct E2eDecryptResult {
    bool ok = false;
    std::vector<uint8_t> plaintext;
    std::string peer_ephemeral_pub_pem;
    std::string error;
};

std::optional<std::vector<uint8_t>> public_key_pem_to_spki_der(const std::string& public_key_pem);
std::optional<std::string> spki_der_to_public_key_pem(std::span<const uint8_t> spki_der);

std::optional<E2eEnvelopeResult> encrypt_e2e_envelope_p256_aes_gcm(
    const std::string& peer_public_key_pem,
    std::span<const uint8_t> plaintext,
    const std::string& aad,
    const std::string& salt = "");

std::optional<std::string> encrypt_e2e_response_p256_aes_gcm(
    const std::string& client_ephemeral_pub_pem,
    std::span<const uint8_t> plaintext,
    const std::string& aad,
    const std::string& salt = "");

E2eDecryptResult decrypt_e2e_envelope_p256_aes_gcm(
    const std::string& own_private_key_pem,
    const std::string& envelope_json,
    const std::string& aad,
    const std::string& salt = "");

// Expects const SSL* as void*
std::string extract_peer_cert_cn(const void* ssl_ptr);

// Android Key Attestation OID 1.3.6.1.4.1.11129.2.1.17
struct AttestationVerifyResult {
    bool ok = false;
    int security_level = -1; // 0 = Software, 1 = TEE, 2 = StrongBox
    std::string error;
};

AttestationVerifyResult verify_android_key_attestation(
    const std::vector<std::string>& cert_chain_pem,
    const std::string& expected_challenge,
    const std::string& expected_public_key_pem,
    const std::string& trusted_roots_pem = "",
    bool allow_software_level = false);

} // namespace mass::crypto
