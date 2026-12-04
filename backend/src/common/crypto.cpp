#include "mass/crypto.hpp"
#include "mass/raii.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <nlohmann/json.hpp>
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sstream>

namespace mass::crypto {

namespace {

struct X509StoreDeleter {
  void operator()(X509_STORE *s) const noexcept {
    if (s)
      X509_STORE_free(s);
  }
};
struct X509StoreCtxDeleter {
  void operator()(X509_STORE_CTX *c) const noexcept {
    if (c)
      X509_STORE_CTX_free(c);
  }
};
struct StackX509Deleter {
  void operator()(STACK_OF(X509) * sk) const noexcept {
    if (sk)
      sk_X509_pop_free(sk, X509_free);
  }
};
struct Asn1ObjectDeleter {
  void operator()(ASN1_OBJECT *o) const noexcept {
    if (o)
      ASN1_OBJECT_free(o);
  }
};
struct OpenSslMemDeleter {
  void operator()(unsigned char *p) const noexcept {
    if (p)
      OPENSSL_free(p);
  }
};

using X509StorePtr = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using X509StoreCtxPtr = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;
using StackX509Ptr = std::unique_ptr<STACK_OF(X509), StackX509Deleter>;
using Asn1ObjectPtr = std::unique_ptr<ASN1_OBJECT, Asn1ObjectDeleter>;
using OpenSslBufPtr = std::unique_ptr<unsigned char, OpenSslMemDeleter>;

std::optional<std::string> bio_to_string(BIO *bio, bool cleanse_mem = false) {
  if (!bio)
    return std::nullopt;
  BUF_MEM *mem = nullptr;
  BIO_get_mem_ptr(bio, &mem);
  if (!mem || !mem->data)
    return std::nullopt;
  std::string out(mem->data, mem->length);
  if (cleanse_mem && mem->length > 0) {
    OPENSSL_cleanse(mem->data, mem->length);
  }
  return out;
}

raii::EvpPkeyPtr load_public_key_pem(const std::string &pem) {
  raii::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio)
    return nullptr;
  return raii::EvpPkeyPtr(
      PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
}

raii::EvpPkeyPtr load_private_key_pem(const std::string &pem) {
  raii::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio)
    return nullptr;
  return raii::EvpPkeyPtr(
      PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
}

bool is_ec_p256_pkey(EVP_PKEY *pkey) {
  if (!pkey || !EVP_PKEY_is_a(pkey, "EC"))
    return false;
  std::array<char, 64> group_name{};
  std::size_t len = 0;
  if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                     group_name.data(), group_name.size(),
                                     &len) != 1) {
    return false;
  }
  const std::string group(group_name.data(), len > 0 ? len - 1 : 0);
  return group == "prime256v1" || group == "P-256" ||
         std::string(group_name.data()) == "prime256v1";
}

std::optional<KeyPairPem> export_keypair_pem(EVP_PKEY *pkey) {
  if (!pkey)
    return std::nullopt;
  raii::BioPtr priv_bio(BIO_new(BIO_s_mem()));
  raii::BioPtr pub_bio(BIO_new(BIO_s_mem()));
  if (!priv_bio || !pub_bio)
    return std::nullopt;

  if (PEM_write_bio_PrivateKey(priv_bio.get(), pkey, nullptr, nullptr, 0,
                               nullptr, nullptr) != 1) {
    return std::nullopt;
  }
  if (PEM_write_bio_PUBKEY(pub_bio.get(), pkey) != 1) {
    return std::nullopt;
  }

  auto priv = bio_to_string(priv_bio.get(), true);
  auto pub = bio_to_string(pub_bio.get(), false);
  if (!priv || !pub)
    return std::nullopt;

  return KeyPairPem{std::move(*priv), std::move(*pub)};
}

std::optional<std::array<uint8_t, 32>>
hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data) {
  std::array<uint8_t, 32> out{};
  unsigned int out_len = 0;
  if (!HMAC(EVP_sha256(),
            key.empty() ? reinterpret_cast<const unsigned char *>("")
                        : key.data(),
            static_cast<int>(key.size()),
            data.empty() ? reinterpret_cast<const unsigned char *>("")
                         : data.data(),
            data.size(), out.data(), &out_len) ||
      out_len != out.size()) {
    OPENSSL_cleanse(out.data(), out.size());
    return std::nullopt;
  }
  return out;
}

std::optional<std::array<uint8_t, 32>>
derive_e2e_aes256_key(EVP_PKEY *own_priv, EVP_PKEY *peer_pub,
                      const std::string &aad, const std::string &salt) {
  if (!own_priv || !peer_pub || !is_ec_p256_pkey(own_priv) ||
      !is_ec_p256_pkey(peer_pub)) {
    return std::nullopt;
  }

  raii::EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(own_priv, nullptr));
  if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
      EVP_PKEY_derive_set_peer(ctx.get(), peer_pub) != 1) {
    return std::nullopt;
  }

  std::size_t secret_len = 0;
  if (EVP_PKEY_derive(ctx.get(), nullptr, &secret_len) != 1 ||
      secret_len == 0 || secret_len > 128) {
    return std::nullopt;
  }

  std::vector<uint8_t> shared(secret_len);
  struct VecScrubber {
    std::vector<uint8_t> &v;
    ~VecScrubber() {
      if (!v.empty())
        OPENSSL_cleanse(v.data(), v.size());
    }
  } shared_guard{shared};

  if (EVP_PKEY_derive(ctx.get(), shared.data(), &secret_len) != 1) {
    return std::nullopt;
  }
  shared.resize(secret_len);

  // RFC 5869 HKDF-Extract + HKDF-Expand (single 32-byte block)
  std::array<uint8_t, 32> zero_salt{};
  std::span<const uint8_t> salt_span =
      salt.empty()
          ? std::span<const uint8_t>(zero_salt)
          : std::span<const uint8_t>(
                reinterpret_cast<const uint8_t *>(salt.data()), salt.size());

  auto prk = hmac_sha256(salt_span, shared);
  if (!prk)
    return std::nullopt;
  struct ArrScrubber {
    std::array<uint8_t, 32> &a;
    ~ArrScrubber() { OPENSSL_cleanse(a.data(), a.size()); }
  } prk_guard{*prk};

  const std::string info = "MASS-E2E-v1|" + aad;
  std::vector<uint8_t> info_msg(info.begin(), info.end());
  info_msg.push_back(0x01);

  return hmac_sha256(*prk, info_msg);
}

bool read_asn1_int_or_enum(const unsigned char *&p, const unsigned char *end,
                           int expected_tag, int &out_val) {
  if (!p || p >= end)
    return false;
  long len = 0;
  int tag = 0;
  int xclass = 0;
  const int rc =
      ASN1_get_object(&p, &len, &tag, &xclass, static_cast<long>(end - p));
  if ((rc & 0x80) != 0 || xclass != V_ASN1_UNIVERSAL || tag != expected_tag ||
      len < 1 || len > 4 || (p + len) > end) {
    return false;
  }
  int val = 0;
  for (long i = 0; i < len; ++i) {
    val = (val << 8) | static_cast<int>(p[i]);
  }
  p += len;
  out_val = val;
  return true;
}

raii::X509Ptr parse_x509_pem(const std::string &pem) {
  raii::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio)
    return nullptr;
  return raii::X509Ptr(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
}

} // namespace

void secure_zero(void *data, std::size_t len) noexcept {
  if (data && len > 0) {
    OPENSSL_cleanse(data, len);
  }
}

void secure_zero_string(std::string &s) noexcept {
  if (!s.empty()) {
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
  }
}

bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size())
    return false;
  if (a.empty())
    return true;
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string bytes_to_hex(std::span<const uint8_t> data) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint8_t b : data) {
    oss << std::setw(2) << static_cast<unsigned int>(b);
  }
  return oss.str();
}

std::optional<std::vector<uint8_t>> hex_to_bytes(const std::string &hex) {
  if (hex.size() % 2 != 0)
    return std::nullopt;
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    auto parse_nibble = [](char c) -> int {
      if (c >= '0' && c <= '9')
        return c - '0';
      if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
      if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
      return -1;
    };
    int hi = parse_nibble(hex[i]);
    int lo = parse_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0)
      return std::nullopt;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string sha256_hex(std::span<const uint8_t> data) {
  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return {};

  std::array<uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;

  if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
      EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1 ||
      EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1) {
    return {};
  }

  return bytes_to_hex(std::span<const uint8_t>(digest.data(), digest_len));
}

std::string sha256_hex(const std::string &text) {
  return sha256_hex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t *>(text.data()), text.size()));
}

std::optional<std::string> sha256_file_hex(const std::filesystem::path &path) {
  std::ifstream file(path, std::ios::binary);
  if (!file.is_open())
    return std::nullopt;

  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    return std::nullopt;
  }

  std::array<char, 65536> buffer{};
  while (file.good()) {
    file.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
    const auto read_bytes = file.gcount();
    if (read_bytes > 0) {
      if (EVP_DigestUpdate(ctx.get(), buffer.data(),
                           static_cast<std::size_t>(read_bytes)) != 1) {
        return std::nullopt;
      }
    }
  }

  std::array<uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1) {
    return std::nullopt;
  }

  return bytes_to_hex(std::span<const uint8_t>(digest.data(), digest_len));
}

std::string generate_nonce_hex(std::size_t num_bytes) {
  std::vector<uint8_t> buf(num_bytes);
  if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
    return {};
  }
  return bytes_to_hex(buf);
}

std::string generate_pair_code_6digit() {
  uint32_t value = 0;
  // Rejection sampling to avoid modulo bias
  constexpr uint32_t limit = (UINT32_MAX / 1000000U) * 1000000U;
  do {
    if (RAND_bytes(reinterpret_cast<uint8_t *>(&value), sizeof(value)) != 1) {
      return {};
    }
  } while (value >= limit);

  uint32_t code = value % 1000000U;
  std::ostringstream oss;
  oss << std::setw(6) << std::setfill('0') << code;
  return oss.str();
}

std::string base64_encode(std::span<const uint8_t> data) {
  if (data.empty())
    return {};
  const std::size_t out_len = 4 * ((data.size() + 2) / 3);
  std::string out(out_len, '\0');
  int written = EVP_EncodeBlock(reinterpret_cast<unsigned char *>(out.data()),
                                data.data(), static_cast<int>(data.size()));
  if (written < 0)
    return {};
  out.resize(static_cast<std::size_t>(written));
  return out;
}

std::optional<std::vector<uint8_t>> base64_decode(const std::string &encoded) {
  if (encoded.empty())
    return std::vector<uint8_t>{};

  std::string clean;
  clean.reserve(encoded.size() + 4);
  for (char c : encoded) {
    if (c == '\r' || c == '\n' || c == ' ')
      continue;
    if (c == '-')
      c = '+';
    else if (c == '_')
      c = '/';
    clean.push_back(c);
  }
  if (clean.empty())
    return std::vector<uint8_t>{};
  while (clean.size() % 4 != 0) {
    clean.push_back('=');
  }
  for (std::size_t i = 0; i < clean.size(); ++i) {
    const unsigned char uc = static_cast<unsigned char>(clean[i]);
    const bool is_b64 = (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z') ||
                        (uc >= '0' && uc <= '9') || uc == '+' || uc == '/';
    const bool is_pad = (clean[i] == '=') && (i >= clean.size() - 2);
    if (!is_b64 && !is_pad)
      return std::nullopt;
  }

  std::size_t padding = 0;
  if (!clean.empty() && clean.back() == '=')
    padding++;
  if (clean.size() >= 2 && clean[clean.size() - 2] == '=')
    padding++;

  std::vector<uint8_t> out((clean.size() / 4) * 3);
  int decoded = EVP_DecodeBlock(
      out.data(), reinterpret_cast<const unsigned char *>(clean.data()),
      static_cast<int>(clean.size()));
  if (decoded < 0)
    return std::nullopt;

  const std::size_t actual_len = static_cast<std::size_t>(decoded) - padding;
  out.resize(actual_len);
  return out;
}

std::optional<KeyPairPem> generate_ed25519_keypair() {
  raii::EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
  return export_keypair_pem(pkey.get());
}

std::optional<std::vector<uint8_t>>
sign_ed25519(const std::string &private_key_pem,
             std::span<const uint8_t> message) {
  auto pkey = load_private_key_pem(private_key_pem);
  if (!pkey || !EVP_PKEY_is_a(pkey.get(), "ED25519"))
    return std::nullopt;

  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return std::nullopt;

  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) !=
      1) {
    return std::nullopt;
  }

  std::size_t sig_len = 0;
  if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, message.data(),
                     message.size()) != 1) {
    return std::nullopt;
  }

  std::vector<uint8_t> sig(sig_len);
  if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, message.data(),
                     message.size()) != 1) {
    return std::nullopt;
  }
  sig.resize(sig_len);
  return sig;
}

bool verify_ed25519(const std::string &public_key_pem,
                    std::span<const uint8_t> message,
                    std::span<const uint8_t> signature) {
  auto pkey = load_public_key_pem(public_key_pem);
  if (!pkey || !EVP_PKEY_is_a(pkey.get(), "ED25519"))
    return false;

  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return false;

  if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) !=
      1) {
    return false;
  }

  return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                          message.data(), message.size()) == 1;
}

std::optional<KeyPairPem> generate_ecdsa_p256_keypair() {
  raii::EvpPkeyPtr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  return export_keypair_pem(pkey.get());
}

bool is_valid_ecdsa_p256_public_key_pem(const std::string &public_key_pem) {
  auto pkey = load_public_key_pem(public_key_pem);
  return is_ec_p256_pkey(pkey.get());
}

std::optional<std::vector<uint8_t>>
sign_ecdsa_p256(const std::string &private_key_pem,
                std::span<const uint8_t> message) {
  auto pkey = load_private_key_pem(private_key_pem);
  if (!pkey || !is_ec_p256_pkey(pkey.get()))
    return std::nullopt;

  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return std::nullopt;

  if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr,
                         pkey.get()) != 1) {
    return std::nullopt;
  }
  if (EVP_DigestSignUpdate(ctx.get(), message.data(), message.size()) != 1) {
    return std::nullopt;
  }

  std::size_t sig_len = 0;
  if (EVP_DigestSignFinal(ctx.get(), nullptr, &sig_len) != 1) {
    return std::nullopt;
  }
  std::vector<uint8_t> sig(sig_len);
  if (EVP_DigestSignFinal(ctx.get(), sig.data(), &sig_len) != 1) {
    return std::nullopt;
  }
  sig.resize(sig_len);
  return sig;
}

bool verify_ecdsa_p256(const std::string &public_key_pem,
                       std::span<const uint8_t> message,
                       std::span<const uint8_t> signature_der) {
  auto pkey = load_public_key_pem(public_key_pem);
  if (!pkey || !is_ec_p256_pkey(pkey.get()))
    return false;

  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return false;

  if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr,
                           pkey.get()) != 1) {
    return false;
  }
  if (EVP_DigestVerifyUpdate(ctx.get(), message.data(), message.size()) != 1) {
    return false;
  }
  return EVP_DigestVerifyFinal(ctx.get(), signature_der.data(),
                               signature_der.size()) == 1;
}

std::optional<std::vector<uint8_t>>
public_key_pem_to_spki_der(const std::string &public_key_pem) {
  auto pkey = load_public_key_pem(public_key_pem);
  if (!pkey)
    return std::nullopt;
  unsigned char *raw = nullptr;
  const int len = i2d_PUBKEY(pkey.get(), &raw);
  if (len <= 0 || !raw)
    return std::nullopt;
  OpenSslBufPtr guard(raw);
  return std::vector<uint8_t>(raw, raw + len);
}

std::optional<std::string>
spki_der_to_public_key_pem(std::span<const uint8_t> spki_der) {
  if (spki_der.empty())
    return std::nullopt;
  const unsigned char *p = spki_der.data();
  raii::EvpPkeyPtr pkey(
      d2i_PUBKEY(nullptr, &p, static_cast<long>(spki_der.size())));
  if (!pkey || !is_ec_p256_pkey(pkey.get()))
    return std::nullopt;
  raii::BioPtr pub_bio(BIO_new(BIO_s_mem()));
  if (!pub_bio || PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()) != 1) {
    return std::nullopt;
  }
  return bio_to_string(pub_bio.get(), false);
}

std::optional<E2eEnvelopeResult> encrypt_e2e_envelope_p256_aes_gcm(
    const std::string &peer_public_key_pem, std::span<const uint8_t> plaintext,
    const std::string &aad, const std::string &salt) {
  auto peer_pub = load_public_key_pem(peer_public_key_pem);
  if (!peer_pub || !is_ec_p256_pkey(peer_pub.get()))
    return std::nullopt;

  auto eph_kp = generate_ecdsa_p256_keypair();
  if (!eph_kp)
    return std::nullopt;
  auto eph_priv = load_private_key_pem(eph_kp->private_pem);
  if (!eph_priv) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  auto epk_der = public_key_pem_to_spki_der(eph_kp->public_pem);
  if (!epk_der) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  auto aes_key =
      derive_e2e_aes256_key(eph_priv.get(), peer_pub.get(), aad, salt);
  if (!aes_key) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }
  struct KeyScrubber {
    std::array<uint8_t, 32> &k;
    ~KeyScrubber() { OPENSSL_cleanse(k.data(), k.size()); }
  } key_guard{*aes_key};

  std::array<uint8_t, 12> iv{};
  if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  raii::EvpMdCtxPtr dummy_unused;
  (void)dummy_unused;
  struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX *c) const noexcept {
      if (c)
        EVP_CIPHER_CTX_free(c);
    }
  };
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> cctx(EVP_CIPHER_CTX_new());
  if (!cctx) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  if (EVP_EncryptInit_ex(cctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(iv.size()), nullptr) != 1 ||
      EVP_EncryptInit_ex(cctx.get(), nullptr, nullptr, aes_key->data(),
                         iv.data()) != 1) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  int out_len = 0;
  if (!aad.empty()) {
    if (EVP_EncryptUpdate(cctx.get(), nullptr, &out_len,
                          reinterpret_cast<const unsigned char *>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
      secure_zero_string(eph_kp->private_pem);
      return std::nullopt;
    }
  }

  std::vector<uint8_t> ct_and_tag(plaintext.size() + 16);
  int written = 0;
  if (!plaintext.empty()) {
    if (EVP_EncryptUpdate(cctx.get(), ct_and_tag.data(), &written,
                          plaintext.data(),
                          static_cast<int>(plaintext.size())) != 1) {
      secure_zero_string(eph_kp->private_pem);
      return std::nullopt;
    }
  }
  int final_len = 0;
  if (EVP_EncryptFinal_ex(cctx.get(), ct_and_tag.data() + written,
                          &final_len) != 1) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }
  const std::size_t ct_len = static_cast<std::size_t>(written + final_len);
  ct_and_tag.resize(ct_len + 16);
  if (EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_GET_TAG, 16,
                          ct_and_tag.data() + ct_len) != 1) {
    secure_zero_string(eph_kp->private_pem);
    return std::nullopt;
  }

  nlohmann::json env = {{"v", 1},
                        {"alg", "ECDH-P256-HKDF-SHA256-AES256GCM"},
                        {"epk_b64", base64_encode(*epk_der)},
                        {"iv_b64", base64_encode(iv)},
                        {"ct_b64", base64_encode(ct_and_tag)}};

  return E2eEnvelopeResult{env.dump(), std::move(eph_kp->private_pem),
                           std::move(eph_kp->public_pem)};
}

std::optional<std::string>
encrypt_e2e_response_p256_aes_gcm(const std::string &client_ephemeral_pub_pem,
                                  std::span<const uint8_t> plaintext,
                                  const std::string &aad,
                                  const std::string &salt) {
  auto env = encrypt_e2e_envelope_p256_aes_gcm(client_ephemeral_pub_pem,
                                               plaintext, aad, salt);
  if (!env)
    return std::nullopt;
  secure_zero_string(env->ephemeral_priv_pem);
  return env->envelope_json;
}

E2eDecryptResult decrypt_e2e_envelope_p256_aes_gcm(
    const std::string &own_private_key_pem, const std::string &envelope_json,
    const std::string &aad, const std::string &salt) {
  E2eDecryptResult res;
  auto own_priv = load_private_key_pem(own_private_key_pem);
  if (!own_priv || !is_ec_p256_pkey(own_priv.get())) {
    res.error = "Invalid own P-256 private key";
    return res;
  }

  nlohmann::json j = nlohmann::json::parse(envelope_json, nullptr, false);
  if (!j.is_object() || j.value("v", 0) != 1 ||
      j.value("alg", "") != "ECDH-P256-HKDF-SHA256-AES256GCM") {
    res.error = "Invalid or unsupported E2E envelope header";
    return res;
  }

  auto epk_der = base64_decode(j.value("epk_b64", ""));
  auto iv = base64_decode(j.value("iv_b64", ""));
  auto ct_tag = base64_decode(j.value("ct_b64", ""));
  if (!epk_der || !iv || !ct_tag || iv->size() != 12 || ct_tag->size() < 16) {
    res.error = "Malformed E2E cryptographic fields";
    return res;
  }

  auto peer_pem = spki_der_to_public_key_pem(*epk_der);
  if (!peer_pem) {
    res.error = "Invalid peer ephemeral P-256 public key";
    return res;
  }
  auto peer_pub = load_public_key_pem(*peer_pem);
  if (!peer_pub) {
    res.error = "Failed to load peer ephemeral public key";
    return res;
  }

  auto aes_key =
      derive_e2e_aes256_key(own_priv.get(), peer_pub.get(), aad, salt);
  if (!aes_key) {
    res.error = "ECDH/HKDF key derivation failed";
    return res;
  }
  struct KeyScrubber {
    std::array<uint8_t, 32> &k;
    ~KeyScrubber() { OPENSSL_cleanse(k.data(), k.size()); }
  } key_guard{*aes_key};

  struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX *c) const noexcept {
      if (c)
        EVP_CIPHER_CTX_free(c);
    }
  };
  std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter> cctx(EVP_CIPHER_CTX_new());
  if (!cctx) {
    res.error = "EVP_CIPHER_CTX allocation failed";
    return res;
  }

  const std::size_t ct_len = ct_tag->size() - 16;
  uint8_t *tag_ptr = ct_tag->data() + ct_len;

  if (EVP_DecryptInit_ex(cctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(iv->size()), nullptr) != 1 ||
      EVP_DecryptInit_ex(cctx.get(), nullptr, nullptr, aes_key->data(),
                         iv->data()) != 1) {
    res.error = "AES-GCM init failed";
    return res;
  }

  int out_len = 0;
  if (!aad.empty()) {
    if (EVP_DecryptUpdate(cctx.get(), nullptr, &out_len,
                          reinterpret_cast<const unsigned char *>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
      res.error = "AES-GCM AAD failed";
      return res;
    }
  }

  std::vector<uint8_t> pt(ct_len);
  int written = 0;
  if (ct_len > 0) {
    if (EVP_DecryptUpdate(cctx.get(), pt.data(), &written, ct_tag->data(),
                          static_cast<int>(ct_len)) != 1) {
      res.error = "AES-GCM decrypt update failed";
      return res;
    }
  }

  if (EVP_CIPHER_CTX_ctrl(cctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag_ptr) != 1) {
    res.error = "AES-GCM set tag failed";
    return res;
  }

  int final_len = 0;
  if (EVP_DecryptFinal_ex(cctx.get(), pt.data() + written, &final_len) != 1) {
    if (!pt.empty())
      OPENSSL_cleanse(pt.data(), pt.size());
    res.error = "E2E payload authentication tag verification failed";
    return res;
  }

  pt.resize(static_cast<std::size_t>(written + final_len));
  res.ok = true;
  res.plaintext = std::move(pt);
  res.peer_ephemeral_pub_pem = std::move(*peer_pem);
  return res;
}

std::string extract_peer_cert_cn(const void *ssl_ptr) {
  if (!ssl_ptr)
    return {};
  const SSL *ssl = static_cast<const SSL *>(ssl_ptr);
  raii::X509Ptr peer(SSL_get1_peer_certificate(ssl));
  if (!peer)
    return {};
  X509_NAME *subj = X509_get_subject_name(peer.get());
  if (!subj)
    return {};
  std::array<char, 256> buf{};
  const int n = X509_NAME_get_text_by_NID(subj, NID_commonName, buf.data(),
                                          static_cast<int>(buf.size()));
  if (n <= 0)
    return {};
  return std::string(buf.data(), static_cast<std::size_t>(std::min<int>(
                                     n, static_cast<int>(buf.size() - 1))));
}

AttestationVerifyResult
verify_android_key_attestation(const std::vector<std::string> &cert_chain_pem,
                               const std::string &expected_challenge,
                               const std::string &expected_public_key_pem,
                               const std::string &trusted_roots_pem,
                               bool allow_software_level) {
  AttestationVerifyResult res;
  if (cert_chain_pem.empty() || cert_chain_pem.size() > 8) {
    res.error =
        "Attestation certificate chain is empty or exceeds maximum length";
    return res;
  }
  if (expected_challenge.empty()) {
    res.error = "Expected attestation challenge is empty";
    return res;
  }

  auto expected_pub = load_public_key_pem(expected_public_key_pem);
  if (!expected_pub || !is_ec_p256_pkey(expected_pub.get())) {
    res.error = "Expected device public key is not a valid ECDSA P-256 key";
    return res;
  }

  std::vector<raii::X509Ptr> chain;
  chain.reserve(cert_chain_pem.size());
  for (const auto &pem : cert_chain_pem) {
    auto cert = parse_x509_pem(pem);
    if (!cert) {
      res.error = "Malformed X.509 certificate in attestation chain";
      return res;
    }
    if (X509_cmp_current_time(X509_get0_notBefore(cert.get())) > 0 ||
        X509_cmp_current_time(X509_get0_notAfter(cert.get())) < 0) {
      res.error = "Expired or not-yet-valid certificate in attestation chain";
      return res;
    }
    chain.push_back(std::move(cert));
  }

  raii::EvpPkeyPtr leaf_pub(X509_get_pubkey(chain[0].get()));
  if (!leaf_pub || EVP_PKEY_eq(leaf_pub.get(), expected_pub.get()) != 1) {
    res.error = "Attestation leaf public key does not match registered "
                "device_public_key";
    return res;
  }

  for (std::size_t i = 0; i + 1 < chain.size(); ++i) {
    raii::EvpPkeyPtr parent_pub(X509_get_pubkey(chain[i + 1].get()));
    if (!parent_pub || X509_verify(chain[i].get(), parent_pub.get()) != 1) {
      res.error = "Attestation certificate chain signature verification failed "
                  "at depth " +
                  std::to_string(i);
      return res;
    }
  }

  if (!trusted_roots_pem.empty()) {
    X509StorePtr store(X509_STORE_new());
    if (!store) {
      res.error = "Failed to initialize attestation X509_STORE";
      return res;
    }
    raii::BioPtr roots_bio(BIO_new_mem_buf(
        trusted_roots_pem.data(), static_cast<int>(trusted_roots_pem.size())));
    int root_count = 0;
    if (roots_bio) {
      while (true) {
        raii::X509Ptr rc(
            PEM_read_bio_X509(roots_bio.get(), nullptr, nullptr, nullptr));
        if (!rc)
          break;
        X509_STORE_add_cert(store.get(), rc.get());
        ++root_count;
      }
    }
    if (root_count == 0) {
      res.error = "No valid CA certificates found in trusted attestation roots";
      return res;
    }

    StackX509Ptr untrusted(sk_X509_new_null());
    for (std::size_t i = 1; i < chain.size(); ++i) {
      X509_up_ref(chain[i].get());
      sk_X509_push(untrusted.get(), chain[i].get());
    }

    X509StoreCtxPtr sctx(X509_STORE_CTX_new());
    if (!sctx ||
        X509_STORE_CTX_init(sctx.get(), store.get(), chain[0].get(),
                            untrusted.get()) != 1 ||
        X509_verify_cert(sctx.get()) != 1) {
      res.error =
          "Attestation chain not anchored to trusted hardware attestation root";
      return res;
    }
  }

  Asn1ObjectPtr att_oid(OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.17", 1));
  if (!att_oid) {
    res.error = "Internal OpenSSL error creating attestation OID";
    return res;
  }
  const int ext_idx = X509_get_ext_by_OBJ(chain[0].get(), att_oid.get(), -1);
  if (ext_idx < 0) {
    res.error = "Leaf certificate missing Android Key Attestation extension "
                "(1.3.6.1.4.1.11129.2.1.17)";
    return res;
  }
  X509_EXTENSION *ext = X509_get_ext(chain[0].get(), ext_idx);
  const ASN1_OCTET_STRING *ext_data =
      ext ? X509_EXTENSION_get_data(ext) : nullptr;
  if (!ext_data || ASN1_STRING_length(ext_data) <= 0) {
    res.error = "Empty Android Key Attestation extension";
    return res;
  }

  const unsigned char *p = ASN1_STRING_get0_data(ext_data);
  const unsigned char *end = p + ASN1_STRING_length(ext_data);

  long seq_len = 0;
  int tag = 0;
  int xclass = 0;
  const int seq_rc =
      ASN1_get_object(&p, &seq_len, &tag, &xclass, static_cast<long>(end - p));
  if ((seq_rc & 0x80) != 0 || xclass != V_ASN1_UNIVERSAL ||
      tag != V_ASN1_SEQUENCE || (p + seq_len) > end) {
    res.error = "Malformed Android KeyDescription ASN.1 SEQUENCE";
    return res;
  }
  const unsigned char *seq_end = p + seq_len;

  int attestation_ver = 0;
  int attestation_sec_level = -1;
  int keymaster_ver = 0;
  int keymaster_sec_level = -1;
  if (!read_asn1_int_or_enum(p, seq_end, V_ASN1_INTEGER, attestation_ver) ||
      !read_asn1_int_or_enum(p, seq_end, V_ASN1_ENUMERATED,
                             attestation_sec_level) ||
      !read_asn1_int_or_enum(p, seq_end, V_ASN1_INTEGER, keymaster_ver) ||
      !read_asn1_int_or_enum(p, seq_end, V_ASN1_ENUMERATED,
                             keymaster_sec_level)) {
    res.error = "Failed to parse attestation versions or security levels";
    return res;
  }
  (void)attestation_ver;
  (void)keymaster_ver;

  long chal_len = 0;
  const int chal_rc = ASN1_get_object(&p, &chal_len, &tag, &xclass,
                                      static_cast<long>(seq_end - p));
  if ((chal_rc & 0x80) != 0 || xclass != V_ASN1_UNIVERSAL ||
      tag != V_ASN1_OCTET_STRING || chal_len < 0 || (p + chal_len) > seq_end) {
    res.error = "Failed to parse attestationChallenge OCTET STRING";
    return res;
  }
  const std::string_view got_challenge(reinterpret_cast<const char *>(p),
                                       static_cast<std::size_t>(chal_len));
  if (!constant_time_equals(got_challenge, expected_challenge)) {
    res.error = "Attestation challenge mismatch";
    return res;
  }

  res.security_level = std::min(attestation_sec_level, keymaster_sec_level);
  if (!allow_software_level && res.security_level < 1) {
    res.error =
        "Software-backed Android Keystore rejected (TEE or StrongBox required)";
    return res;
  }

  res.ok = true;
  return res;
}

std::optional<std::string>
cert_sha256_fingerprint_colon(const std::string &cert_pem) {
  auto cert = parse_x509_pem(cert_pem);
  if (!cert)
    return std::nullopt;
  unsigned char md[EVP_MAX_MD_SIZE]{};
  unsigned int md_len = 0;
  if (X509_digest(cert.get(), EVP_sha256(), md, &md_len) != 1 || md_len == 0) {
    return std::nullopt;
  }
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(static_cast<std::size_t>(md_len) * 3 - 1);
  for (unsigned int i = 0; i < md_len; ++i) {
    if (i > 0)
      out.push_back(':');
    out.push_back(kHex[(md[i] >> 4) & 0x0F]);
    out.push_back(kHex[md[i] & 0x0F]);
  }
  return out;
}

std::string extract_cert_cn_from_pem(const std::string &cert_pem) {
  auto cert = parse_x509_pem(cert_pem);
  if (!cert)
    return {};
  X509_NAME *subj = X509_get_subject_name(cert.get());
  if (!subj)
    return {};
  std::array<char, 256> buf{};
  const int n = X509_NAME_get_text_by_NID(subj, NID_commonName, buf.data(),
                                          static_cast<int>(buf.size()));
  if (n <= 0)
    return {};
  return std::string(buf.data(), static_cast<std::size_t>(std::min<int>(
                                     n, static_cast<int>(buf.size() - 1))));
}

std::optional<std::vector<uint8_t>>
sign_x509_private_key_sha256(const std::string &private_key_pem,
                             std::span<const uint8_t> message) {
  auto pkey = load_private_key_pem(private_key_pem);
  if (!pkey)
    return std::nullopt;
  raii::EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx)
    return std::nullopt;
  if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr,
                         pkey.get()) != 1) {
    return std::nullopt;
  }
  if (EVP_DigestSignUpdate(ctx.get(), message.data(), message.size()) != 1) {
    return std::nullopt;
  }
  std::size_t sig_len = 0;
  if (EVP_DigestSignFinal(ctx.get(), nullptr, &sig_len) != 1) {
    return std::nullopt;
  }
  std::vector<uint8_t> sig(sig_len);
  if (EVP_DigestSignFinal(ctx.get(), sig.data(), &sig_len) != 1) {
    return std::nullopt;
  }
  sig.resize(sig_len);
  return sig;
}

BoundE2eKeyVerifyResult
verify_bound_e2e_public_key(const std::string &e2e_public_key_pem,
                            const std::string &e2e_key_signature_b64,
                            const std::string &master_cert_pem,
                            const std::string &pinned_ca_cert_pem) {
  BoundE2eKeyVerifyResult res;
  if (!is_valid_ecdsa_p256_public_key_pem(e2e_public_key_pem)) {
    res.error = "Invalid E2E P-256 public key PEM";
    return res;
  }
  auto sig_bytes = base64_decode(e2e_key_signature_b64);
  if (!sig_bytes || sig_bytes->empty()) {
    res.error = "Missing or malformed e2e_key_signature_b64";
    return res;
  }
  auto master_cert = parse_x509_pem(master_cert_pem);
  auto ca_cert = parse_x509_pem(pinned_ca_cert_pem);
  if (!master_cert || !ca_cert) {
    res.error = "Malformed Master or pinned CA certificate PEM";
    return res;
  }
  if (X509_cmp_current_time(X509_get0_notBefore(master_cert.get())) > 0 ||
      X509_cmp_current_time(X509_get0_notAfter(master_cert.get())) < 0) {
    res.error = "Master certificate is expired or not yet valid";
    return res;
  }

  X509StorePtr store(X509_STORE_new());
  X509StoreCtxPtr sctx(X509_STORE_CTX_new());
  if (!store || !sctx || X509_STORE_add_cert(store.get(), ca_cert.get()) != 1 ||
      X509_STORE_CTX_init(sctx.get(), store.get(), master_cert.get(), nullptr) !=
          1 ||
      X509_verify_cert(sctx.get()) != 1) {
    res.error = "Master certificate failed verification against pinned CA";
    return res;
  }

  const std::string cn = extract_cert_cn_from_pem(master_cert_pem);
  res.master_cn = cn;
  if (cn != "mass-master") {
    res.error = "E2E binding certificate CN must be 'mass-master', got '" + cn + "'";
    return res;
  }

  raii::EvpPkeyPtr master_pub(X509_get_pubkey(master_cert.get()));
  if (!master_pub) {
    res.error = "Unable to extract public key from Master certificate";
    return res;
  }

  const std::string canonical = "MASS-E2E-KEY-V1\n" + e2e_public_key_pem;
  raii::EvpMdCtxPtr vctx(EVP_MD_CTX_new());
  if (!vctx ||
      EVP_DigestVerifyInit(vctx.get(), nullptr, EVP_sha256(), nullptr,
                           master_pub.get()) != 1 ||
      EVP_DigestVerifyUpdate(vctx.get(), canonical.data(), canonical.size()) !=
          1 ||
      EVP_DigestVerifyFinal(vctx.get(), sig_bytes->data(), sig_bytes->size()) !=
          1) {
    res.error = "E2E public key signature verification failed against Master certificate";
    return res;
  }

  res.ok = true;
  return res;
}

bool is_reserved_controller_cn(std::string_view cn) {
  std::string low(cn);
  for (char &ch : low) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return low == "mass-master" || low == "mass-ide" ||
         low == "mass-e2e-client" || low == "mass-internal-ca" ||
         low == "mass-node";
}

IssuedNodeCert
issue_node_mtls_certificate(const std::string &ca_cert_pem,
                            const std::string &ca_key_pem,
                            const std::string &node_id,
                            const std::vector<std::string> &extra_ips,
                            const std::vector<std::string> &extra_dns,
                            int valid_days) {
  IssuedNodeCert res;
  if (node_id.empty() || node_id.size() > 64) {
    res.error = "node_id must be between 1 and 64 characters";
    return res;
  }
  for (unsigned char ch : node_id) {
    if (!std::isalnum(ch) && ch != '-' && ch != '_' && ch != '.') {
      res.error = "node_id contains invalid characters (allowed: A-Z, a-z, 0-9, -, _, .)";
      return res;
    }
  }
  if (is_reserved_controller_cn(node_id)) {
    res.error = "node_id '" + node_id + "' is a reserved controller or shared CN";
    return res;
  }

  auto ca_cert = parse_x509_pem(ca_cert_pem);
  auto ca_key = load_private_key_pem(ca_key_pem);
  if (!ca_cert || !ca_key) {
    res.error = "Invalid CA certificate or CA private key PEM";
    return res;
  }

  raii::EvpPkeyPtr node_pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  if (!node_pkey) {
    res.error = "Failed to generate ECDSA P-256 keypair for node";
    return res;
  }
  auto exported = export_keypair_pem(node_pkey.get());
  if (!exported) {
    res.error = "Failed to serialize node private key PEM";
    return res;
  }

  raii::X509Ptr cert(X509_new());
  if (!cert) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to allocate X509 structure";
    return res;
  }
  X509_set_version(cert.get(), 2);

  // Random positive 128-bit serial number
  std::array<unsigned char, 16> serial_bytes{};
  if (RAND_bytes(serial_bytes.data(), static_cast<int>(serial_bytes.size())) != 1) {
    secure_zero_string(exported->private_pem);
    res.error = "RAND_bytes failed generating certificate serial";
    return res;
  }
  serial_bytes[0] &= 0x7F;
  if (serial_bytes[0] == 0)
    serial_bytes[0] = 1;
  struct BnDeleter {
    void operator()(BIGNUM *b) const noexcept {
      if (b)
        BN_free(b);
    }
  };
  std::unique_ptr<BIGNUM, BnDeleter> bn(
      BN_bin2bn(serial_bytes.data(), static_cast<int>(serial_bytes.size()), nullptr));
  if (!bn || !BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(cert.get()))) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to assign certificate serial number";
    return res;
  }

  const long validity_sec = static_cast<long>(std::max(1, valid_days)) * 86400L;
  X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300);
  X509_gmtime_adj(X509_getm_notAfter(cert.get()), validity_sec);
  X509_set_pubkey(cert.get(), node_pkey.get());

  X509_NAME *subj = X509_get_subject_name(cert.get());
  if (!subj ||
      X509_NAME_add_entry_by_txt(
          subj, "CN", MBSTRING_ASC,
          reinterpret_cast<const unsigned char *>(node_id.c_str()), -1, -1,
          0) != 1 ||
      X509_set_issuer_name(cert.get(), X509_get_subject_name(ca_cert.get())) !=
          1) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to set certificate subject/issuer names";
    return res;
  }

  auto add_ext = [&](int nid, const std::string &val) -> bool {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, ca_cert.get(), cert.get(), nullptr, nullptr, 0);
    X509_EXTENSION *ext =
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char *>(val.c_str()));
    if (!ext)
      return false;
    const bool added = (X509_add_ext(cert.get(), ext, -1) == 1);
    X509_EXTENSION_free(ext);
    return added;
  };

  std::string san = "DNS:localhost,DNS:" + node_id + ",IP:127.0.0.1";
  for (const auto &d : extra_dns) {
    if (!d.empty() && d != "localhost" && d != node_id &&
        d.find_first_of(", \t\r\n") == std::string::npos) {
      san += ",DNS:" + d;
    }
  }
  for (const auto &ip : extra_ips) {
    if (!ip.empty() && ip != "127.0.0.1" &&
        ip.find_first_of(", \t\r\n") == std::string::npos) {
      san += ",IP:" + ip;
    }
  }

  if (!add_ext(NID_basic_constraints, "critical,CA:FALSE") ||
      !add_ext(NID_key_usage, "critical,digitalSignature,keyEncipherment") ||
      !add_ext(NID_ext_key_usage, "serverAuth,clientAuth") ||
      !add_ext(NID_subject_key_identifier, "hash") ||
      !add_ext(NID_authority_key_identifier, "keyid,issuer") ||
      !add_ext(NID_subject_alt_name, san)) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to attach X.509 v3 extensions (check IP/DNS SAN values)";
    return res;
  }

  if (X509_sign(cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to sign node certificate with CA key";
    return res;
  }

  raii::BioPtr cert_bio(BIO_new(BIO_s_mem()));
  if (!cert_bio || PEM_write_bio_X509(cert_bio.get(), cert.get()) != 1) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to serialize node certificate PEM";
    return res;
  }

  auto cert_str = bio_to_string(cert_bio.get(), false);
  if (!cert_str) {
    secure_zero_string(exported->private_pem);
    res.error = "Failed to read serialized node certificate PEM";
    return res;
  }
  res.cert_pem = std::move(*cert_str);
  res.key_pem = std::move(exported->private_pem);
  if (auto fp = cert_sha256_fingerprint_colon(res.cert_pem)) {
    res.fingerprint_sha256 = std::move(*fp);
  }
  res.ok = true;
  return res;
}

} // namespace mass::crypto
