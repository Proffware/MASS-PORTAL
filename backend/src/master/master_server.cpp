#include "mass/master_server.hpp"
#include "mass/crypto.hpp"
#include "mass/ssa.hpp"
#include "mass/webui.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <fstream>
#include <future>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <regex>
#include <span>
#include <sstream>
#include <thread>

namespace mass::master {

namespace {

void configure_tls13_only(httplib::SSLServer& svr) {
    if (SSL_CTX* ctx = svr.ssl_context()) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 |
                                     SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    }
}

std::string read_active_tunnel_url(const std::string& override_url = "") {
    if (!override_url.empty()) return override_url;
    std::ifstream ifs("mass_tunnel.log");
    if (!ifs.is_open()) return {};
    static const std::regex url_re(R"(https://[a-zA-Z0-9-]+\.trycloudflare\.com)");
    std::string line, found;
    while (std::getline(ifs, line)) {
        std::smatch m;
        if (std::regex_search(line, m, url_re)) {
            found = m[0].str();
        }
    }
    return found;
}

void send_json(httplib::Response& res, int status, const nlohmann::json& body) {
    res.status = status;
    res.set_content(body.dump(), "application/json");
}

std::pair<std::string, int> parse_host_port(const std::string& url, int default_port = 8445) {
    std::string s = url;
    const auto scheme_pos = s.find("://");
    if (scheme_pos != std::string::npos) {
        s = s.substr(scheme_pos + 3);
    }
    const auto slash_pos = s.find('/');
    if (slash_pos != std::string::npos) {
        s = s.substr(0, slash_pos);
    }
    const auto colon_pos = s.rfind(':');
    if (colon_pos != std::string::npos) {
        try {
            return {s.substr(0, colon_pos), std::stoi(s.substr(colon_pos + 1))};
        } catch (...) {}
    }
    return {s, default_port};
}

std::unique_ptr<httplib::SSLClient> make_node_mtls_client(
    const std::string& control_url,
    const MasterConfig& cfg,
    const std::string& expected_node_cn = "") {
    const auto [host, port] = parse_host_port(control_url, 8445);
    auto cli = std::make_unique<httplib::SSLClient>(
        host, port, cfg.server_cert_path, cfg.server_key_path);
    cli->set_ca_cert_path(cfg.ca_cert_path);
    cli->enable_server_certificate_verification(true);
    cli->enable_server_hostname_verification(false);
    const bool enforce_cn = cfg.enforce_node_cert_cn;
    cli->set_server_certificate_verifier([enforce_cn, expected_node_cn](SSL* ssl) -> bool {
        if (!ssl) return false;
        X509* raw_cert = SSL_get1_peer_certificate(ssl);
        if (!raw_cert) return false;
        std::unique_ptr<X509, decltype(&X509_free)> cert(raw_cert, &X509_free);
        if (X509_cmp_current_time(X509_get0_notBefore(cert.get())) > 0 ||
            X509_cmp_current_time(X509_get0_notAfter(cert.get())) < 0) {
            return false;
        }
        if (enforce_cn && !expected_node_cn.empty()) {
            const std::string peer_cn = crypto::extract_peer_cert_cn(ssl);
            if (peer_cn.empty() || peer_cn != expected_node_cn) {
                return false;
            }
        }
        return true;
    });
    cli->set_connection_timeout(5, 0);
    return cli;
}

std::string b64_encode_utf8(const std::string& s) {
    return crypto::base64_encode(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()), s.size()));
}

std::string compute_remote_parent(const std::string& raw_path) {
    if (raw_path.empty() || raw_path == "/") return {};
    std::string p = raw_path;
    while (p.size() > 1 && (p.back() == '/' || p.back() == '\\')) {
        if (p.size() == 3 && p[1] == ':') {
            return {}; // Windows drive root like "C:\"
        }
        p.pop_back();
    }
    const auto slash = p.find_last_of("/\\");
    if (slash == std::string::npos) return {};
    if (slash == 0) return "/";
    if (slash == 2 && p.size() >= 3 && p[1] == ':') {
        return p.substr(0, 3);
    }
    return p.substr(0, slash);
}

} // namespace

MasterServer::MasterServer(
    MasterConfig config,
    storage::Database& db,
    licensing::LicensePayload license,
    std::string machine_id)
    : config_(std::move(config)),
      db_(db),
      license_(std::move(license)),
      machine_id_(std::move(machine_id)),
      nonce_store_(std::chrono::seconds{30}),
      ide_nonce_store_(std::chrono::seconds{30}),
      attestation_challenge_store_(std::chrono::seconds{60}) {
    e2e_keypair_ = crypto::generate_ecdsa_p256_keypair();
    webui_signer_keypair_ = crypto::generate_ecdsa_p256_keypair();
    if (!config_.ai_endpoints.empty()) {
        ssa::set_custom_ai_endpoints(config_.ai_endpoints);
    }
    if (e2e_keypair_ && !config_.server_cert_path.empty() && !config_.server_key_path.empty()) {
        std::ifstream cert_ifs(config_.server_cert_path, std::ios::binary);
        if (cert_ifs.is_open()) {
            std::ostringstream ss;
            ss << cert_ifs.rdbuf();
            master_cert_pem_ = ss.str();
        }
        std::ifstream key_ifs(config_.server_key_path, std::ios::binary);
        if (key_ifs.is_open()) {
            std::ostringstream ss;
            ss << key_ifs.rdbuf();
            std::string server_key_pem = ss.str();
            crypto::SecureStringGuard key_guard(server_key_pem);
            const std::string canonical = "MASS-E2E-KEY-V1\n" + e2e_keypair_->public_pem;
            const std::span<const uint8_t> msg(
                reinterpret_cast<const uint8_t*>(canonical.data()), canonical.size());
            if (auto sig = crypto::sign_x509_private_key_sha256(server_key_pem, msg)) {
                e2e_key_sig_b64_ = crypto::base64_encode(*sig);
            }
        }
    }
    if (!config_.attestation_roots_path.empty()) {
        std::ifstream ifs(config_.attestation_roots_path, std::ios::binary);
        if (ifs.is_open()) {
            std::ostringstream ss;
            ss << ifs.rdbuf();
            trusted_attestation_roots_pem_ = ss.str();
        }
    }
}

MasterServer::~MasterServer() {
    if (e2e_keypair_) {
        crypto::secure_zero_string(e2e_keypair_->private_pem);
    }
    if (webui_signer_keypair_) {
        crypto::secure_zero_string(webui_signer_keypair_->private_pem);
    }
    crypto::secure_zero_string(config_.cf_access_client_secret);
}

int MasterServer::run() {
    // Reconcile any stale node statuses left online from a prior run
    db_.mark_stale_nodes_offline(20);

    // Portal HTTPS server (:6277, TLS 1.3)
    httplib::SSLServer portal_svr(
        config_.server_cert_path.c_str(),
        config_.server_key_path.c_str());

#ifndef MASS_VERSION_TAG
#define MASS_VERSION_TAG "V5.3.0"
#endif

    if (!portal_svr.is_valid()) {
        std::cerr << "[MASS Master " MASS_VERSION_TAG "] Failed to initialize TLS 1.3 Portal server.\n"
                  << "  cert=" << config_.server_cert_path << " key=" << config_.server_key_path << "\n";
        ERR_print_errors_fp(stderr);
        return 1;
    }
    configure_tls13_only(portal_svr);
    portal_svr.set_payload_max_length(config_.max_payload_bytes);
    portal_svr.new_task_queue = [] { return new httplib::ThreadPool(16); };
    portal_svr.set_read_timeout(900, 0);
    portal_svr.set_write_timeout(900, 0);
    portal_svr.set_keep_alive_max_count(1000);
    portal_svr.set_keep_alive_timeout(30);

    // Node coordinator mTLS server (:8444, TLS 1.3 + client cert)
    httplib::SSLServer node_svr(
        config_.server_cert_path.c_str(),
        config_.server_key_path.c_str(),
        config_.ca_cert_path.c_str());

    if (!node_svr.is_valid()) {
        std::cerr << "[MASS Master " MASS_VERSION_TAG "] Failed to initialize mTLS Node Coordinator server.\n"
                  << "  ca=" << config_.ca_cert_path << "\n";
        ERR_print_errors_fp(stderr);
        return 1;
    }
    configure_tls13_only(node_svr);
    node_svr.set_payload_max_length(config_.max_payload_bytes);
    if (SSL_CTX* nctx = node_svr.ssl_context()) {
        SSL_CTX_set_verify(nctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    struct PortalRequestCtx {
        std::string method;
        std::string path;
        std::string nonce;
        std::string signature_b64;
        std::string raw_wire_body;
        std::string plaintext_body;
        std::string client_epk_pem;
        bool e2e_encrypted = false;
    };

    auto check_cf_access = [&](const httplib::Request& req, httplib::Response& res) -> bool {
        if (config_.cf_access_client_id.empty() && config_.cf_access_client_secret.empty()) {
            return true;
        }
        const std::string got_id  = req.get_header_value("CF-Access-Client-Id");
        const std::string got_sec = req.get_header_value("CF-Access-Client-Secret");
        const bool id_ok  = config_.cf_access_client_id.empty() ||
                            crypto::constant_time_equals(got_id, config_.cf_access_client_id);
        const bool sec_ok = config_.cf_access_client_secret.empty() ||
                            crypto::constant_time_equals(got_sec, config_.cf_access_client_secret);
        if (!id_ok || !sec_ok) {
            send_json(res, 403, {{"error", "Cloudflare Access service token authentication failed"}});
            return false;
        }
        return true;
    };

    auto authenticate_and_unwrap_portal = [&](const httplib::Request& req,
                                              httplib::Response& res,
                                              PortalRequestCtx& ctx,
                                              bool allow_plain_binary = false) -> bool {
        if (!check_cf_access(req, res)) return false;

        const bool is_cf = req.has_header("CF-Ray") || req.has_header("CF-Connecting-IP");
        const std::string e2e_hdr = req.get_header_value("X-MASS-E2E");
        const bool is_e2e = (e2e_hdr == "v1");

        const auto paired = db_.get_paired_device();
        const std::optional<std::string> pub_pem =
            paired ? std::optional<std::string>(paired->device_public_key_pem) : std::nullopt;

        const std::string nonce = req.get_header_value("X-MASS-Nonce");
        const std::string sig   = req.get_header_value("X-MASS-Signature");

        const auto auth_res = auth::verify_request_signature(
            nonce_store_, pub_pem, req.method, req.path, req.body, nonce, sig);

        if (!auth_res.ok) {
            send_json(res, auth_res.http_status, {{"error", auth_res.error}});
            return false;
        }

        if (!allow_plain_binary && (config_.require_e2e || (is_cf && !config_.allow_plaintext_tunnel)) && !is_e2e) {
            send_json(res, 426, {{"error", "Application-layer E2E encryption (X-MASS-E2E: v1) is required"}});
            return false;
        }

        ctx.method        = req.method;
        ctx.path          = req.path;
        ctx.nonce         = nonce;
        ctx.signature_b64 = sig;
        ctx.raw_wire_body = req.body;
        ctx.e2e_encrypted = is_e2e;

        if (is_e2e) {
            const std::string client_pub_b64 = req.get_header_value("X-MASS-E2E-Client-Pub");
            if (!client_pub_b64.empty()) {
                if (auto epk_der = crypto::base64_decode(client_pub_b64)) {
                    if (auto epk_pem = crypto::spki_der_to_public_key_pem(*epk_der)) {
                        ctx.client_epk_pem = *epk_pem;
                    }
                }
            }
            if (!req.body.empty()) {
                if (!e2e_keypair_) {
                    send_json(res, 500, {{"error", "Server E2E keypair unavailable"}});
                    return false;
                }
                const std::string aad = req.method + "\n" + req.path + "\n" + nonce;
                auto dec = crypto::decrypt_e2e_envelope_p256_aes_gcm(
                    e2e_keypair_->private_pem, req.body, aad, nonce);
                if (!dec.ok) {
                    send_json(res, 400, {{"error", dec.error}});
                    return false;
                }
                ctx.plaintext_body.assign(
                    reinterpret_cast<const char*>(dec.plaintext.data()),
                    dec.plaintext.size());
                if (!dec.plaintext.empty()) {
                    crypto::secure_zero(dec.plaintext.data(), dec.plaintext.size());
                }
                if (!dec.peer_ephemeral_pub_pem.empty()) {
                    ctx.client_epk_pem = std::move(dec.peer_ephemeral_pub_pem);
                }
            }
        } else {
            ctx.plaintext_body = req.body;
        }
        return true;
    };

    auto authenticate_portal = [&](const httplib::Request& req, httplib::Response& res) -> bool {
        PortalRequestCtx unused;
        return authenticate_and_unwrap_portal(req, res, unused, true);
    };

    auto send_portal_raw_json = [&](httplib::Response& res,
                                    int status,
                                    const std::string& json_str,
                                    const PortalRequestCtx& ctx) {
        if (ctx.e2e_encrypted && !ctx.client_epk_pem.empty()) {
            const std::string aad = "RESP\n" + ctx.path + "\n" + ctx.nonce;
            auto enc = crypto::encrypt_e2e_response_p256_aes_gcm(
                ctx.client_epk_pem,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(json_str.data()), json_str.size()),
                aad,
                ctx.nonce);
            if (enc) {
                res.set_header("X-MASS-E2E", "v1");
                res.status = status;
                res.set_content(*enc, "application/json");
                return;
            }
        }
        res.status = status;
        res.set_content(json_str, "application/json");
    };

    auto send_portal_json = [&](httplib::Response& res,
                                int status,
                                const nlohmann::json& body,
                                const PortalRequestCtx& ctx) {
        std::string dumped = body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
        crypto::SecureStringGuard dump_guard(dumped);
        send_portal_raw_json(res, status, dumped, ctx);
    };

    auto make_origin_fwd_headers = [&](const PortalRequestCtx& ctx,
                                       const std::string& cmd_sig_b64 = "") -> httplib::Headers {
        httplib::Headers hdrs;
        if (!ctx.nonce.empty() && !ctx.signature_b64.empty()) {
            hdrs.emplace("X-MASS-Origin-Actor", "phone");
            hdrs.emplace("X-MASS-Origin-Method", ctx.method);
            hdrs.emplace("X-MASS-Origin-Path", ctx.path);
            hdrs.emplace("X-MASS-Origin-Nonce", ctx.nonce);
            hdrs.emplace("X-MASS-Origin-Signature", ctx.signature_b64);
            if (!ctx.raw_wire_body.empty()) {
                hdrs.emplace("X-MASS-Origin-Body-B64", b64_encode_utf8(ctx.raw_wire_body));
            }
            if (!cmd_sig_b64.empty()) {
                hdrs.emplace("X-MASS-Cmd-Signature", cmd_sig_b64);
            }
        }
        return hdrs;
    };

    constexpr auto kNodeOfflineTimeout = std::chrono::seconds{20};

    auto is_node_online_locked = [&](const std::string& nid) -> bool {
        auto it = node_last_heartbeat_.find(nid);
        if (it == node_last_heartbeat_.end()) return false;
        return (std::chrono::steady_clock::now() - it->second) <= kNodeOfflineTimeout;
    };

    auto lower_str = [](std::string s) {
        for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    };

    auto resolve_online_target = [&](const std::string& requested_id,
                                     const std::string& fallback_id = "")
        -> std::optional<std::pair<std::string, std::string>> {
        std::lock_guard<std::mutex> lock(telemetry_mutex_);
        auto try_resolve = [&](const std::string& cand)
            -> std::optional<std::pair<std::string, std::string>> {
            if (cand.empty()) return std::nullopt;
            if (auto it = node_control_urls_.find(cand);
                it != node_control_urls_.end() && is_node_online_locked(cand)) {
                return std::make_pair(cand, it->second);
            }
            const std::string cand_low = lower_str(cand);
            for (const auto& [nid, url] : node_control_urls_) {
                if (lower_str(nid) == cand_low && is_node_online_locked(nid)) {
                    return std::make_pair(nid, url);
                }
            }
            for (const auto& [nid, snap] : live_telemetry_) {
                if (!snap.hostname.empty() && lower_str(snap.hostname) == cand_low &&
                    is_node_online_locked(nid)) {
                    if (auto uit = node_control_urls_.find(nid); uit != node_control_urls_.end()) {
                        return std::make_pair(nid, uit->second);
                    }
                }
            }
            return std::nullopt;
        };

        const std::string rlow = lower_str(requested_id);
        if (rlow != "all" && rlow != "local" && rlow != "default") {
            if (auto found = try_resolve(requested_id)) return found;
        }
        if (!fallback_id.empty()) {
            if (auto found = try_resolve(fallback_id)) return found;
        }
        return std::nullopt;
    };

    auto resolve_node_endpoint = [&](const std::string& node_id) -> std::optional<std::string> {
        if (auto resolved = resolve_online_target(node_id)) {
            return resolved->second;
        }
        return std::nullopt;
    };

    auth::IpRateLimiter challenge_limiter(config_.challenge_rate_limit_per_min, std::chrono::seconds{60});
    auth::IpRateLimiter pair_limiter(config_.pair_rate_limit_per_min, std::chrono::seconds{60});

    portal_svr.Get("/v1/auth/challenge", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_cf_access(req, res)) return;
        const std::string client_ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!challenge_limiter.allow(client_ip)) {
            send_json(res, 429, {{"error", "Rate limit exceeded"}});
            return;
        }
        const std::string nonce = nonce_store_.issue();
        if (nonce.empty()) {
            send_json(res, 500, {{"error", "Failed to generate cryptographic nonce"}});
            return;
        }
        nlohmann::json resp = {
            {"nonce", nonce},
            {"ttl_seconds", 30},
            {"e2e_required", config_.require_e2e},
            {"attestation_required", config_.require_attestation}
        };
        if (e2e_keypair_) {
            resp["e2e_public_key_pem"] = e2e_keypair_->public_pem;
            if (!e2e_key_sig_b64_.empty() && !master_cert_pem_.empty()) {
                resp["e2e_key_signature_b64"] = e2e_key_sig_b64_;
                resp["e2e_cert_pem"] = master_cert_pem_;
            }
        }
        send_json(res, 200, resp);
    });

    portal_svr.Get("/v1/device/attestation-challenge", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_cf_access(req, res)) return;
        const std::string client_ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!pair_limiter.allow(client_ip)) {
            send_json(res, 429, {{"error", "Too many pairing attempts; try again later"}});
            return;
        }
        const std::string chal = attestation_challenge_store_.issue();
        if (chal.empty()) {
            send_json(res, 500, {{"error", "Failed to generate attestation challenge"}});
            return;
        }
        send_json(res, 200, {{"attestation_nonce", chal}, {"ttl_seconds", 60}});
    });

    portal_svr.Post("/v1/device/pair", [&](const httplib::Request& req, httplib::Response& res) {
        if (!check_cf_access(req, res)) return;
        const std::string client_ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!pair_limiter.allow(client_ip)) {
            db_.append_audit_log("unpaired_client", "device_pair", client_ip, "rate_limited_429");
            send_json(res, 429, {{"error", "Too many pairing attempts; try again later"}});
            return;
        }
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid JSON body"}});
            return;
        }

        const std::string pair_code = body.value("pair_code", "");
        const std::string pub_key   = body.value("device_public_key", "");

        if (pair_code.empty() || pub_key.empty()) {
            send_json(res, 400, {{"error", "pair_code and device_public_key are required"}});
            return;
        }

        const bool has_attestation = body.contains("attestation_chain") && body["attestation_chain"].is_array();
        if (config_.require_attestation && !has_attestation) {
            db_.append_audit_log("unpaired_client", "device_pair", "master", "rejected_missing_attestation");
            send_json(res, 403, {{"error", "Hardware Key Attestation chain is required for pairing"}});
            return;
        }

        std::vector<std::string> att_chain;
        std::string att_nonce;
        if (has_attestation) {
            att_nonce = body.value("attestation_nonce", "");
            for (const auto& c : body["attestation_chain"]) {
                if (c.is_string()) att_chain.push_back(c.get<std::string>());
            }
            if (att_nonce.empty() || !attestation_challenge_store_.consume(att_nonce)) {
                db_.append_audit_log("unpaired_client", "device_pair", "master", "rejected_invalid_att_nonce");
                send_json(res, 401, {{"error", "Invalid or expired attestation_nonce"}});
                return;
            }
            const auto att_res = crypto::verify_android_key_attestation(
                att_chain, att_nonce, pub_key, trusted_attestation_roots_pem_, false);
            if (!att_res.ok) {
                db_.append_audit_log("unpaired_client", "device_pair", "master", "rejected_attestation");
                send_json(res, 403, {{"error", att_res.error}});
                return;
            }
        }

        if (!db_.consume_pair_code(pair_code)) {
            db_.append_audit_log("unpaired_client", "device_pair", "master", "rejected_invalid_code");
            send_json(res, 401, {{"error", "Invalid or expired pairing code"}});
            return;
        }

        const auto pair_res = db_.pair_device_exclusive(pub_key);
        if (pair_res == storage::PairResult::AlreadyPaired) {
            db_.append_audit_log("unpaired_client", "device_pair", "master", "conflict_409");
            send_json(res, 409, {{"error", "A device is already paired. Revoke it first."}});
            return;
        }
        if (pair_res == storage::PairResult::InvalidKey) {
            send_json(res, 400, {{"error", "device_public_key must be a valid ECDSA P-256 PEM"}});
            return;
        }
        if (pair_res != storage::PairResult::Success) {
            send_json(res, 500, {{"error", "Database error during pairing"}});
            return;
        }

        db_.append_audit_log("android_portal", "device_pair", "master", "success");
        nlohmann::json pair_resp = {{"status", "paired"}, {"lock_mode", "exclusive_single_device"}};
        if (e2e_keypair_) {
            pair_resp["e2e_public_key_pem"] = e2e_keypair_->public_pem;
            if (!e2e_key_sig_b64_.empty() && !master_cert_pem_.empty()) {
                pair_resp["e2e_key_signature_b64"] = e2e_key_sig_b64_;
                pair_resp["e2e_cert_pem"] = master_cert_pem_;
            }
        }
        if (!config_.ca_cert_path.empty()) {
            std::ifstream ca_ifs(config_.ca_cert_path, std::ios::binary);
            if (ca_ifs.is_open()) {
                std::ostringstream ca_ss;
                ca_ss << ca_ifs.rdbuf();
                const std::string ca_pem = ca_ss.str();
                if (!ca_pem.empty()) {
                    pair_resp["ca_cert_pem"] = ca_pem;
                }
            }
        }
        send_json(res, 200, pair_resp);
    });

    auto read_file_bytes_str = [](const std::filesystem::path& p) -> std::string {
        std::ifstream ifs(p, std::ios::binary);
        if (!ifs.is_open()) return {};
        std::ostringstream ss;
        ss << ifs.rdbuf();
        return ss.str();
    };
    auto derive_ca_key_path = [&]() -> std::filesystem::path {
        std::filesystem::path ca_p(config_.ca_cert_path);
        return ca_p.has_parent_path() ? (ca_p.parent_path() / "ca.key") : std::filesystem::path("ca.key");
    };
    auto ca_sha256_compact = [&]() -> std::string {
        const std::string ca_pem = read_file_bytes_str(config_.ca_cert_path);
        if (ca_pem.empty()) return {};
        auto fp = crypto::cert_sha256_fingerprint_colon(ca_pem);
        if (!fp) return {};
        std::string hex;
        hex.reserve(64);
        for (char c : *fp) {
            if (c != ':') hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        return hex;
    };

    // Zero-pain 1-click Node Enrollment: exchanges a single-use Join Token over TLS 1.3
    // for a dedicated per-node ECDSA P-256 mTLS certificate (CN == node_id).
    portal_svr.Post("/v1/nodes/enroll", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string client_ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!pair_limiter.allow(client_ip)) {
            db_.append_audit_log("node_enroll:" + client_ip, "node_enroll", "master", "rate_limited");
            send_json(res, 429, {{"ok", false}, {"error", "Too many enrollment attempts. Wait 60 seconds."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_json(res, 400, {{"ok", false}, {"error", "Invalid JSON payload"}});
            return;
        }
        const std::string token = body.value("token", "");
        const std::string node_id = body.value("node_id", "");
        const std::string hostname = body.value("hostname", "");
        const std::string req_ip = body.value("ip", "");
        if (token.empty() || node_id.empty()) {
            send_json(res, 400, {{"ok", false}, {"error", "token and node_id are required"}});
            return;
        }
        if (node_id.size() > 64 || crypto::is_reserved_controller_cn(node_id)) {
            send_json(res, 400, {{"ok", false}, {"error", "Invalid or reserved node_id"}});
            return;
        }
        for (unsigned char ch : node_id) {
            const bool ok_ch = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
            if (!ok_ch) {
                send_json(res, 400, {{"ok", false}, {"error", "node_id may only contain A-Z, a-z, 0-9, '-', '_', '.'"}});
                return;
            }
        }
        if (!db_.consume_node_join_token(token, 5)) {
            db_.append_audit_log("node_enroll:" + client_ip, "node_enroll", node_id, "invalid_or_expired_token");
            send_json(res, 401, {{"ok", false}, {"error", "Invalid, expired, or already-used Join Token"}});
            return;
        }

        const std::string ca_cert_pem = read_file_bytes_str(config_.ca_cert_path);
        std::string ca_key_pem = read_file_bytes_str(derive_ca_key_path());
        crypto::SecureStringGuard ca_key_guard(ca_key_pem);
        if (ca_cert_pem.empty() || ca_key_pem.empty()) {
            db_.append_audit_log("node_enroll:" + client_ip, "node_enroll", node_id, "missing_ca_key");
            send_json(res, 500, {{"ok", false}, {"error", "Master CA cert/key unavailable on server"}});
            return;
        }

        std::vector<std::string> extra_ips;
        auto add_ip = [&](const std::string& ip) {
            if (!ip.empty() && ip != "unknown" && ip != "-" &&
                std::find(extra_ips.begin(), extra_ips.end(), ip) == extra_ips.end()) {
                extra_ips.push_back(ip);
            }
        };
        add_ip(req_ip);
        add_ip(client_ip);

        std::vector<std::string> extra_dns;
        if (!hostname.empty() && hostname != node_id) extra_dns.push_back(hostname);

        auto issued = crypto::issue_node_mtls_certificate(ca_cert_pem, ca_key_pem, node_id, extra_ips, extra_dns, 825);
        crypto::SecureStringGuard node_key_guard(issued.key_pem);
        if (!issued.ok) {
            db_.append_audit_log("node_enroll:" + client_ip, "node_enroll", node_id, "cert_issue_failed");
            send_json(res, 500, {{"ok", false}, {"error", "Failed to issue node certificate: " + issued.error}});
            return;
        }

        db_.append_audit_log("node_enroll:" + client_ip, "node_enroll", node_id, "ok");
        std::cout << "[MASS Master " MASS_VERSION_TAG "] Enrolled new node '" << node_id
                  << "' from " << client_ip << " (dedicated mTLS cert issued)\n";
        send_json(res, 200, {
            {"ok", true},
            {"node_id", node_id},
            {"master_mtls_port", config_.node_mtls_port},
            {"ca_crt", ca_cert_pem},
            {"node_crt", issued.cert_pem},
            {"node_key", issued.key_pem},
            {"fingerprint_sha256", issued.fingerprint_sha256},
            {"ca_sha256", ca_sha256_compact()}
        });
    });

    portal_svr.Get("/v1/health", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        db_.mark_stale_nodes_offline(20);
        const int used_nodes = db_.count_active_nodes();
        const bool full_access = db_.get_full_access();
        const auto master_net = detect_local_network_identity();
        send_portal_json(res, 200, {
            {"status", "ok"},
            {"version", MASS_VERSION_TAG},
            {"tls", "TLSv1.3"},
            {"e2e_supported", e2e_keypair_.has_value()},
            {"e2e_required", config_.require_e2e},
            {"attestation_required", config_.require_attestation},
            {"remote_url", read_active_tunnel_url(config_.remote_url_override)},
            {"portal_port", config_.portal_port},
            {"discovery_enabled", config_.enable_discovery},
            {"desktop_stream_fps", 60},
            {"master_machine_id", machine_id_},
            {"master_mac_address", master_net.mac_address},
            {"master_ip", master_net.ip_address},
            {"master_hostname", master_net.hostname},
            {"full_access", full_access},
            {"policy_mode", full_access ? "full_access" : "restricted"},
            {"quota", {
                {"used_nodes", used_nodes},
                {"base_nodes", std::max(16, license_.max_nodes)},
                {"max_nodes", 0},
                {"unlimited", true}
            }}
        }, ctx);
    });

    portal_svr.Get("/v1/settings", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        const bool full_access = db_.get_full_access();
        send_portal_json(res, 200, {
            {"full_access", full_access},
            {"policy_mode", full_access ? "full_access" : "restricted"}
        }, ctx);
    });

    portal_svr.Post("/v1/settings", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON body"}}, ctx);
            return;
        }
        if (!body.is_object() || !body.contains("full_access") || !body["full_access"].is_boolean()) {
            send_portal_json(res, 400, {{"error", "Field 'full_access' (boolean) is required"}}, ctx);
            return;
        }

        const bool full_access = body["full_access"].get<bool>();
        if (!db_.set_full_access(full_access)) {
            send_portal_json(res, 500, {{"error", "Failed to persist full_access setting"}}, ctx);
            return;
        }
        db_.append_audit_log(
            "android_portal",
            std::string("settings_full_access:") + (full_access ? "true" : "false"),
            "master",
            "ok");

        send_portal_json(res, 200, {
            {"full_access", full_access},
            {"policy_mode", full_access ? "full_access" : "restricted"}
        }, ctx);
    });

    portal_svr.Get("/v1/nodes", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        db_.mark_stale_nodes_offline(20);
        const auto nodes = db_.list_nodes();
        nlohmann::json arr = nlohmann::json::array();

        std::lock_guard<std::mutex> lock(telemetry_mutex_);
        for (const auto& n : nodes) {
            const bool online = is_node_online_locked(n.node_id);
            std::string mac = n.mac_address;
            if (auto it = live_telemetry_.find(n.node_id);
                online && it != live_telemetry_.end() && !it->second.mac_address.empty()) {
                mac = it->second.mac_address;
            }
            nlohmann::json item = {
                {"node_id", n.node_id},
                {"hostname", n.hostname},
                {"ip", n.ip},
                {"role", n.role},
                {"status", online ? "online" : "offline"},
                {"last_seen", n.last_seen},
                {"mac_address", mac}
            };
            if (auto it = live_telemetry_.find(n.node_id); it != live_telemetry_.end() && online) {
                const auto& t = it->second;
                item["cpu_percent"]       = t.cpu_percent;
                item["cpu_temp_c"]        = t.cpu_temp_c;
                item["gpu_percent"]       = t.gpu_percent;
                item["gpu_temp_c"]        = t.gpu_temp_c;
                item["gpu_vram_used_gb"]  = t.gpu_vram_used_gb;
                item["gpu_vram_total_gb"] = t.gpu_vram_total_gb;
                item["gpu_name"]          = t.gpu_name;
                item["ram_used_gb"]       = t.ram_used_gb;
                item["ram_total_gb"]      = t.ram_total_gb;
                item["disk_used_gb"]      = t.disk_used_gb;
                item["disk_total_gb"]     = t.disk_total_gb;
                item["uptime"]            = t.uptime;
                item["os_info"]           = t.os_info;
                item["last_sync"]         = t.last_sync;
                item["si_status"] = {
                    {"ollama_online", t.si_info.ollama_online},
                    {"state", t.si_info.state},
                    {"loaded_model", t.si_info.loaded_model},
                    {"vram_used_gb", t.si_info.vram_used_gb},
                    {"available_models_count", t.si_info.available_models_count},
                    {"inference_gpu_percent", t.si_info.inference_gpu_percent},
                    {"inference_gpu_temp_c", t.si_info.inference_gpu_temp_c}
                };
                nlohmann::json gpus_j = nlohmann::json::array();
                for (const auto& g : t.gpus) {
                    gpus_j.push_back({
                        {"name", g.name}, {"kind", g.kind}, {"util_percent", g.util_percent},
                        {"temp_c", g.temp_c}, {"vram_used_gb", g.vram_used_gb}, {"vram_total_gb", g.vram_total_gb}
                    });
                }
                nlohmann::json disks_j = nlohmann::json::array();
                for (const auto& d : t.disks) {
                    disks_j.push_back({
                        {"device", d.device}, {"mount", d.mount}, {"used_gb", d.used_gb},
                        {"total_gb", d.total_gb}, {"percent", d.percent}
                    });
                }
                nlohmann::json ports_j = nlohmann::json::array();
                for (const auto& p : t.network_ports) {
                    ports_j.push_back({{"name", p.name}, {"detail", p.detail}, {"active", p.active}});
                }
                item["gpus"] = std::move(gpus_j);
                item["disks"] = std::move(disks_j);
                item["network_ports"] = std::move(ports_j);
            } else {
                item["cpu_percent"]       = 0.0;
                item["cpu_temp_c"]        = 0.0;
                item["gpu_percent"]       = 0.0;
                item["gpu_temp_c"]        = 0.0;
                item["gpu_vram_used_gb"]  = 0.0;
                item["gpu_vram_total_gb"] = 0.0;
                item["gpu_name"]          = "N/A";
                item["ram_used_gb"]       = 0.0;
                item["ram_total_gb"]      = 0.0;
                item["disk_used_gb"]      = 0.0;
                item["disk_total_gb"]     = 0.0;
                item["uptime"]            = 0;
                item["last_sync"]         = n.last_seen;
                item["si_status"] = {
                    {"ollama_online", false},
                    {"state", "offline"},
                    {"loaded_model", ""},
                    {"vram_used_gb", 0.0},
                    {"available_models_count", 0},
                    {"inference_gpu_percent", 0.0},
                    {"inference_gpu_temp_c", 0.0}
                };
            }
            arr.push_back(std::move(item));
        }

        send_portal_json(res, 200, {{"nodes", arr}}, ctx);
    });

    portal_svr.Post("/v1/nodes/delete", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        if (node_id.empty()) {
            send_portal_json(res, 400, {{"error", "node_id is required"}}, ctx);
            return;
        }

        const bool db_deleted = db_.delete_node(node_id);
        bool mem_deleted = false;
        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            mem_deleted = (live_telemetry_.erase(node_id) > 0) || mem_deleted;
            mem_deleted = (node_control_urls_.erase(node_id) > 0) || mem_deleted;
            mem_deleted = (node_last_heartbeat_.erase(node_id) > 0) || mem_deleted;
        }
        if (!db_deleted && !mem_deleted) {
            send_portal_json(res, 404, {{"error", "Unknown node_id: " + node_id}}, ctx);
            return;
        }
        db_.append_audit_log("android_portal", "node_delete", node_id, "ok");
        send_portal_json(res, 200, {{"ok", true}, {"deleted_node_id", node_id}}, ctx);
    });

    // Remote shell (never logs sudo_password; masks secrets; scrubs RAM)
    portal_svr.Post("/v1/console/exec", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }

        const std::string target_node_id = body.value("target_node_id", "");
        const std::string command        = body.value("command", "");
        if (target_node_id.empty() || command.empty()) {
            send_portal_json(res, 400, {{"error", "target_node_id and command are required"}}, ctx);
            return;
        }

        const std::string masked_cmd = auth::mask_sensitive_command_for_audit(command);
        auto control_url = resolve_node_endpoint(target_node_id);
        if (!control_url) {
            db_.append_audit_log("android_portal", "console_exec:" + masked_cmd, target_node_id, "node_offline");
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }

        auto node_cli = make_node_mtls_client(*control_url, config_, target_node_id);
        node_cli->set_read_timeout(60, 0);

        std::string cmd_sig_b64 = req.get_header_value("X-MASS-Cmd-Signature");
        if (cmd_sig_b64.empty() && body.contains("cmd_sig_b64") && body["cmd_sig_b64"].is_string()) {
            cmd_sig_b64 = body["cmd_sig_b64"].get<std::string>();
        }
        const httplib::Headers fwd_hdrs = make_origin_fwd_headers(ctx, cmd_sig_b64);

        nlohmann::json forward = {{"command", command}};
        std::string sudo_pw_plain;
        crypto::SecureStringGuard sudo_guard(sudo_pw_plain);
        if (body.contains("sudo_password") && body["sudo_password"].is_string()) {
            sudo_pw_plain = body["sudo_password"].get<std::string>();
            forward["sudo_password"] = sudo_pw_plain;
        }
        std::string forward_wire = forward.dump();
        crypto::SecureStringGuard fwd_wire_guard(forward_wire);

        auto node_res = node_cli->Post("/node/exec", fwd_hdrs, forward_wire, "application/json");
        crypto::secure_zero_string(forward_wire);
        crypto::secure_zero_string(sudo_pw_plain);

        db_.append_audit_log(
            "android_portal",
            "console_exec:" + masked_cmd,
            target_node_id,
            node_res ? "ok" : "transport_error");

        if (!node_res) {
            send_portal_json(res, 502, {{"error", "Failed to reach target mass_node over mTLS"}}, ctx);
            return;
        }

        send_portal_raw_json(res, node_res->status, node_res->body, ctx);
    });

    portal_svr.Get("/v1/desktop/monitors", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        const std::string node_id = req.get_param_value("node_id");
        if (node_id.empty()) {
            send_portal_json(res, 400, {{"error", "node_id query parameter is required"}}, ctx);
            return;
        }
        auto control_url = resolve_node_endpoint(node_id);
        if (!control_url) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*control_url, config_);
        node_cli->set_read_timeout(10, 0);
        auto node_res = node_cli->Get("/node/desktop/monitors");
        if (!node_res) {
            send_portal_json(res, 502, {{"error", "Failed to query monitors from node over mTLS"}}, ctx);
            return;
        }
        send_portal_raw_json(res, node_res->status, node_res->body, ctx);
    });

    portal_svr.Get("/v1/desktop/frame", [&](const httplib::Request& req, httplib::Response& res) {
        if (!authenticate_portal(req, res)) return;

        const std::string node_id = req.get_param_value("node_id");
        const std::string quality = req.has_param("quality") ? req.get_param_value("quality") : "65";
        const std::string format  = req.has_param("format") ? req.get_param_value("format") : "json";
        const std::string monitor = req.has_param("monitor") ? req.get_param_value("monitor") : "0";

        if (node_id.empty()) {
            send_json(res, 400, {{"error", "node_id query parameter is required"}});
            return;
        }

        auto control_url = resolve_node_endpoint(node_id);
        if (!control_url) {
            send_json(res, 404, {{"error", "Target node is not connected"}});
            return;
        }

        auto node_cli = make_node_mtls_client(*control_url, config_);
        node_cli->set_read_timeout(10, 0);

        const std::string path = "/node/desktop/frame?quality=" + quality + "&format=" + format + "&monitor=" + monitor;
        auto node_res = node_cli->Get(path);
        if (!node_res) {
            send_json(res, 502, {{"error", "Failed to capture desktop frame from node over mTLS"}});
            return;
        }

        res.status = node_res->status;
        const std::string ct = node_res->get_header_value("Content-Type");
        res.set_content(node_res->body, ct.empty() ? "application/json" : ct);
    });

    // Pre-flight desktop proxy: waits up to 4s for first byte so dead streams return 502/503 instead of 200
    auto proxy_node_desktop_stream = [&](httplib::Response& res,
                                         const std::string& target_url,
                                         const std::string& node_path,
                                         const std::string& content_type) {
        struct StreamRelay {
            std::mutex mu;
            std::condition_variable cv;
            std::deque<std::string> chunks;
            bool upstream_done = false;
            bool client_aborted = false;
            int upstream_status = 0;
            std::string error_msg;
        };
        auto relay = std::make_shared<StreamRelay>();
        auto cfg_copy = config_;

        std::thread([relay, target_url, node_path, cfg_copy]() {
            auto node_cli = make_node_mtls_client(target_url, cfg_copy);
            node_cli->set_connection_timeout(5, 0);
            node_cli->set_read_timeout(30, 0);

            httplib::Request ureq;
            ureq.method = "GET";
            ureq.path = node_path;
            std::string err_body;
            int status_code = 0;

            ureq.response_handler = [&](const httplib::Response& r) -> bool {
                status_code = r.status;
                std::lock_guard<std::mutex> lk(relay->mu);
                relay->upstream_status = r.status;
                return true;
            };
            ureq.content_receiver = [&](const char* data, size_t len, uint64_t, uint64_t) -> bool {
                if (status_code != 200) {
                    if (err_body.size() < 4096) err_body.append(data, len);
                    return true;
                }
                if (len == 0) return true;
                std::unique_lock<std::mutex> lk(relay->mu);
                relay->cv.wait(lk, [&]() { return relay->client_aborted || relay->chunks.size() < 64; });
                if (relay->client_aborted) return false;
                relay->chunks.emplace_back(data, len);
                relay->cv.notify_all();
                return true;
            };

            httplib::Response ures;
            httplib::Error uerr = httplib::Error::Success;
            const bool sent_ok = node_cli->send(ureq, ures, uerr);
            std::lock_guard<std::mutex> lk(relay->mu);
            if (!sent_ok && !relay->client_aborted) {
                relay->error_msg = "Node mTLS stream error: " + httplib::to_string(uerr);
            } else if (status_code != 200 && status_code != 0) {
                const auto ej = nlohmann::json::parse(err_body, nullptr, false);
                relay->error_msg = (ej.is_object() && ej.contains("error") && ej["error"].is_string())
                    ? ej["error"].get<std::string>()
                    : ("Node returned HTTP " + std::to_string(status_code));
            }
            relay->upstream_done = true;
            relay->cv.notify_all();
        }).detach();

        std::unique_lock<std::mutex> lk(relay->mu);
        relay->cv.wait_for(lk, std::chrono::milliseconds(4000), [&]() {
            return !relay->chunks.empty() || relay->upstream_done;
        });

        if (relay->chunks.empty()) {
            const std::string err = !relay->error_msg.empty()
                ? relay->error_msg
                : "Node stream produced 0 bytes";
            const int http_err = (relay->upstream_status == 503) ? 503 : 502;
            relay->client_aborted = true;
            relay->cv.notify_all();
            lk.unlock();
            send_json(res, http_err, {{"error", err}});
            return;
        }
        lk.unlock();

        res.set_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        res.set_header("Pragma", "no-cache");
        res.set_chunked_content_provider(
            content_type,
            [relay](size_t, httplib::DataSink& sink) -> bool {
                for (;;) {
                    std::string next_chunk;
                    {
                        std::unique_lock<std::mutex> qlk(relay->mu);
                        relay->cv.wait(qlk, [&]() {
                            return !relay->chunks.empty() || relay->upstream_done || !sink.is_writable();
                        });
                        if (!sink.is_writable()) {
                            relay->client_aborted = true;
                            relay->cv.notify_all();
                            return false;
                        }
                        if (relay->chunks.empty() && relay->upstream_done) {
                            sink.done();
                            return true;
                        }
                        next_chunk = std::move(relay->chunks.front());
                        relay->chunks.pop_front();
                        relay->cv.notify_all();
                    }
                    if (!sink.write(next_chunk.data(), next_chunk.size())) {
                        std::lock_guard<std::mutex> qlk(relay->mu);
                        relay->client_aborted = true;
                        relay->cv.notify_all();
                        return false;
                    }
                }
            },
            [relay](bool) {
                std::lock_guard<std::mutex> qlk(relay->mu);
                relay->client_aborted = true;
                relay->cv.notify_all();
            });
    };

    portal_svr.Get("/v1/desktop/h264", [&](const httplib::Request& req, httplib::Response& res) {
        if (!authenticate_portal(req, res)) return;

        const std::string node_id = req.get_param_value("node_id");
        const std::string fps     = req.has_param("fps") ? req.get_param_value("fps") : "60";
        const std::string bitrate = req.has_param("bitrate") ? req.get_param_value("bitrate") : "4500";
        const std::string scale   = req.has_param("scale") ? req.get_param_value("scale") : "1920";
        const std::string monitor = req.has_param("monitor") ? req.get_param_value("monitor") : "0";

        if (node_id.empty()) {
            send_json(res, 400, {{"error", "node_id query parameter is required"}});
            return;
        }
        auto control_url = resolve_node_endpoint(node_id);
        if (!control_url) {
            send_json(res, 404, {{"error", "Target node is not connected"}});
            return;
        }

        const std::string node_path =
            "/node/desktop/h264?fps=" + fps + "&bitrate=" + bitrate + "&scale=" + scale + "&monitor=" + monitor;
        proxy_node_desktop_stream(res, *control_url, node_path, "application/octet-stream");
    });

    portal_svr.Get("/v1/desktop/stream", [&](const httplib::Request& req, httplib::Response& res) {
        if (!authenticate_portal(req, res)) return;

        const std::string node_id = req.get_param_value("node_id");
        const std::string fps     = req.has_param("fps") ? req.get_param_value("fps") : "30";
        const std::string quality = req.has_param("quality") ? req.get_param_value("quality") : "60";
        const std::string scale   = req.has_param("scale") ? req.get_param_value("scale") : "1280";
        const std::string monitor = req.has_param("monitor") ? req.get_param_value("monitor") : "0";

        if (node_id.empty()) {
            send_json(res, 400, {{"error", "node_id query parameter is required"}});
            return;
        }

        auto control_url = resolve_node_endpoint(node_id);
        if (!control_url) {
            send_json(res, 404, {{"error", "Target node is not connected"}});
            return;
        }

        const std::string node_path =
            "/node/desktop/stream?fps=" + fps + "&quality=" + quality + "&scale=" + scale + "&monitor=" + monitor;
        proxy_node_desktop_stream(
            res, *control_url, node_path, "multipart/x-mixed-replace; boundary=massframe");
    });

    portal_svr.Post("/v1/desktop/input", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }

        const std::string target_node_id = body.value("target_node_id", "");
        if (target_node_id.empty()) {
            send_portal_json(res, 400, {{"error", "target_node_id is required"}}, ctx);
            return;
        }

        auto control_url = resolve_node_endpoint(target_node_id);
        if (!control_url) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }

        static std::mutex input_cli_mu;
        static std::unordered_map<std::string, decltype(make_node_mtls_client(*control_url, config_))> input_clients;
        std::lock_guard<std::mutex> cli_lock(input_cli_mu);
        auto& node_cli = input_clients[*control_url];
        if (!node_cli) {
            node_cli = make_node_mtls_client(*control_url, config_);
            node_cli->set_keep_alive(true);
            node_cli->set_read_timeout(5, 0);
        }
        auto node_res = node_cli->Post("/node/desktop/input", body.dump(), "application/json");
        if (!node_res) {
            node_cli = make_node_mtls_client(*control_url, config_);
            node_cli->set_keep_alive(true);
            node_cli->set_read_timeout(5, 0);
            node_res = node_cli->Post("/node/desktop/input", body.dump(), "application/json");
        }
        if (!node_res) {
            input_clients.erase(*control_url);
            send_portal_json(res, 502, {{"error", "Failed to forward desktop input to node over mTLS"}}, ctx);
            return;
        }

        send_portal_raw_json(res, node_res->status, node_res->body, ctx);
    });

    auto discover_mesh_models = [&]() -> std::vector<ssa::LocalModelInfo> {
        std::vector<ssa::LocalModelInfo> all_models = ssa::discover_local_models();
        for (auto& m : all_models) {
            m.compute_node_id = "master";
            m.compute_hostname = "Master";
        }

        std::vector<std::tuple<std::string, std::string, std::string>> online_nodes;
        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            for (const auto& [nid, url] : node_control_urls_) {
                if (is_node_online_locked(nid) && !url.empty()) {
                    std::string hn = nid;
                    if (auto it = live_telemetry_.find(nid); it != live_telemetry_.end() && !it->second.hostname.empty()) {
                        hn = it->second.hostname;
                    }
                    online_nodes.emplace_back(nid, hn, url);
                }
            }
        }

        std::vector<std::future<std::vector<ssa::LocalModelInfo>>> futs;
        for (const auto& [nid, hn, url] : online_nodes) {
            futs.push_back(std::async(std::launch::async, [&, nid, hn, url]() {
                std::vector<ssa::LocalModelInfo> found;
                auto cli = make_node_mtls_client(url, config_, nid);
                cli->set_connection_timeout(1, 500000);
                cli->set_read_timeout(5, 0);
                if (auto r = cli->Get("/node/ai/models"); r && r->status == 200) {
                    const auto j = nlohmann::json::parse(r->body, nullptr, false);
                    if (j.is_object() && j.contains("models") && j["models"].is_array()) {
                        for (const auto& item : j["models"]) {
                            if (!item.is_object()) continue;
                            ssa::LocalModelInfo info;
                            info.id = item.value("id", "");
                            if (info.id.empty()) continue;
                            info.name = item.value("name", info.id);
                            info.runtime = item.value("runtime", "Ollama");
                            info.quant = item.value("quant", "unknown");
                            info.context_window = item.value("context_window", 0);
                            info.running = item.value("running", false);
                            info.vram_gb = item.value("vram_gb", 0.0);
                            info.status = item.value("status", "available");
                            info.endpoint_url = item.value("endpoint_url", "");
                            info.compute_node_id = nid;
                            info.compute_hostname = hn;
                            found.push_back(std::move(info));
                        }
                    }
                }
                return found;
            }));
        }

        std::unordered_set<std::string> master_local_keys;
        for (const auto& m : all_models) {
            master_local_keys.insert(m.id + "|" + m.endpoint_url);
        }

        for (std::size_t idx = 0; idx < futs.size(); ++idx) {
            try {
                const bool is_loopback_node =
                    (std::get<2>(online_nodes[idx]).find("127.0.0.1") != std::string::npos ||
                     std::get<2>(online_nodes[idx]).find("localhost") != std::string::npos);
                auto sub = futs[idx].get();
                for (auto& m : sub) {
                    if (is_loopback_node && master_local_keys.count(m.id + "|" + m.endpoint_url) > 0) {
                        continue;
                    }
                    all_models.push_back(std::move(m));
                }
            } catch (...) {
            }
        }
        return all_models;
    };

    auto make_webui_cmd_sig_headers = [&](const std::string& target_node_id,
                                          const std::string& action,
                                          const nlohmann::json& params) -> httplib::Headers {
        httplib::Headers hdrs;
        if (!webui_signer_keypair_) return hdrs;
        std::array<uint8_t, 16> rnd{};
        if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) return hdrs;
        static constexpr char kHex[] = "0123456789abcdef";
        std::string nonce;
        nonce.reserve(32);
        for (uint8_t b : rnd) {
            nonce.push_back(kHex[(b >> 4) & 0xF]);
            nonce.push_back(kHex[b & 0xF]);
        }
        const std::string expected_cmd =
            (params.is_object() && params.contains("command") && params["command"].is_string())
                ? params["command"].get<std::string>()
                : action;
        const std::string payload = "CMD\n" + target_node_id + "\n" + expected_cmd + "\n" + nonce;
        const std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
        if (auto sig = crypto::sign_ecdsa_p256(webui_signer_keypair_->private_pem, sp)) {
            hdrs.emplace("X-MASS-Origin-Actor", "webui");
            hdrs.emplace("X-MASS-Origin-Nonce", nonce);
            hdrs.emplace("X-MASS-Cmd-Signature", crypto::base64_encode(*sig));
        }
        return hdrs;
    };

    auto sync_webui_signer_to_node = [&](const std::string& control_url, const std::string& expected_cn) {
        nlohmann::json sync_body = nlohmann::json::object();
        if (auto pdev = db_.get_paired_device()) sync_body["paired_device_pubkey_pem"] = pdev->device_public_key_pem;
        if (auto ide_pub = db_.get_ide_public_key()) sync_body["ide_pubkey_pem"] = *ide_pub;
        if (webui_signer_keypair_) sync_body["webui_pubkey_pem"] = webui_signer_keypair_->public_pem;
        auto sync_cli = make_node_mtls_client(control_url, config_, expected_cn);
        sync_cli->set_connection_timeout(3, 0);
        sync_cli->set_read_timeout(4, 0);
        sync_cli->Post("/node/sync-signers", sync_body.dump(), "application/json");
    };

    portal_svr.Get("/v1/ssa/models", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        const auto models = discover_mesh_models();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& m : models) {
            arr.push_back({
                {"id", m.id},
                {"name", m.name},
                {"runtime", m.runtime},
                {"quant", m.quant},
                {"context_window", m.context_window},
                {"running", m.running},
                {"vram_gb", m.vram_gb},
                {"status", m.status},
                {"endpoint_url", m.endpoint_url},
                {"compute_node_id", m.compute_node_id},
                {"compute_hostname", m.compute_hostname}
            });
        }
        send_portal_json(res, 200, {{"models", arr}}, ctx);
    });

    auto execute_action_on_node = [&](const std::string& action_id,
                                      const ssa::ProposedAction& prop,
                                      const std::string& fallback_node_id = "",
                                      const httplib::Headers& origin_hdrs = {}) -> ssa::ExecutedActionRecord {
        ssa::ExecutedActionRecord rec;
        rec.action_id = action_id;
        rec.target_node_id = prop.target_node_id;
        rec.action = prop.action;
        rec.params = prop.params.is_object() ? prop.params : nlohmann::json::object();

        auto resolved = resolve_online_target(prop.target_node_id, fallback_node_id);
        if (!resolved) {
            rec.ok = false;
            rec.exit_code = -1;
            rec.summary = "Target node is not connected: " + prop.target_node_id;
            rec.error = "Target node is not connected";
            db_.append_audit_log("ssa_agent", "node_action:" + prop.action, prop.target_node_id, "node_offline");
            return rec;
        }
        rec.target_node_id = resolved->first;
        const std::string& control_url = resolved->second;

        auto node_cli = make_node_mtls_client(control_url, config_, rec.target_node_id);
        node_cli->set_connection_timeout(5, 0);
        node_cli->set_read_timeout(310, 0);
        node_cli->set_write_timeout(60, 0);

        nlohmann::json req_payload = {
            {"action", prop.action},
            {"params", rec.params}
        };
        httplib::Headers eff_hdrs = origin_hdrs;
        if (eff_hdrs.empty() && webui_signer_keypair_) {
            eff_hdrs = make_webui_cmd_sig_headers(rec.target_node_id, prop.action, rec.params);
        }
        auto node_res = node_cli->Post("/node/action", eff_hdrs, req_payload.dump(), "application/json");
        if (node_res && node_res->status == 401 && origin_hdrs.empty() && webui_signer_keypair_ &&
            node_res->body.find("No trusted signer public key") != std::string::npos) {
            sync_webui_signer_to_node(control_url, rec.target_node_id);
            eff_hdrs = make_webui_cmd_sig_headers(rec.target_node_id, prop.action, rec.params);
            node_res = node_cli->Post("/node/action", eff_hdrs, req_payload.dump(), "application/json");
        }
        if (!node_res) {
            rec.ok = false;
            rec.exit_code = -1;
            rec.summary = "Failed to reach target mass_node over mTLS";
            rec.error = "mTLS transport failure to " + control_url;
            db_.append_audit_log("ssa_agent", "node_action:" + prop.action, rec.target_node_id, "transport_error");
            return rec;
        }

        const auto nj = nlohmann::json::parse(node_res->body, nullptr, false);
        if (nj.is_object()) {
            rec.ok = nj.value("ok", node_res->status == 200);
            rec.exit_code = nj.value("exit_code", rec.ok ? 0 : 1);
            rec.summary = nj.value("summary", "");
            rec.output = nj.value("output", "");
            rec.error = nj.value("error", "");
        } else {
            rec.ok = (node_res->status == 200);
            rec.exit_code = rec.ok ? 0 : 1;
            rec.summary = rec.ok ? ("Executed " + prop.action) : ("Node HTTP " + std::to_string(node_res->status));
            rec.output = node_res->body;
            if (!rec.ok) rec.error = node_res->body;
        }

        db_.append_audit_log(
            "ssa_agent",
            "node_action:" + prop.action,
            rec.target_node_id,
            rec.ok ? "ok" : "failed");
        return rec;
    };

    struct ValidatedSsaReq {
        bool ok = false;
        int err_status = 400;
        nlohmann::json err_body;
        std::string model_id;
        std::string compute_node_id = "master";
        std::string compute_runtime;
        std::string compute_endpoint_url;
        std::string policy_mode; // "" (Android full_access) | "hybrid" | "autonomous" | "strict"
        std::string query;
        std::string scope_node = "all";
        std::string canonical_scope_node = "all";
        std::string session_id;
        bool attach_screenshot = false;
    };

    auto validate_ssa_request = [&](const std::string& raw_body) -> ValidatedSsaReq {
        ValidatedSsaReq v;
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(raw_body);
        } catch (...) {
            v.err_body = {{"error", "Invalid JSON"}};
            return v;
        }
        if (!body.is_object()) {
            v.err_body = {{"error", "Request body must be a JSON object"}};
            return v;
        }
        if (!body.contains("model_id") || !body["model_id"].is_string() ||
            !body.contains("query") || !body["query"].is_string()) {
            v.err_body = {{"error", "model_id and query (strings) are required"}};
            return v;
        }
        v.model_id = body["model_id"].get<std::string>();
        v.query    = body["query"].get<std::string>();
        if (v.model_id.empty() || v.query.empty()) {
            v.err_body = {{"error", "model_id and query must not be empty"}};
            return v;
        }
        if (body.contains("scope_node_id") && !body["scope_node_id"].is_null()) {
            if (!body["scope_node_id"].is_string()) {
                v.err_body = {{"error", "scope_node_id must be a string or null"}};
                return v;
            }
            const std::string raw_scope = body["scope_node_id"].get<std::string>();
            if (!raw_scope.empty()) v.scope_node = raw_scope;
        }
        if (body.contains("session_id") && !body["session_id"].is_null()) {
            if (!body["session_id"].is_string()) {
                v.err_body = {{"error", "session_id must be a string or null"}};
                return v;
            }
            v.session_id = body["session_id"].get<std::string>();
        }
        if (body.contains("attach_screenshot") && body["attach_screenshot"].is_boolean()) {
            v.attach_screenshot = body["attach_screenshot"].get<bool>();
        }
        if (body.contains("compute_node_id") && body["compute_node_id"].is_string()) {
            const std::string cid = body["compute_node_id"].get<std::string>();
            if (!cid.empty()) v.compute_node_id = cid;
        }
        if (body.contains("runtime") && body["runtime"].is_string()) {
            v.compute_runtime = body["runtime"].get<std::string>();
        }
        if (body.contains("endpoint_url") && body["endpoint_url"].is_string()) {
            v.compute_endpoint_url = body["endpoint_url"].get<std::string>();
        }
        if (body.contains("policy_mode") && body["policy_mode"].is_string()) {
            const std::string pm = body["policy_mode"].get<std::string>();
            if (pm == "hybrid" || pm == "autonomous" || pm == "strict") {
                v.policy_mode = pm;
            }
        }
        if (v.compute_node_id != "master") {
            auto c_res = resolve_online_target(v.compute_node_id);
            if (!c_res) {
                v.err_status = 404;
                v.err_body = {{"error", "Compute AI node is not connected: " + v.compute_node_id}};
                return v;
            }
            v.compute_node_id = c_res->first;
        }
        if (v.scope_node != "all") {
            auto resolved = resolve_online_target(v.scope_node);
            if (!resolved) {
                v.err_status = 404;
                v.err_body = {{"error", "Target scope_node_id is not connected: " + v.scope_node}};
                return v;
            }
            v.canonical_scope_node = resolved->first;
        }
        v.ok = true;
        return v;
    };

    auto strip_think_for_history = [&](const std::string& raw) -> std::string {
        std::string out = raw;
        for (;;) {
            const std::string low = lower_str(out);
            const auto s = low.find("<think>");
            if (s == std::string::npos) break;
            const auto e = low.find("</think>", s + 7);
            if (e == std::string::npos) {
                out.erase(s);
                break;
            }
            out.erase(s, (e + 8) - s);
        }
        std::size_t a = 0;
        while (a < out.size() && std::isspace(static_cast<unsigned char>(out[a]))) ++a;
        std::size_t b = out.size();
        while (b > a && std::isspace(static_cast<unsigned char>(out[b - 1]))) --b;
        return out.substr(a, b - a);
    };

    auto run_ssa_turn = [&](const ValidatedSsaReq& v,
                            const ssa::SsaStreamCallback& on_delta,
                            const std::function<void(const std::string&)>& on_status)
        -> std::pair<int, nlohmann::json> {
        std::string default_node_id = v.canonical_scope_node;
        nlohmann::json ctx_arr = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            if (default_node_id == "all") {
                std::string online_fallback;
                for (const auto& [nid, _url] : node_control_urls_) {
                    if (is_node_online_locked(nid)) {
                        online_fallback = nid;
                        break;
                    }
                }
                if (!online_fallback.empty()) {
                    default_node_id = online_fallback;
                } else if (!node_control_urls_.empty()) {
                    default_node_id = node_control_urls_.begin()->first;
                } else if (!live_telemetry_.empty()) {
                    default_node_id = live_telemetry_.begin()->first;
                } else {
                    default_node_id = "node-01";
                }
            }
            for (const auto& [nid, snap] : live_telemetry_) {
                if ((v.canonical_scope_node == "all" || v.canonical_scope_node == nid) &&
                    is_node_online_locked(nid)) {
                    ctx_arr.push_back({
                        {"node_id", snap.node_id},
                        {"hostname", snap.hostname},
                        {"status", "online"},
                        {"platform", snap.platform},
                        {"username", snap.username},
                        {"home_dir", snap.home_dir},
                        {"desktop_dir", snap.desktop_dir},
                        {"cpu_percent", snap.cpu_percent},
                        {"cpu_temp_c", snap.cpu_temp_c},
                        {"gpu_name", snap.gpu_name},
                        {"gpu_percent", snap.gpu_percent},
                        {"gpu_temp_c", snap.gpu_temp_c},
                        {"gpu_vram_used_gb", snap.gpu_vram_used_gb},
                        {"gpu_vram_total_gb", snap.gpu_vram_total_gb},
                        {"ram_used_gb", snap.ram_used_gb},
                        {"ram_total_gb", snap.ram_total_gb},
                        {"disk_used_gb", snap.disk_used_gb},
                        {"disk_total_gb", snap.disk_total_gb},
                        {"uptime", snap.uptime},
                        {"os_info", snap.os_info}
                    });
                }
            }
        }

        std::vector<std::string> images_b64;
        if (v.attach_screenshot || ssa::is_visual_screen_query(v.query)) {
            if (on_status) on_status("capturing_screen");
            if (auto ep = resolve_node_endpoint(default_node_id)) {
                auto node_cli = make_node_mtls_client(*ep, config_);
                node_cli->set_connection_timeout(3, 0);
                node_cli->set_read_timeout(8, 0);
                if (auto fr = node_cli->Get("/node/desktop/frame?quality=60&format=json");
                    fr && fr->status == 200) {
                    const auto fj = nlohmann::json::parse(fr->body, nullptr, false);
                    if (fj.is_object() && fj.contains("frame_b64") && fj["frame_b64"].is_string()) {
                        const std::string b64 = fj["frame_b64"].get<std::string>();
                        if (!b64.empty()) images_b64.push_back(b64);
                    }
                }
            }
        }

        static std::mutex mem_io_mutex_;
        auto sanitize_session_id = [](const std::string& raw) -> std::string {
            std::string out;
            out.reserve(std::min<std::size_t>(raw.size(), 64));
            for (unsigned char ch : raw) {
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
                    out.push_back(static_cast<char>(ch));
                    if (out.size() >= 64) break;
                }
            }
            return out.empty() ? "default" : out;
        };
        auto session_memory_path = [&](const std::string& sid) -> std::filesystem::path {
            std::filesystem::path base = std::filesystem::path(config_.db_path).parent_path();
            if (base.empty()) base = std::filesystem::current_path();
            return base / "si_memory" / sanitize_session_id(sid) / "mem.md";
        };
        auto read_session_memory_md = [&](const std::string& sid) -> std::string {
            std::lock_guard<std::mutex> lk(mem_io_mutex_);
            const auto p = session_memory_path(sid);
            std::error_code ec;
            if (!std::filesystem::is_regular_file(p, ec)) return {};
            std::ifstream ifs(p, std::ios::binary);
            if (!ifs.is_open()) return {};
            std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (content.size() > 32768) content.resize(32768);
            return content;
        };
        auto append_session_memory_entry = [&](const std::string& sid,
                                               const std::string& user_q,
                                               const std::string& assistant_ans,
                                               const std::vector<ssa::ExecutedActionRecord>& actions) {
            std::lock_guard<std::mutex> lk(mem_io_mutex_);
            const auto p = session_memory_path(sid);
            std::error_code ec;
            std::filesystem::create_directories(p.parent_path(), ec);
            if (ec) return;
            std::string existing;
            if (std::filesystem::is_regular_file(p, ec)) {
                std::ifstream ifs(p, std::ios::binary);
                if (ifs.is_open()) {
                    existing.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                }
            }
            if (existing.empty()) {
                existing = "# SI Session Memory (`" + sanitize_session_id(sid) + "`)\n\n"
                           "## Pinned Notes\n"
                           "<!-- Permanent facts, preferences, or constraints for this chat. -->\n\n"
                           "## Conversation Log\n";
            } else if (existing.find("## Conversation Log") == std::string::npos) {
                existing += "\n\n## Conversation Log\n";
            }

            const std::time_t now_t = std::time(nullptr);
            std::tm tm_buf{};
#ifdef _WIN32
            gmtime_s(&tm_buf, &now_t);
#else
            gmtime_r(&now_t, &tm_buf);
#endif
            char ts[32] = {};
            std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M UTC", &tm_buf);

            auto compact_line = [](std::string s, std::size_t max_len) {
                for (char& c : s) {
                    if (c == '\r' || c == '\n') c = ' ';
                }
                while (s.find("  ") != std::string::npos) {
                    s.replace(s.find("  "), 2, " ");
                }
                if (s.size() > max_len) s = s.substr(0, max_len) + "...";
                return s;
            };

            const std::string clean_reply = strip_think_for_history(assistant_ans);
            std::ostringstream entry;
            entry << "\n### " << ts << "\n";
            entry << "- **User:** " << compact_line(user_q, 260) << "\n";
            if (!actions.empty()) {
                entry << "- **Actions:** ";
                for (std::size_t i = 0; i < actions.size(); ++i) {
                    if (i) entry << "; ";
                    entry << "`" << actions[i].action << "` on `" << actions[i].target_node_id << "` ("
                          << (actions[i].ok ? "ok" : "failed") << ")";
                }
                entry << "\n";
            }
            entry << "- **Summary:** " << compact_line(clean_reply, 520) << "\n";

            existing += entry.str();

            // Keep mem.md crisp (< 24 KB) by trimming oldest Conversation Log entries while preserving Pinned Notes
            constexpr std::size_t kMaxMemBytes = 24576;
            if (existing.size() > kMaxMemBytes) {
                const std::string marker = "## Conversation Log\n";
                const auto mpos = existing.find(marker);
                if (mpos != std::string::npos) {
                    const std::size_t log_start = mpos + marker.size();
                    std::string head = existing.substr(0, log_start);
                    std::string log_body = existing.substr(log_start);
                    while (head.size() + log_body.size() > kMaxMemBytes) {
                        const auto first = log_body.find("\n### ");
                        if (first == std::string::npos) break;
                        const auto second = log_body.find("\n### ", first + 5);
                        if (second == std::string::npos) break;
                        log_body.erase(0, second);
                    }
                    existing = head + log_body;
                }
            }

            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            if (ofs.is_open()) {
                ofs.write(existing.data(), static_cast<std::streamsize>(existing.size()));
            }
        };

        std::string session_id;
        std::string prompt_with_history;
        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            if (!v.session_id.empty()) {
                session_id = v.session_id;
            } else {
                session_id = "sess_" + std::to_string(next_ssa_session_seq_++);
            }
            auto& sess = ssa_sessions_[session_id];
            sess.session_id = session_id;
            sess.model_id = v.model_id;
            sess.turn_executed_actions.clear();

            const std::string mem_md = read_session_memory_md(session_id);
            std::ostringstream oss;
            if (!mem_md.empty()) {
                oss << "Persistent session memory (mem.md — retain facts, preferences, and prior context for this chat):\n"
                    << "---\n" << mem_md << "\n---\n\n";
            }

            if (!sess.history.empty()) {
                constexpr std::size_t kMaxHistoryTurns = 24;
                constexpr std::size_t kMaxHistoryChars = 48000;
                const std::size_t floor_idx =
                    (sess.history.size() > kMaxHistoryTurns) ? (sess.history.size() - kMaxHistoryTurns) : 0;
                std::size_t chosen_start = sess.history.size();
                std::size_t used_chars = 0;
                for (std::size_t i = sess.history.size(); i > floor_idx; --i) {
                    const auto& turn = sess.history[i - 1];
                    const std::string clean_prev = strip_think_for_history(turn.assistant_answer);
                    const std::size_t turn_chars = turn.user_query.size() + clean_prev.size() + 32;
                    if (chosen_start < sess.history.size() && used_chars + turn_chars > kMaxHistoryChars) {
                        break;
                    }
                    used_chars += turn_chars;
                    chosen_start = i - 1;
                }
                oss << "Previous conversation in this session:\n";
                for (std::size_t i = chosen_start; i < sess.history.size(); ++i) {
                    oss << "User: " << sess.history[i].user_query << "\n"
                        << "Assistant: " << strip_think_for_history(sess.history[i].assistant_answer) << "\n";
                }
                oss << "\nCurrent user request:\n" << v.query;
                prompt_with_history = oss.str();
            } else {
                if (!mem_md.empty()) {
                    oss << "Current user request:\n" << v.query;
                    prompt_with_history = oss.str();
                } else {
                    prompt_with_history = v.query;
                }
            }
        }

        auto invoke_compute_model = [&](const std::string& prompt_text,
                                        const std::vector<std::string>& imgs) -> ssa::SsaQueryResponse {
            if (v.compute_node_id.empty() || v.compute_node_id == "master") {
                auto r = ssa::stream_local_model_at(
                    v.model_id, v.compute_runtime, v.compute_endpoint_url,
                    ctx_arr.dump(), prompt_text, imgs, on_delta, 900);
                r.compute_node_id = "master";
                return r;
            }
            auto ep = resolve_online_target(v.compute_node_id);
            if (!ep) {
                return {false, v.model_id, v.compute_runtime, "",
                        "Compute node offline: " + v.compute_node_id, v.compute_node_id};
            }
            auto cli = make_node_mtls_client(ep->second, config_, ep->first);
            cli->set_connection_timeout(5, 0);
            cli->set_read_timeout(900, 0);
            cli->set_write_timeout(60, 0);
            const auto gcfg = ssa::get_llm_generation_config();
            nlohmann::json qbody = {
                {"model_id", v.model_id},
                {"runtime", v.compute_runtime},
                {"endpoint_url", v.compute_endpoint_url},
                {"telemetry_context", ctx_arr.dump()},
                {"query", prompt_text},
                {"images_b64", imgs},
                {"timeout_seconds", 900},
                {"gen_config", {{"num_ctx", gcfg.num_ctx}, {"max_tokens", gcfg.max_tokens}, {"temperature", gcfg.temperature}}}
            };
            auto resp = cli->Post("/node/ai/query", qbody.dump(), "application/json");
            if (!resp) {
                return {false, v.model_id, v.compute_runtime, "",
                        "Failed to reach Edge-Node AI at " + ep->first, ep->first};
            }
            const auto rj = nlohmann::json::parse(resp->body, nullptr, false);
            if (!rj.is_object()) {
                return {false, v.model_id, v.compute_runtime, "",
                        "Invalid Edge-Node AI response (HTTP " + std::to_string(resp->status) + ")", ep->first};
            }
            ssa::SsaQueryResponse out;
            out.ok = rj.value("ok", resp->status == 200);
            out.model_id = rj.value("model_id", v.model_id);
            out.runtime = rj.value("runtime", v.compute_runtime.empty() ? "Ollama" : v.compute_runtime);
            out.answer = rj.value("answer", "");
            out.error = rj.value("error", "");
            out.compute_node_id = ep->first;
            if (out.ok && on_delta && !out.answer.empty()) {
                on_delta("", out.answer);
            }
            return out;
        };

        if (on_status) on_status("thinking");
        auto ssa_res = invoke_compute_model(prompt_with_history, images_b64);
        db_.append_audit_log(
            v.compute_node_id == "master" ? "android_portal" : ("mesh_brain:" + v.compute_node_id),
            "ssa_query:" + v.model_id, v.scope_node, ssa_res.ok ? "ok" : "error");

        if (!ssa_res.ok) {
            return {502, {{"error", ssa_res.error}}};
        }

        const bool full_access =
            v.policy_mode == "autonomous" ? true :
            (v.policy_mode == "strict" ? false :
            (v.policy_mode == "hybrid" ? false : db_.get_full_access()));
        const bool is_hybrid_policy = (v.policy_mode == "hybrid");
        std::string clean_answer = ssa::strip_action_tags_preserve_think(ssa_res.answer);

        std::vector<ssa::ExecutedActionRecord> turn_executed;
        const bool is_deterministic =
            !ssa::resolve_proposed_actions(v.query, "", default_node_id, turn_executed).empty();
        bool llm_initiated = !is_deterministic && ssa::has_llm_action_tag(ssa_res.answer);
        auto proposed = ssa::resolve_proposed_actions(
            v.query, ssa_res.answer, default_node_id, turn_executed);

        auto contains_any = [&](const std::string& hay, std::initializer_list<const char*> needles) {
            for (const char* nd : needles) {
                if (hay.find(nd) != std::string::npos) return true;
            }
            return false;
        };

        // Anti-hallucination guard: if LLM had malformed tool syntax OR prose claimed execution
        // without calling any tool, perform one corrective prompt retry before answering.
        if (proposed.empty()) {
            const std::string raw_low = lower_str(ssa_res.answer);
            const std::string q_low = lower_str(v.query);
            const bool had_tag_attempt =
                raw_low.find("<mass_action") != std::string::npos ||
                raw_low.find("<tool_call") != std::string::npos ||
                raw_low.find("<function_call") != std::string::npos;
            const bool prose_claims_exec = contains_any(lower_str(clean_answer), {
                "oluşturdum", "olusturdum", "çalıştırdım", "calistirdim", "açtım", "actim",
                "sildim", "taşıdım", "tasidim", "başlattım", "baslattim", "kapattım", "kapattim",
                "executed", "created the file", "launched ", "ran the command"
            });
            const bool no_tool_guard =
                contains_any(q_low, {"hiçbir dosya", "sistem aracı çalıştırma", "do not run any tool",
                                     "remember this unique reference", "what was the unique reference",
                                     "durum nedir", "sistem durumu nedir"});
            if (!no_tool_guard && (had_tag_attempt || prose_claims_exec)) {
                if (on_status) on_status("executing_tools");
                const std::string repair_prompt =
                    "Previous assistant output FAILED to execute any real tool on node '" + default_node_id +
                    "'. Do NOT claim success in plain text. Call the exact real tool now to satisfy:\n" + v.query;
                const auto retry_res = invoke_compute_model(repair_prompt, {});
                if (retry_res.ok) {
                    auto retry_props = ssa::resolve_proposed_actions(
                        v.query, retry_res.answer, default_node_id, turn_executed);
                    if (!retry_props.empty()) {
                        ssa_res = retry_res;
                        clean_answer = ssa::strip_action_tags_preserve_think(retry_res.answer);
                        proposed = std::move(retry_props);
                        llm_initiated = true;
                    } else if (had_tag_attempt || prose_claims_exec) {
                        clean_answer = strip_think_for_history(retry_res.answer) +
                            "\n\n⚠️ Uyarı: Model geçerli bir araç çağrısı üretmedi; hedef cihazda gerçek bir komut yürütülmedi.";
                    }
                }
            }
        }

        auto ensure_think_block = [&](const std::string& ans,
                                      const std::vector<ssa::ProposedAction>& prop_list,
                                      const std::vector<ssa::ExecutedActionRecord>& exec_list) -> std::string {
            std::string fixed = ans;
            std::string low = lower_str(fixed);
            const auto open_pos = low.find("<think>");
            if (open_pos != std::string::npos) {
                if (low.find("</think>", open_pos + 7) == std::string::npos) {
                    fixed += "\n</think>";
                }
                return fixed;
            }
            std::ostringstream th;
            th << "[SI Model] " << v.model_id << " (Ollama)\n"
               << "[Hedef / Kapsam] " << default_node_id
               << " | [Politika] " << (full_access ? "Tam Erişim (Doğrudan Yürütme)" : "Kısıtlı Mod (Onay Gerekli)") << "\n"
               << "[İstek Analizi] \"" << v.query << "\"";
            if (!exec_list.empty()) {
                for (const auto& ex : exec_list) {
                    th << "\n[Yürütülen Araç] " << ex.action << " @ " << ex.target_node_id
                       << " -> exit=" << ex.exit_code << " (" << ex.summary << ")";
                }
            } else if (!prop_list.empty()) {
                for (const auto& pr : prop_list) {
                    th << "\n[Planlanan Araç] " << pr.action << " @ "
                       << (pr.target_node_id.empty() ? default_node_id : pr.target_node_id)
                       << " params=" << pr.params.dump();
                }
            } else {
                th << "\n[Karar] Sistem aracı gerektirmeyen doğrudan yanıt / telemetri analizi.";
            }
            return "<think>\n" + th.str() + "\n</think>\n" + fixed;
        };

        if (proposed.empty()) {
            if (clean_answer.empty()) {
                clean_answer = "⚠️ Model metin veya araç çağrısı üretmedi; hiçbir işlem yapılmadı.";
            }
            clean_answer = ensure_think_block(clean_answer, proposed, turn_executed);
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                ssa_sessions_[session_id].history.push_back({v.query, clean_answer});
            }
            append_session_memory_entry(session_id, v.query, clean_answer, turn_executed);
            return {200, {
                {"model_id", ssa_res.model_id},
                {"runtime", ssa_res.runtime},
                {"session_id", session_id},
                {"status", "completed"},
                {"full_access", full_access},
                {"requires_approval", false},
                {"answer", clean_answer},
                {"pending_actions", nlohmann::json::array()},
                {"executed_actions", nlohmann::json::array()}
            }};
        }

        for (auto& p : proposed) {
            if (v.canonical_scope_node != "all") {
                p.target_node_id = v.canonical_scope_node;
            } else if (auto res_tgt = resolve_online_target(p.target_node_id, default_node_id)) {
                p.target_node_id = res_tgt->first;
            } else if (p.target_node_id.empty()) {
                p.target_node_id = default_node_id;
            }
        }

        // Hybrid Mode (policy_mode == "hybrid"):
        // Read-only observation actions auto-execute across the mesh (up to 4 ReAct rounds),
        // while any mutating action (shell, write/edit/delete, kill, power) pauses for human approval!
        auto queue_pending_actions = [&](const std::vector<ssa::ProposedAction>& to_queue) -> nlohmann::json {
            nlohmann::json queued_arr = nlohmann::json::array();
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            const auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            for (const auto& p : to_queue) {
                ssa::PendingActionRecord pend;
                pend.action_id = "act_" + std::to_string(next_ssa_action_seq_++);
                pend.session_id = session_id;
                pend.compute_node_id = v.compute_node_id;
                pend.target_node_id = p.target_node_id.empty() ? default_node_id : p.target_node_id;
                pend.action = p.action;
                pend.params = p.params.is_object() ? p.params : nlohmann::json::object();
                pend.description = p.description.empty()
                    ? ("Execute " + p.action + " on " + pend.target_node_id)
                    : p.description;
                pend.status = "pending";
                pend.created_at = now_epoch;
                pend.model_id = v.model_id;
                pend.original_query = v.query;

                queued_arr.push_back(pend.to_json());
                pending_ssa_actions_.push_back(std::move(pend));
            }
            return queued_arr;
        };

        if (is_hybrid_policy) {
            nlohmann::json pending_mut_arr = nlohmann::json::array();
            for (int hybrid_round = 0; hybrid_round < 4 && !proposed.empty(); ++hybrid_round) {
                std::vector<ssa::ProposedAction> read_only_batch;
                std::vector<ssa::ProposedAction> mutating_batch;
                for (const auto& p : proposed) {
                    if (ssa::is_read_only_action(p.action)) read_only_batch.push_back(p);
                    else mutating_batch.push_back(p);
                }

                if (!read_only_batch.empty()) {
                    if (on_status) on_status("executing_tools");
                    for (const auto& rp : read_only_batch) {
                        std::string act_id;
                        {
                            std::lock_guard<std::mutex> slock(ssa_mutex_);
                            act_id = "act_" + std::to_string(next_ssa_action_seq_++);
                            decided_ssa_action_ids_.insert(act_id);
                        }
                        ssa::ProposedAction eff = rp;
                        if (eff.target_node_id.empty()) eff.target_node_id = default_node_id;
                        auto exec_rec = execute_action_on_node(act_id, eff, default_node_id);
                        exec_rec.compute_node_id = v.compute_node_id;
                        turn_executed.push_back(exec_rec);
                        {
                            std::lock_guard<std::mutex> slock(ssa_mutex_);
                            recent_ssa_actions_.push_back(exec_rec);
                            if (recent_ssa_actions_.size() > 100) recent_ssa_actions_.erase(recent_ssa_actions_.begin());
                            ssa_sessions_[session_id].turn_executed_actions.push_back(exec_rec);
                        }
                    }
                }

                if (!mutating_batch.empty()) {
                    pending_mut_arr = queue_pending_actions(mutating_batch);
                    break;
                }

                // Feed read-only observation back to the Edge-Node / Master Brain!
                if (on_status) on_status("react_observation");
                std::ostringstream obs;
                obs << "Original user request:\n" << v.query << "\n\n[Tool Observation]\n";
                for (const auto& ex : turn_executed) {
                    std::string snip = !ex.output.empty() ? ex.output : ex.error;
                    if (snip.size() > 6000) snip = snip.substr(0, 6000) + "\n... (truncated)";
                    obs << "- Action: " << ex.action << " on " << ex.target_node_id
                        << " | ok=" << (ex.ok ? "true" : "false")
                        << " | exit=" << ex.exit_code << "\n";
                    if (!snip.empty()) obs << "Output:\n" << snip << "\n";
                }
                obs << "\nIf another tool call is strictly needed, invoke it now; otherwise answer concisely based on the observation.";

                const auto obs_res = invoke_compute_model(obs.str(), {});
                if (!obs_res.ok) break;
                clean_answer = ssa::strip_action_tags_preserve_think(obs_res.answer);
                proposed = ssa::resolve_proposed_actions("__react_continuation__", obs_res.answer, default_node_id, turn_executed);
                for (auto& np : proposed) {
                    if (v.canonical_scope_node != "all") np.target_node_id = v.canonical_scope_node;
                    else if (np.target_node_id.empty()) np.target_node_id = default_node_id;
                }
            }

            nlohmann::json exec_arr = nlohmann::json::array();
            for (const auto& e : turn_executed) exec_arr.push_back(e.to_json());
            const bool has_pending = !pending_mut_arr.empty();
            if (has_pending && clean_answer.empty()) {
                clean_answer = "Hibrit mod: okuma/gozlem tamamlandi; hedef makinede degisiklik yapacak eylem onayinizi bekliyor.";
            }
            clean_answer = ensure_think_block(clean_answer, {}, turn_executed);
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                ssa_sessions_[session_id].history.push_back({v.query, clean_answer});
            }
            append_session_memory_entry(session_id, v.query, clean_answer, turn_executed);
            return {200, {
                {"compute_node_id", v.compute_node_id},
                {"target_node_id", default_node_id},
                {"model_id", ssa_res.model_id},
                {"runtime", ssa_res.runtime},
                {"session_id", session_id},
                {"status", has_pending ? "awaiting_approval" : "completed"},
                {"full_access", false},
                {"requires_approval", has_pending},
                {"answer", clean_answer},
                {"pending_actions", std::move(pending_mut_arr)},
                {"executed_actions", std::move(exec_arr)}
            }};
        }

        // Restricted Mode (full_access == false): queue proposed action(s) without executing
        if (!full_access) {
            nlohmann::json queued_arr = queue_pending_actions(proposed);
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                clean_answer = "Kısıtlı mod aktif: önerilen eylem yürütülmeden önce onayınızı bekliyor.";
                clean_answer = ensure_think_block(clean_answer, proposed, turn_executed);
                ssa_sessions_[session_id].history.push_back({v.query, clean_answer});
            }

            return {200, {
                {"compute_node_id", v.compute_node_id},
                {"target_node_id", default_node_id},
                {"model_id", ssa_res.model_id},
                {"runtime", ssa_res.runtime},
                {"session_id", session_id},
                {"status", "awaiting_approval"},
                {"full_access", false},
                {"requires_approval", true},
                {"answer", clean_answer},
                {"pending_actions", std::move(queued_arr)},
                {"executed_actions", nlohmann::json::array()}
            }};
        }

        // Full Access Mode (full_access == true): execute proposed action(s) immediately,
        // supporting multi-step sequential continuation (up to 4 steps).
        if (on_status) on_status("executing_tools");
        for (int step = 0; step < 4 && !proposed.empty(); ++step) {
            for (const auto& p : proposed) {
                std::string act_id;
                {
                    std::lock_guard<std::mutex> slock(ssa_mutex_);
                    act_id = "act_" + std::to_string(next_ssa_action_seq_++);
                    decided_ssa_action_ids_.insert(act_id);
                }
                ssa::ProposedAction eff = p;
                if (eff.target_node_id.empty()) eff.target_node_id = default_node_id;
                auto exec_rec = execute_action_on_node(act_id, eff, default_node_id);
                exec_rec.compute_node_id = v.compute_node_id;
                turn_executed.push_back(exec_rec);
                {
                    std::lock_guard<std::mutex> slock(ssa_mutex_);
                    recent_ssa_actions_.push_back(exec_rec);
                    if (recent_ssa_actions_.size() > 100) {
                        recent_ssa_actions_.erase(recent_ssa_actions_.begin());
                    }
                    ssa_sessions_[session_id].turn_executed_actions.push_back(exec_rec);
                }
            }
            proposed = ssa::resolve_proposed_actions(v.query, "", default_node_id, turn_executed);
        }

        // Follow-up synthesis with executed tool output
        if (llm_initiated && !turn_executed.empty()) {
            for (int react_round = 0; react_round < 3; ++react_round) {
                if (on_status) on_status("react_observation");
                std::ostringstream obs;
                obs << "Original user request:\n" << v.query << "\n\n[Tool Observation]\n";
                for (const auto& ex : turn_executed) {
                    std::string snip = !ex.output.empty() ? ex.output : ex.error;
                    if (snip.size() > 6000) snip = snip.substr(0, 6000) + "\n... (truncated)";
                    obs << "- Action: " << ex.action << " on " << ex.target_node_id
                        << " | params=" << ex.params.dump()
                        << " | ok=" << (ex.ok ? "true" : "false")
                        << " | exit=" << ex.exit_code
                        << " | summary: " << ex.summary << "\n";
                    if (!snip.empty()) obs << "Output:\n" << snip << "\n";
                }
                obs << "\nIf another tool call is strictly needed, invoke it now; "
                    << "otherwise answer concisely based strictly on the observation above.";

                const auto obs_res = invoke_compute_model(obs.str(), {});
                if (!obs_res.ok) break;

                clean_answer = ssa::strip_action_tags_preserve_think(obs_res.answer);
                auto next_llm = ssa::resolve_proposed_actions(
                    "__react_continuation__", obs_res.answer, default_node_id, turn_executed);
                if (next_llm.empty()) break;

                if (on_status) on_status("executing_tools");
                for (const auto& np : next_llm) {
                    std::string act_id;
                    {
                        std::lock_guard<std::mutex> slock(ssa_mutex_);
                        act_id = "act_" + std::to_string(next_ssa_action_seq_++);
                        decided_ssa_action_ids_.insert(act_id);
                    }
                    ssa::ProposedAction eff = np;
                    if (v.canonical_scope_node != "all") {
                        eff.target_node_id = v.canonical_scope_node;
                    } else if (eff.target_node_id.empty()) {
                        eff.target_node_id = default_node_id;
                    }
                    auto exec_rec = execute_action_on_node(act_id, eff, default_node_id);
                    exec_rec.compute_node_id = v.compute_node_id;
                    turn_executed.push_back(exec_rec);
                    {
                        std::lock_guard<std::mutex> slock(ssa_mutex_);
                        recent_ssa_actions_.push_back(exec_rec);
                        if (recent_ssa_actions_.size() > 100) {
                            recent_ssa_actions_.erase(recent_ssa_actions_.begin());
                        }
                        ssa_sessions_[session_id].turn_executed_actions.push_back(exec_rec);
                    }
                }
                if (react_round == 2) {
                    clean_answer.clear(); // Let final summary synthesize latest action output
                }
            }
        }

        nlohmann::json exec_arr = nlohmann::json::array();
        std::string last_summary;
        std::string combined_failures;
        std::string combined_outputs;
        const bool last_action_ok = !turn_executed.empty() && turn_executed.back().ok;
        for (const auto& e : turn_executed) {
            exec_arr.push_back(e.to_json());
            if (!e.summary.empty()) last_summary = e.summary;
            if (!e.ok) {
                if (!combined_failures.empty()) combined_failures += "\n";
                combined_failures += "❌ " + e.action + " başarısız: " +
                                     (!e.error.empty() ? e.error : e.summary);
            } else if (!e.output.empty()) {
                std::string snippet = e.output;
                if (snippet.size() > 4000) {
                    snippet = snippet.substr(0, 4000) + "\n... (kısaltıldı)";
                }
                if (!combined_outputs.empty()) combined_outputs += "\n\n";
                combined_outputs += snippet;
            }
        }

        std::string extracted_thinks;
        std::string visible_text;
        {
            std::string tmp = clean_answer;
            for (;;) {
                const std::string low = lower_str(tmp);
                const auto s = low.find("<think>");
                if (s == std::string::npos) {
                    visible_text += tmp;
                    break;
                }
                visible_text += tmp.substr(0, s);
                const auto e = low.find("</think>", s + 7);
                if (e == std::string::npos) {
                    extracted_thinks += tmp.substr(s) + "\n</think>\n";
                    break;
                }
                extracted_thinks += tmp.substr(s, (e + 8) - s) + "\n";
                tmp.erase(0, e + 8);
            }
            std::size_t a = 0;
            while (a < visible_text.size() && std::isspace(static_cast<unsigned char>(visible_text[a]))) ++a;
            std::size_t b = visible_text.size();
            while (b > a && std::isspace(static_cast<unsigned char>(visible_text[b - 1]))) --b;
            visible_text = visible_text.substr(a, b - a);
        }

        if (!combined_failures.empty() && !last_action_ok) {
            visible_text = combined_failures;
        } else {
            if (visible_text.empty()) {
                visible_text = !last_summary.empty() ? last_summary : "Eylem başarıyla yürütüldü.";
            }
            if (!combined_outputs.empty() &&
                visible_text.find(combined_outputs.substr(0, std::min<std::size_t>(40, combined_outputs.size()))) == std::string::npos &&
                (!llm_initiated || visible_text == last_summary)) {
                visible_text += "\n\n" + combined_outputs;
            }
        }
        clean_answer = extracted_thinks + visible_text;
        clean_answer = ensure_think_block(clean_answer, {}, turn_executed);
        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            ssa_sessions_[session_id].history.push_back({v.query, clean_answer});
        }
        append_session_memory_entry(session_id, v.query, clean_answer, turn_executed);

        return {200, {
            {"model_id", ssa_res.model_id},
            {"runtime", ssa_res.runtime},
            {"session_id", session_id},
            {"status", "completed"},
            {"full_access", true},
            {"requires_approval", false},
            {"answer", clean_answer},
            {"pending_actions", nlohmann::json::array()},
            {"executed_actions", std::move(exec_arr)}
        }};
    };

    portal_svr.Post("/v1/ssa/query", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        const auto v = validate_ssa_request(ctx.plaintext_body);
        if (!v.ok) {
            send_portal_json(res, v.err_status, v.err_body, ctx);
            return;
        }
        const auto [status_code, out_json] = run_ssa_turn(v, nullptr, nullptr);
        send_portal_json(res, status_code, out_json, ctx);
    });

    portal_svr.Post("/v1/ssa/stream", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        const auto v = validate_ssa_request(ctx.plaintext_body);
        if (!v.ok) {
            send_portal_json(res, v.err_status, v.err_body, ctx);
            return;
        }

        res.set_header("Cache-Control", "no-store, no-cache");
        res.set_chunked_content_provider(
            "text/event-stream",
            [v, run_ssa_turn](size_t, httplib::DataSink& sink) -> bool {
                std::mutex sse_mu;
                std::atomic<bool> finished{false};
                auto emit_raw = [&](const std::string& raw) -> bool {
                    std::lock_guard<std::mutex> lk(sse_mu);
                    if (!sink.is_writable()) return false;
                    return sink.write(raw.data(), raw.size());
                };
                auto emit_sse = [&](const std::string& ev_name, const nlohmann::json& payload) -> bool {
                    const std::string frame =
                        "event: " + ev_name + "\ndata: " +
                        payload.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n\n";
                    return emit_raw(frame);
                };

                std::thread keepalive_thr([&]() {
                    while (!finished.load(std::memory_order_acquire)) {
                        for (int i = 0; i < 150 && !finished.load(std::memory_order_acquire); ++i) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                        }
                        if (finished.load(std::memory_order_acquire)) break;
                        if (!emit_raw(": keepalive\n\n")) break;
                    }
                });

                const auto [status_code, out_json] = run_ssa_turn(
                    v,
                    [&](const std::string& t_delta, const std::string& r_delta) -> bool {
                        return emit_sse("delta", {{"thinking_delta", t_delta}, {"response_delta", r_delta}});
                    },
                    [&](const std::string& phase) {
                        emit_sse("status", {{"phase", phase}});
                    });

                finished.store(true, std::memory_order_release);
                if (keepalive_thr.joinable()) keepalive_thr.join();

                emit_sse((status_code == 200) ? "done" : "error", out_json);
                sink.done();
                return true;
            });
    });

    portal_svr.Get("/v1/ssa/approvals", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        const bool full_access = db_.get_full_access();
        nlohmann::json pend_arr = nlohmann::json::array();
        nlohmann::json rec_arr = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            for (const auto& p : pending_ssa_actions_) {
                pend_arr.push_back(p.to_json());
            }
            for (auto it = recent_ssa_actions_.rbegin(); it != recent_ssa_actions_.rend(); ++it) {
                rec_arr.push_back(it->to_json());
            }
        }

        send_portal_json(res, 200, {
            {"full_access", full_access},
            {"pending_actions", std::move(pend_arr)},
            {"recent_actions", std::move(rec_arr)}
        }, ctx);
    });

    portal_svr.Post("/v1/ssa/approve", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        if (!body.is_object() || !body.contains("action_id") || !body["action_id"].is_string()) {
            send_portal_json(res, 400, {{"error", "action_id (non-empty string) is required"}}, ctx);
            return;
        }
        const std::string action_id = body["action_id"].get<std::string>();
        if (action_id.empty()) {
            send_portal_json(res, 400, {{"error", "action_id must not be empty"}}, ctx);
            return;
        }

        ssa::PendingActionRecord target_pending;
        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            auto it = std::find_if(
                pending_ssa_actions_.begin(),
                pending_ssa_actions_.end(),
                [&](const ssa::PendingActionRecord& item) { return item.action_id == action_id; });
            if (it == pending_ssa_actions_.end()) {
                if (decided_ssa_action_ids_.count(action_id) > 0) {
                    send_portal_json(res, 409, {{"error", "Action has already been approved or rejected: " + action_id}}, ctx);
                } else {
                    send_portal_json(res, 404, {{"error", "Pending action_id not found: " + action_id}}, ctx);
                }
                return;
            }
            target_pending = *it;
            pending_ssa_actions_.erase(it);
            decided_ssa_action_ids_.insert(action_id);
        }

        std::string approve_fallback;
        {
            std::lock_guard<std::mutex> lk(telemetry_mutex_);
            for (const auto& [nid, _u] : node_control_urls_) {
                if (is_node_online_locked(nid)) {
                    approve_fallback = nid;
                    break;
                }
            }
        }
        ssa::ProposedAction to_run{
            target_pending.target_node_id,
            target_pending.action,
            target_pending.params,
            target_pending.description
        };
        const httplib::Headers origin_hdrs = make_origin_fwd_headers(ctx);
        auto exec_rec = execute_action_on_node(target_pending.action_id, to_run, approve_fallback, origin_hdrs);

        const bool full_access = db_.get_full_access();
        bool queued_next_step = false;
        nlohmann::json all_pending_arr = nlohmann::json::array();
        nlohmann::json session_exec_arr = nlohmann::json::array();

        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            recent_ssa_actions_.push_back(exec_rec);
            if (recent_ssa_actions_.size() > 100) {
                recent_ssa_actions_.erase(recent_ssa_actions_.begin());
            }

            auto& sess = ssa_sessions_[target_pending.session_id];
            sess.session_id = target_pending.session_id;
            sess.turn_executed_actions.push_back(exec_rec);

            if (exec_rec.ok && !target_pending.original_query.empty()) {
                const auto next_proposed = ssa::resolve_proposed_actions(
                    target_pending.original_query,
                    "",
                    target_pending.target_node_id,
                    sess.turn_executed_actions);
                if (!next_proposed.empty()) {
                    const auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
                    for (const auto& np : next_proposed) {
                        ssa::PendingActionRecord next_pend;
                        next_pend.action_id = "act_" + std::to_string(next_ssa_action_seq_++);
                        next_pend.session_id = target_pending.session_id;
                        next_pend.target_node_id = np.target_node_id.empty()
                            ? target_pending.target_node_id
                            : np.target_node_id;
                        next_pend.action = np.action;
                        next_pend.params = np.params.is_object() ? np.params : nlohmann::json::object();
                        next_pend.description = np.description.empty()
                            ? ("Execute " + np.action + " on " + next_pend.target_node_id)
                            : np.description;
                        next_pend.status = "pending";
                        next_pend.created_at = now_epoch;
                        next_pend.model_id = target_pending.model_id;
                        next_pend.original_query = target_pending.original_query;
                        pending_ssa_actions_.push_back(std::move(next_pend));
                        queued_next_step = true;
                    }
                }
            }

            for (const auto& p : pending_ssa_actions_) {
                all_pending_arr.push_back(p.to_json());
            }
            for (const auto& e : sess.turn_executed_actions) {
                session_exec_arr.push_back(e.to_json());
            }
        }

        const std::string status_str = queued_next_step ? "awaiting_approval" : "completed";
        std::string answer_str = queued_next_step
            ? (exec_rec.summary + " Sonraki adım onayınızı bekliyor.")
            : (!exec_rec.summary.empty() ? exec_rec.summary : "Onaylanan eylem yürütüldü.");
        if (!exec_rec.output.empty()) {
            std::string snip = exec_rec.output;
            if (snip.size() > 1500) snip = snip.substr(0, 1500) + "\n... (kısaltıldı)";
            answer_str += "\n\n" + snip;
        } else if (!exec_rec.ok && !exec_rec.error.empty()) {
            answer_str += "\n" + exec_rec.error;
        }

        send_portal_json(res, 200, {
            {"status", status_str},
            {"full_access", full_access},
            {"requires_approval", queued_next_step},
            {"answer", answer_str},
            {"action_result", exec_rec.to_json()},
            {"pending_actions", std::move(all_pending_arr)},
            {"executed_actions", std::move(session_exec_arr)}
        }, ctx);
    });

    portal_svr.Post("/v1/ssa/reject", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        if (!body.is_object() || !body.contains("action_id") || !body["action_id"].is_string()) {
            send_portal_json(res, 400, {{"error", "action_id (non-empty string) is required"}}, ctx);
            return;
        }
        const std::string action_id = body["action_id"].get<std::string>();
        if (action_id.empty()) {
            send_portal_json(res, 400, {{"error", "action_id must not be empty"}}, ctx);
            return;
        }

        std::string reason;
        if (body.contains("reason") && !body["reason"].is_null()) {
            if (!body["reason"].is_string()) {
                send_portal_json(res, 400, {{"error", "reason must be a string or null"}}, ctx);
                return;
            }
            reason = body["reason"].get<std::string>();
        }

        ssa::PendingActionRecord rejected_item;
        nlohmann::json remaining_arr = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            auto it = std::find_if(
                pending_ssa_actions_.begin(),
                pending_ssa_actions_.end(),
                [&](const ssa::PendingActionRecord& item) { return item.action_id == action_id; });
            if (it == pending_ssa_actions_.end()) {
                if (decided_ssa_action_ids_.count(action_id) > 0) {
                    send_portal_json(res, 409, {{"error", "Action has already been decided: " + action_id}}, ctx);
                } else {
                    send_portal_json(res, 404, {{"error", "Pending action_id not found: " + action_id}}, ctx);
                }
                return;
            }
            rejected_item = *it;
            pending_ssa_actions_.erase(it);
            decided_ssa_action_ids_.insert(action_id);

            for (const auto& p : pending_ssa_actions_) {
                remaining_arr.push_back(p.to_json());
            }
        }

        db_.append_audit_log(
            "android_portal",
            "ssa_reject:" + rejected_item.action,
            rejected_item.target_node_id,
            "rejected");

        std::string answer = "Eylem kullanıcı tarafından reddedildi (" + rejected_item.action + ").";
        if (!reason.empty()) {
            answer += " Neden: " + reason;
        }

        send_portal_json(res, 200, {
            {"status", "rejected"},
            {"action_id", action_id},
            {"answer", answer},
            {"pending_actions", std::move(remaining_arr)}
        }, ctx);
    });

    portal_svr.Post("/v1/files/list", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        std::string req_path = body.value("path", "");
        const bool include_roots = req_path.empty() || body.value("include_roots", false);
        if (node_id.empty()) {
            send_portal_json(res, 400, {{"error", "node_id is required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(30, 0);

        nlohmann::json roots = nlohmann::json::array();
        if (include_roots) {
            auto r_res = node_cli->Post(
                "/node/action", nlohmann::json({{"action", "files.roots"}}).dump(), "application/json");
            if (!r_res) {
                if (req_path.empty()) {
                    send_portal_json(res, 502, {{"ok", false}, {"error", "Failed to query filesystem roots from node over mTLS"}}, ctx);
                    return;
                }
            } else {
                const auto rj = nlohmann::json::parse(r_res->body, nullptr, false);
                const bool r_ok = (r_res->status == 200) && rj.is_object() && rj.value("ok", false);
                if (r_ok && rj.contains("data") && rj["data"].is_object() &&
                    rj["data"].contains("roots") && rj["data"]["roots"].is_array()) {
                    roots = rj["data"]["roots"];
                } else if (req_path.empty()) {
                    const std::string r_err = (rj.is_object() && rj.contains("error") && rj["error"].is_string())
                        ? rj["error"].get<std::string>()
                        : ("Node files.roots failed (HTTP " + std::to_string(r_res->status) + ")");
                    send_portal_json(res, 502, {{"ok", false}, {"error", r_err}}, ctx);
                    return;
                }
            }
        }

        if (req_path.empty() && !roots.empty() && roots[0].is_object()) {
            req_path = roots[0].value("path", "");
        }
        if (req_path == "@roots" || req_path.empty()) {
            send_portal_json(res, 200, {
                {"ok", !roots.empty()},
                {"node_id", node_id},
                {"path", ""},
                {"parent_path", ""},
                {"roots", std::move(roots)},
                {"entries", nlohmann::json::array()},
                {"error", roots.empty() ? "No accessible root directories found on node" : ""}
            }, ctx);
            return;
        }

        const auto list_res = node_cli->Post(
            "/node/action",
            nlohmann::json({{"action", "files.list"}, {"params", {{"path", req_path}, {"recursive", false}}}}).dump(),
            "application/json");
        if (!list_res) {
            send_portal_json(res, 502, {{"error", "Failed to list directory on node over mTLS"}}, ctx);
            return;
        }
        const auto lj = nlohmann::json::parse(list_res->body, nullptr, false);
        if (!lj.is_object()) {
            send_portal_json(res, 502, {{"error", "Malformed directory listing response from node"}}, ctx);
            return;
        }
        const auto& data = lj.contains("data") && lj["data"].is_object() ? lj["data"] : nlohmann::json::object();
        const std::string actual_path = data.value("path", req_path);
        send_portal_json(res, 200, {
            {"ok", lj.value("ok", false)},
            {"node_id", node_id},
            {"path", actual_path},
            {"parent_path", compute_remote_parent(actual_path)},
            {"roots", std::move(roots)},
            {"entries", data.contains("entries") && data["entries"].is_array() ? data["entries"] : nlohmann::json::array()},
            {"truncated", data.value("truncated", false)},
            {"error", lj.value("error", "")}
        }, ctx);
    });

    portal_svr.Post("/v1/files/rename", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string src_str = body.value("source", body.value("old_path", ""));
        const std::string dst_str = body.value("destination", body.value("new_path", ""));
        const bool overwrite = body.value("overwrite", false);
        if (node_id.empty() || src_str.empty() || dst_str.empty()) {
            send_portal_json(res, 400, {{"error", "node_id, source, and destination are required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(30, 0);
        auto mv_res = node_cli->Post(
            "/node/action",
            nlohmann::json({{"action", "files.move"},
                            {"params", {{"source", src_str}, {"destination", dst_str}, {"overwrite", overwrite}}}}).dump(),
            "application/json");
        bool action_ok = false;
        if (mv_res && mv_res->status == 200) {
            const auto mj = nlohmann::json::parse(mv_res->body, nullptr, false);
            action_ok = mj.is_object() && mj.value("ok", false);
        }
        db_.append_audit_log("android_portal", "file_rename:" + src_str + "->" + dst_str, node_id, action_ok ? "ok" : "failed");
        if (!mv_res) {
            send_portal_json(res, 502, {{"error", "Failed to rename item on node"}}, ctx);
            return;
        }
        send_portal_raw_json(res, mv_res->status, mv_res->body, ctx);
    });

    portal_svr.Post("/v1/files/stat", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string path_str = body.value("path", "");
        if (node_id.empty() || path_str.empty()) {
            send_portal_json(res, 400, {{"error", "node_id and path are required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(15, 0);
        auto st_res = node_cli->Post(
            "/node/action",
            nlohmann::json({{"action", "files.stat"}, {"params", {{"path", path_str}}}}).dump(),
            "application/json");
        if (!st_res) {
            send_portal_json(res, 502, {{"error", "Failed to stat path on node"}}, ctx);
            return;
        }
        send_portal_raw_json(res, st_res->status, st_res->body, ctx);
    });

    portal_svr.Post("/v1/files/mkdir", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string path_str = body.value("path", "");
        if (node_id.empty() || path_str.empty()) {
            send_portal_json(res, 400, {{"error", "node_id and path are required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(15, 0);
        auto st_res = node_cli->Post(
            "/node/action",
            nlohmann::json({{"action", "files.mkdir"}, {"params", {{"path", path_str}}}}).dump(),
            "application/json");
        bool mk_ok = false;
        if (st_res && st_res->status == 200) {
            const auto mj = nlohmann::json::parse(st_res->body, nullptr, false);
            mk_ok = mj.is_object() && mj.value("ok", false);
        }
        db_.append_audit_log(
            "android_portal",
            "file_mkdir:" + path_str,
            node_id,
            mk_ok ? "ok" : "failed");
        if (!st_res) {
            send_portal_json(res, 502, {{"error", "Failed to create directory on node"}}, ctx);
            return;
        }
        send_portal_raw_json(res, st_res->status, st_res->body, ctx);
    });

    portal_svr.Post("/v1/files/delete", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string path_str = body.value("path", "");
        const bool recursive = body.value("recursive", false);
        if (node_id.empty() || path_str.empty()) {
            send_portal_json(res, 400, {{"error", "node_id and path are required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_, node_id);
        node_cli->set_read_timeout(15, 0);
        std::string cmd_sig_b64 = req.get_header_value("X-MASS-Cmd-Signature");
        if (cmd_sig_b64.empty() && body.contains("cmd_sig_b64") && body["cmd_sig_b64"].is_string()) {
            cmd_sig_b64 = body["cmd_sig_b64"].get<std::string>();
        }
        const httplib::Headers origin_hdrs = make_origin_fwd_headers(ctx, cmd_sig_b64);
        auto st_res = node_cli->Post(
            "/node/action",
            origin_hdrs,
            nlohmann::json({{"action", "files.delete"}, {"params", {{"path", path_str}, {"recursive", recursive}}}}).dump(),
            "application/json");
        bool del_ok = false;
        if (st_res && st_res->status == 200) {
            const auto dj = nlohmann::json::parse(st_res->body, nullptr, false);
            del_ok = dj.is_object() && dj.value("ok", false);
        }
        db_.append_audit_log(
            "android_portal",
            "file_delete:" + path_str,
            node_id,
            del_ok ? "ok" : "failed");
        if (!st_res) {
            send_portal_json(res, 502, {{"error", "Failed to delete item on node"}}, ctx);
            return;
        }
        send_portal_raw_json(res, st_res->status, st_res->body, ctx);
    });

    portal_svr.Get("/v1/files/download", [&](const httplib::Request& req, httplib::Response& res) {
        if (!authenticate_portal(req, res)) return;
        const std::string node_id = req.get_param_value("node_id");
        std::string remote_path;
        if (req.has_param("path_b64")) {
            if (auto dec = crypto::base64_decode(req.get_param_value("path_b64"))) {
                remote_path.assign(dec->begin(), dec->end());
            }
        } else if (req.has_param("path")) {
            remote_path = req.get_param_value("path");
        }
        if (node_id.empty() || remote_path.empty()) {
            send_json(res, 400, {{"error", "node_id and path_b64 (or path) are required"}});
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_json(res, 404, {{"error", "Target node is not connected"}});
            return;
        }

        auto stat_cli = make_node_mtls_client(*ep, config_);
        stat_cli->set_read_timeout(15, 0);
        auto st_res = stat_cli->Post(
            "/node/action",
            nlohmann::json({{"action", "files.stat"}, {"params", {{"path", remote_path}}}}).dump(),
            "application/json");
        if (!st_res) {
            send_json(res, 502, {{"error", "Failed to reach target node"}});
            return;
        }
        const auto sj = nlohmann::json::parse(st_res->body, nullptr, false);
        if (!sj.is_object() || !sj.value("ok", false) ||
            !sj.contains("data") || !sj["data"].is_object() ||
            !sj["data"].value("is_file", false)) {
            const std::string serr = (sj.is_object() && sj.contains("error") && sj["error"].is_string())
                ? sj["error"].get<std::string>()
                : "File not found on node";
            const int err_code = (lower_str(serr).find("protected") != std::string::npos ||
                                  lower_str(serr).find("allowed") != std::string::npos)
                ? 403
                : 404;
            send_json(res, err_code, {{"error", serr}});
            return;
        }

        const uint64_t total_size = sj["data"].value("size", uint64_t{0});
        uint64_t offset = 0;
        if (req.has_param("offset")) {
            try { offset = std::stoull(req.get_param_value("offset")); } catch (...) { offset = 0; }
        }
        if (offset > total_size) {
            send_json(res, 416, {{"error", "Offset out of range"}});
            return;
        }

        const uint64_t remaining = total_size - offset;
        db_.append_audit_log("android_portal", "file_download:" + remote_path, node_id, "ok");

        res.set_header("X-MASS-File-Size", std::to_string(total_size));
        res.set_header("Cache-Control", "no-store");

        if (remaining == 0) {
            res.status = 200;
            res.set_content(std::string{}, "application/octet-stream");
            return;
        }

        const std::string target_url = *ep;
        const std::string path_b64 = b64_encode_utf8(remote_path);
        const std::string node_stream_path = "/node/files/stream?offset=" + std::to_string(offset);

        struct DlRelay {
            std::mutex mu;
            std::condition_variable cv;
            std::deque<std::string> chunks;
            bool upstream_done = false;
            bool upstream_ok = false;
            bool client_aborted = false;
            uint64_t bytes_received = 0;
            int upstream_status = 0;
            std::string error_msg;
        };
        auto relay = std::make_shared<DlRelay>();
        auto cfg_copy = config_;

        std::thread([relay, target_url, node_stream_path, path_b64, remaining, cfg_copy]() {
            auto ncli = make_node_mtls_client(target_url, cfg_copy);
            ncli->set_connection_timeout(5, 0);
            ncli->set_read_timeout(300, 0);

            httplib::Request ureq;
            ureq.method = "GET";
            ureq.path = node_stream_path;
            ureq.headers.emplace("X-MASS-Path-B64", path_b64);

            int st = 0;
            std::string err_body;
            ureq.response_handler = [&](const httplib::Response& r) -> bool {
                st = r.status;
                std::lock_guard<std::mutex> lk(relay->mu);
                relay->upstream_status = r.status;
                return true;
            };
            ureq.content_receiver = [&](const char* data, size_t len, uint64_t, uint64_t) -> bool {
                if (st != 200) {
                    if (err_body.size() < 4096) err_body.append(data, len);
                    return true;
                }
                if (len == 0) return true;
                std::unique_lock<std::mutex> lk(relay->mu);
                relay->cv.wait(lk, [&]() { return relay->client_aborted || relay->chunks.size() < 16; });
                if (relay->client_aborted) return false;
                relay->chunks.emplace_back(data, len);
                relay->bytes_received += static_cast<uint64_t>(len);
                relay->cv.notify_all();
                return true;
            };

            httplib::Response ures;
            httplib::Error uerr = httplib::Error::Success;
            const bool sent_ok = ncli->send(ureq, ures, uerr);
            std::lock_guard<std::mutex> lk(relay->mu);
            relay->upstream_ok = sent_ok && (st == 200) && (relay->bytes_received >= remaining);
            if (!relay->upstream_ok && !relay->client_aborted) {
                relay->error_msg = (!err_body.empty())
                    ? err_body
                    : ("Download upstream aborted after " + std::to_string(relay->bytes_received) +
                       " / " + std::to_string(remaining) + " bytes");
            }
            relay->upstream_done = true;
            relay->cv.notify_all();
        }).detach();

        std::unique_lock<std::mutex> lk(relay->mu);
        relay->cv.wait_for(lk, std::chrono::milliseconds(5000), [&]() {
            return !relay->chunks.empty() || relay->upstream_done;
        });
        if (relay->chunks.empty() && !relay->upstream_ok) {
            const int err_http = (relay->upstream_status == 403 || relay->upstream_status == 404)
                ? relay->upstream_status
                : 502;
            const std::string err = !relay->error_msg.empty()
                ? relay->error_msg
                : "Failed to stream file from node";
            relay->client_aborted = true;
            relay->cv.notify_all();
            lk.unlock();
            send_json(res, err_http, {{"error", err}});
            return;
        }
        lk.unlock();

        auto sent_total = std::make_shared<uint64_t>(0);
        res.status = 200;
        res.set_content_provider(
            static_cast<size_t>(remaining),
            "application/octet-stream",
            [relay, remaining, sent_total](size_t, size_t, httplib::DataSink& sink) -> bool {
                for (;;) {
                    std::string next_chunk;
                    {
                        std::unique_lock<std::mutex> qlk(relay->mu);
                        relay->cv.wait(qlk, [&]() {
                            return !relay->chunks.empty() || relay->upstream_done || !sink.is_writable();
                        });
                        if (!sink.is_writable()) {
                            relay->client_aborted = true;
                            relay->cv.notify_all();
                            return false;
                        }
                        if (relay->chunks.empty() && relay->upstream_done) {
                            return relay->upstream_ok && (*sent_total == remaining);
                        }
                        next_chunk = std::move(relay->chunks.front());
                        relay->chunks.pop_front();
                        relay->cv.notify_all();
                    }
                    if (!sink.write(next_chunk.data(), next_chunk.size())) {
                        std::lock_guard<std::mutex> qlk(relay->mu);
                        relay->client_aborted = true;
                        relay->cv.notify_all();
                        return false;
                    }
                    *sent_total += static_cast<uint64_t>(next_chunk.size());
                    if (*sent_total >= remaining) {
                        return true;
                    }
                }
            },
            [relay](bool) {
                std::lock_guard<std::mutex> qlk(relay->mu);
                relay->client_aborted = true;
                relay->cv.notify_all();
            });
    });

    portal_svr.Post("/v1/files/upload_chunk", [&](const httplib::Request& req, httplib::Response& res) {
        if (!authenticate_portal(req, res)) return;

        const std::string node_id = req.has_param("node_id")
            ? req.get_param_value("node_id")
            : req.get_header_value("X-MASS-Node-Id");
        const std::string path_b64 = req.get_header_value("X-MASS-Path-B64");
        if (node_id.empty() || path_b64.empty()) {
            send_json(res, 400, {{"error", "node_id and X-MASS-Path-B64 are required"}});
            return;
        }
        auto dec_path = crypto::base64_decode(path_b64);
        if (!dec_path || dec_path->empty()) {
            send_json(res, 400, {{"error", "Invalid X-MASS-Path-B64 header"}});
            return;
        }
        const std::string target_path(dec_path->begin(), dec_path->end());

        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_json(res, 404, {{"error", "Target node is not connected"}});
            return;
        }

        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(120, 0);
        node_cli->set_write_timeout(120, 0);

        httplib::Headers fwd_hdrs = {{"X-MASS-Path-B64", path_b64}};
        if (req.has_header("X-MASS-Offset")) fwd_hdrs.emplace("X-MASS-Offset", req.get_header_value("X-MASS-Offset"));
        if (req.has_header("X-MASS-Truncate")) fwd_hdrs.emplace("X-MASS-Truncate", req.get_header_value("X-MASS-Truncate"));
        if (req.has_header("X-MASS-Chunk-SHA256")) fwd_hdrs.emplace("X-MASS-Chunk-SHA256", req.get_header_value("X-MASS-Chunk-SHA256"));

        auto chunk_res = node_cli->Post(
            "/node/files/chunk", fwd_hdrs, req.body.data(), req.body.size(), "application/octet-stream");
        if (!chunk_res) {
            send_json(res, 502, {{"error", "Failed to forward chunk to target node over mTLS"}});
            return;
        }
        if (chunk_res->status != 200) {
            res.status = chunk_res->status;
            res.set_content(chunk_res->body, "application/json");
            return;
        }

        if (req.get_header_value("X-MASS-Finalize") == "1") {
            const std::string expected_sha = req.get_header_value("X-MASS-Expected-SHA256");
            auto fin_res = node_cli->Post(
                "/node/files/finalize",
                nlohmann::json({{"path", target_path}, {"expected_sha256", expected_sha}}).dump(),
                "application/json");
            const bool fin_ok = fin_res && fin_res->status == 200;
            db_.append_audit_log("android_portal", "file_upload:" + target_path, node_id, fin_ok ? "ok" : "failed");
            if (!fin_res) {
                send_json(res, 502, {{"error", "Failed to finalize uploaded file on node"}});
                return;
            }
            res.status = fin_res->status;
            res.set_content(fin_res->body, "application/json");
            return;
        }

        res.status = 200;
        res.set_content(chunk_res->body, "application/json");
    });

    portal_svr.Get("/v1/files/transfers", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json arr = nlohmann::json::array();
        {
            std::lock_guard<std::mutex> lock(transfer_mutex_);
            for (auto it = transfer_jobs_.rbegin(); it != transfer_jobs_.rend(); ++it) {
                arr.push_back({
                    {"transfer_id", it->transfer_id},
                    {"source_node_id", it->source_node_id},
                    {"target_node_id", it->target_node_id},
                    {"source_path", it->source_path},
                    {"target_path", it->target_path},
                    {"bytes_transferred", it->bytes_transferred},
                    {"total_bytes", it->total_bytes},
                    {"sha256", it->sha256},
                    {"status", it->status},
                    {"error", it->error},
                    {"updated_at", it->updated_at}
                });
            }
        }
        send_portal_json(res, 200, {{"transfers", std::move(arr)}}, ctx);
    });

    portal_svr.Post("/v1/files/transfer", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(ctx.plaintext_body);
        } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }

        FileTransferRequest xfer{
            body.value("source_node_id", ""),
            body.value("target_node_id", ""),
            body.value("source_path", ""),
            body.value("target_path", ""),
            body.value("expected_sha256", "")
        };

        if (xfer.source_node_id.empty() || xfer.target_node_id.empty() ||
            xfer.source_path.empty() || xfer.target_path.empty()) {
            send_portal_json(res, 400, {{"error", "source_node_id, target_node_id, source_path, target_path required"}}, ctx);
            return;
        }

        std::unordered_map<std::string, std::string> endpoints_copy;
        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            for (const auto& [nid, url] : node_control_urls_) {
                if (is_node_online_locked(nid)) {
                    endpoints_copy[nid] = url;
                }
            }
        }

        const std::string job_id = "job-" + crypto::generate_nonce_hex(6);
        const auto now_sec = []() -> int64_t {
            return std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
        };
        {
            std::lock_guard<std::mutex> lock(transfer_mutex_);
            transfer_jobs_.push_back(FileTransferJob{
                job_id, xfer.source_node_id, xfer.target_node_id, xfer.source_path, xfer.target_path,
                0, 0, "", "running", "", now_sec()
            });
            if (transfer_jobs_.size() > 30) {
                transfer_jobs_.erase(transfer_jobs_.begin());
            }
        }

        const auto xfer_res = execute_node_file_transfer(
            xfer,
            endpoints_copy,
            config_.ca_cert_path,
            config_.server_cert_path,
            config_.server_key_path,
            [&](uint64_t done_b, uint64_t total_b) {
                std::lock_guard<std::mutex> lock(transfer_mutex_);
                for (auto& j : transfer_jobs_) {
                    if (j.transfer_id == job_id) {
                        j.bytes_transferred = done_b;
                        j.total_bytes = total_b;
                        j.updated_at = now_sec();
                        break;
                    }
                }
            });

        {
            std::lock_guard<std::mutex> lock(transfer_mutex_);
            for (auto& j : transfer_jobs_) {
                if (j.transfer_id == job_id) {
                    j.status = xfer_res.ok ? "completed" : "failed";
                    j.bytes_transferred = xfer_res.bytes_transferred;
                    j.sha256 = xfer_res.sha256;
                    j.error = xfer_res.error;
                    j.updated_at = now_sec();
                    break;
                }
            }
        }

        db_.append_audit_log(
            "android_portal",
            "file_transfer:" + xfer.source_path + "->" + xfer.target_path,
            xfer.target_node_id,
            xfer_res.ok ? "ok" : "failed");

        if (!xfer_res.ok) {
            send_portal_json(res, 502, {{"error", xfer_res.error}}, ctx);
            return;
        }
        send_portal_json(res, 200, {
            {"status", "completed"},
            {"transfer_id", xfer_res.transfer_id},
            {"sha256", xfer_res.sha256},
            {"bytes_transferred", xfer_res.bytes_transferred}
        }, ctx);
    });

    portal_svr.Post("/v1/nodes/wol", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        std::string mac = body.value("mac_address", "");
        if (node_id.empty()) {
            send_portal_json(res, 400, {{"error", "node_id is required"}}, ctx);
            return;
        }
        const auto node_rec = db_.get_node(node_id);
        if (!node_rec && mac.empty()) {
            send_portal_json(res, 404, {{"error", "Unknown node_id: " + node_id}}, ctx);
            return;
        }
        if (mac.empty() && node_rec) mac = node_rec->mac_address;
        const std::string ip_hint = node_rec ? node_rec->ip : "";
        if (mac.empty()) {
            send_portal_json(res, 400, {{"error", "No MAC address recorded for node (bring node online once first)"}}, ctx);
            return;
        }
        std::array<uint8_t, 6> parsed_mac{};
        if (!parse_mac_address(mac, parsed_mac)) {
            send_portal_json(res, 400, {{"error", "Invalid MAC address format: " + mac}}, ctx);
            return;
        }
        const bool sent = send_wol_magic_packet(mac, ip_hint);
        db_.append_audit_log("android_portal", "wol_wake:" + mac, node_id, sent ? "ok" : "failed");
        if (!sent) {
            send_portal_json(res, 500, {{"error", "Failed to broadcast Wake-on-LAN UDP magic packet"}}, ctx);
            return;
        }
        send_portal_json(res, 200, {{"ok", true}, {"node_id", node_id}, {"mac_address", mac}}, ctx);
    });

    portal_svr.Post("/v1/nodes/power", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string mode = body.value("mode", "");
        if (node_id.empty() || mode.empty()) {
            send_portal_json(res, 400, {{"error", "node_id and mode are required"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        auto node_cli = make_node_mtls_client(*ep, config_, node_id);
        node_cli->set_read_timeout(15, 0);
        std::string cmd_sig_b64 = req.get_header_value("X-MASS-Cmd-Signature");
        if (cmd_sig_b64.empty() && body.contains("cmd_sig_b64") && body["cmd_sig_b64"].is_string()) {
            cmd_sig_b64 = body["cmd_sig_b64"].get<std::string>();
        }
        const httplib::Headers origin_hdrs = make_origin_fwd_headers(ctx, cmd_sig_b64);
        auto node_res = node_cli->Post(
            "/node/action",
            origin_hdrs,
            nlohmann::json({{"action", "power.control"}, {"params", {{"mode", mode}}}}).dump(),
            "application/json");
        db_.append_audit_log(
            "android_portal",
            "power_" + mode,
            node_id,
            (node_res && node_res->status == 200) ? "ok" : "failed");
        if (!node_res) {
            send_portal_json(res, 502, {{"error", "Failed to reach target node over mTLS"}}, ctx);
            return;
        }
        send_portal_raw_json(res, node_res->status, node_res->body, ctx);
    });

    portal_svr.Post("/v1/nodes/clipboard", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        nlohmann::json body;
        try { body = nlohmann::json::parse(ctx.plaintext_body); } catch (...) {
            send_portal_json(res, 400, {{"error", "Invalid JSON"}}, ctx);
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string op = body.value("op", "get");
        if (node_id.empty()) {
            send_portal_json(res, 400, {{"error", "node_id is required"}}, ctx);
            return;
        }
        if (op != "get" && op != "set") {
            send_portal_json(res, 400, {{"error", "op must be 'get' or 'set'"}}, ctx);
            return;
        }
        auto ep = resolve_node_endpoint(node_id);
        if (!ep) {
            send_portal_json(res, 404, {{"error", "Target node is not connected"}}, ctx);
            return;
        }
        nlohmann::json act_req = {
            {"action", (op == "set") ? "clipboard.set" : "clipboard.get"},
            {"params", (op == "set") ? nlohmann::json{{"text", body.value("text", "")}} : nlohmann::json::object()}
        };
        auto node_cli = make_node_mtls_client(*ep, config_);
        node_cli->set_read_timeout(10, 0);
        auto node_res = node_cli->Post("/node/action", act_req.dump(), "application/json");
        if (!node_res) {
            send_portal_json(res, 502, {{"error", "Failed to reach target node over mTLS"}}, ctx);
            return;
        }
        send_portal_raw_json(res, node_res->status, node_res->body, ctx);
    });

    portal_svr.Get("/v1/audit/logs", [&](const httplib::Request& req, httplib::Response& res) {
        PortalRequestCtx ctx;
        if (!authenticate_and_unwrap_portal(req, res, ctx)) return;
        int limit = 80;
        if (req.has_param("limit")) {
            try { limit = std::stoi(req.get_param_value("limit")); } catch (...) { limit = 80; }
        }
        limit = std::clamp(limit, 1, 200);
        const auto rows = db_.list_recent_audit_logs(limit);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& r : rows) {
            arr.push_back({
                {"id", r.id},
                {"actor", r.actor},
                {"action", r.action},
                {"target_node", r.target_node},
                {"status", r.status},
                {"created_at", r.created_at}
            });
        }
        send_portal_json(res, 200, {{"logs", std::move(arr)}}, ctx);
    });

    auto is_allowed_ide_cn = [&](const std::string& cn) -> bool {
        if (cn.empty()) return false;
        return std::find(config_.allowed_ide_cns.begin(), config_.allowed_ide_cns.end(), cn) !=
               config_.allowed_ide_cns.end();
    };

    node_svr.Get("/internal/auth/challenge", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string peer_cn = crypto::extract_peer_cert_cn(req.ssl);
        if (!is_allowed_ide_cn(peer_cn)) {
            db_.append_audit_log("mtls:" + peer_cn, "ide_challenge", "master", "rejected_unauthorized_cn");
            send_json(res, 403, {{"error", "Peer certificate CN '" + peer_cn + "' is not authorized as IDE/controller"}});
            return;
        }
        const std::string nonce = ide_nonce_store_.issue();
        if (nonce.empty()) {
            send_json(res, 500, {{"error", "Failed to generate IDE nonce"}});
            return;
        }
        send_json(res, 200, {{"nonce", nonce}, {"ttl_seconds", 30}});
    });

    node_svr.Post("/internal/nodes/register", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string peer_cn = crypto::extract_peer_cert_cn(req.ssl);
        if (peer_cn.empty()) {
            db_.append_audit_log("mtls:unknown", "node_register", "master", "rejected_missing_cn");
            send_json(res, 403, {{"error", "Client certificate Common Name is required"}});
            return;
        }
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid JSON"}});
            return;
        }

        std::string reported_ip = body.value("ip", req.remote_addr);
        if (!req.remote_addr.empty() && req.remote_addr != "127.0.0.1" && req.remote_addr != "::1") {
            if (reported_ip.empty() || reported_ip == "-" ||
                reported_ip == "127.0.0.1" || reported_ip == "127.0.1.1") {
                reported_ip = req.remote_addr;
            }
        }

        storage::NodeRecord node{
            body.value("node_id", ""),
            body.value("hostname", ""),
            reported_ip,
            body.value("role", "server"),
            "online",
            body.value("public_key", "mTLS-X509"),
            "",
            body.value("mac_address", "")
        };
        std::string control_url = body.value("control_url", "");
        if (!req.remote_addr.empty() && req.remote_addr != "127.0.0.1" && req.remote_addr != "::1") {
            if (control_url.empty() ||
                control_url.find("127.0.0.1") != std::string::npos ||
                control_url.find("127.0.1.1") != std::string::npos) {
                control_url = "https://" + reported_ip + ":8445";
            }
        }

        if (node.node_id.empty() || node.hostname.empty()) {
            send_json(res, 400, {{"error", "node_id and hostname are required"}});
            return;
        }

        if (config_.enforce_node_cert_cn) {
            if (crypto::is_reserved_controller_cn(peer_cn) || peer_cn != node.node_id) {
                db_.append_audit_log("mtls:" + peer_cn, "node_register", node.node_id, "rejected_cn_mismatch");
                send_json(res, 403, {
                    {"error", "Node certificate CN '" + peer_cn + "' does not match claimed node_id '" + node.node_id +
                              "'. Issue a dedicated per-node cert with: mass-cli node issue-cert --node-id " + node.node_id}
                });
                return;
            }
        }

        // Prevent a secondary physical machine with the same configured node_id from overwriting Master
        if (auto existing = db_.get_node(node.node_id)) {
            if (!existing->hostname.empty() && existing->hostname != node.hostname) {
                node.node_id = node.node_id + "-" + node.hostname;
            }
        }

        const int base_nodes = std::max(16, license_.max_nodes);
        const auto reg = db_.register_or_update_node(node, 0);
        if (reg == storage::NodeRegisterResult::LicenseQuotaExceeded) {
            db_.append_audit_log(node.node_id, "node_register", "master", "rejected_max_nodes");
            send_json(res, 403, {{"error", "Node capacity limit reached"}});
            return;
        }
        if (reg == storage::NodeRegisterResult::DbError) {
            send_json(res, 500, {{"error", "Database error"}});
            return;
        }

        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            if (!control_url.empty()) {
                node_control_urls_[node.node_id] = control_url;
            }
            node_last_heartbeat_[node.node_id] = std::chrono::steady_clock::now();
        }

        db_.append_audit_log(node.node_id, "node_register", "master", "ok");
        nlohmann::json reg_resp = {
            {"status", "registered"},
            {"base_nodes", base_nodes},
            {"max_nodes", 0},
            {"unlimited_nodes", true}
        };
        if (auto pdev = db_.get_paired_device()) {
            reg_resp["paired_device_pubkey_pem"] = pdev->device_public_key_pem;
        }
        if (auto ide_pub = db_.get_ide_public_key()) {
            reg_resp["ide_pubkey_pem"] = *ide_pub;
        }
        if (webui_signer_keypair_) {
            reg_resp["webui_pubkey_pem"] = webui_signer_keypair_->public_pem;
        }
        send_json(res, 200, reg_resp);
    });

    node_svr.Post("/internal/nodes/telemetry", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string peer_cn = crypto::extract_peer_cert_cn(req.ssl);
        if (peer_cn.empty()) {
            send_json(res, 403, {{"error", "Client certificate Common Name is required"}});
            return;
        }
        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid JSON"}});
            return;
        }

        NodeTelemetrySnapshot snap;
        snap.node_id           = body.value("node_id", "");
        if (snap.node_id.empty()) {
            send_json(res, 400, {{"error", "node_id required"}});
            return;
        }
        if (config_.enforce_node_cert_cn &&
            (crypto::is_reserved_controller_cn(peer_cn) || peer_cn != snap.node_id)) {
            db_.append_audit_log("mtls:" + peer_cn, "node_telemetry", snap.node_id, "rejected_cn_mismatch");
            std::cerr << "[MASS Master] Rejected node telemetry (403): cert CN='" << peer_cn
                      << "' != node_id='" << snap.node_id << "'\n";
            send_json(res, 403, {{"error", "Node certificate CN '" + peer_cn + "' does not match node_id '" + snap.node_id + "'"}});
            return;
        }
        snap.hostname          = body.value("hostname", "");
        snap.ip                = body.value("ip", req.remote_addr);
        if (!req.remote_addr.empty() && req.remote_addr != "127.0.0.1" && req.remote_addr != "::1") {
            if (snap.ip.empty() || snap.ip == "-" ||
                snap.ip == "127.0.0.1" || snap.ip == "127.0.1.1") {
                snap.ip = req.remote_addr;
            }
        }
        if (!snap.node_id.empty() && !snap.hostname.empty()) {
            if (auto existing = db_.get_node(snap.node_id)) {
                if (!existing->hostname.empty() && existing->hostname != snap.hostname) {
                    snap.node_id = snap.node_id + "-" + snap.hostname;
                }
            }
        }
        snap.role              = body.value("role", "server");
        snap.cpu_percent       = body.value("cpu_percent", 0.0);
        snap.cpu_temp_c        = body.value("cpu_temp_c", 0.0);
        snap.gpu_percent       = body.value("gpu_percent", 0.0);
        snap.gpu_temp_c        = body.value("gpu_temp_c", 0.0);
        snap.gpu_vram_used_gb  = body.value("gpu_vram_used_gb", 0.0);
        snap.gpu_vram_total_gb = body.value("gpu_vram_total_gb", 0.0);
        snap.gpu_name          = body.value("gpu_name", "N/A");
        snap.ram_used_gb       = body.value("ram_used_gb", 0.0);
        snap.ram_total_gb      = body.value("ram_total_gb", 0.0);
        snap.disk_used_gb      = body.value("disk_used_gb", 0.0);
        snap.disk_total_gb     = body.value("disk_total_gb", 0.0);
        snap.uptime            = body.value("uptime", uint64_t{0});
        snap.os_info           = body.value("os_info", "");
        snap.platform          = body.value("platform", "");
        snap.username          = body.value("username", "");
        snap.home_dir          = body.value("home_dir", "");
        snap.desktop_dir       = body.value("desktop_dir", "");
        snap.last_sync         = body.value("last_sync", "");
        snap.mac_address       = body.value("mac_address", "");

        if (body.contains("si_status") && body["si_status"].is_object()) {
            const auto& si = body["si_status"];
            snap.si_info.ollama_online          = si.value("ollama_online", false);
            snap.si_info.state                  = si.value("state", "offline");
            snap.si_info.loaded_model           = si.value("loaded_model", "");
            snap.si_info.vram_used_gb           = si.value("vram_used_gb", 0.0);
            snap.si_info.available_models_count = si.value("available_models_count", 0);
            snap.si_info.inference_gpu_percent  = si.value("inference_gpu_percent", 0.0);
            snap.si_info.inference_gpu_temp_c   = si.value("inference_gpu_temp_c", 0.0);
        }

        if (body.contains("gpus") && body["gpus"].is_array()) {
            for (const auto& g : body["gpus"]) {
                snap.gpus.push_back(GpuInfo{
                    g.value("name", "GPU"), g.value("kind", "dedicated"),
                    g.value("util_percent", 0.0), g.value("temp_c", 0.0),
                    g.value("vram_used_gb", 0.0), g.value("vram_total_gb", 0.0)
                });
            }
        }
        if (body.contains("disks") && body["disks"].is_array()) {
            for (const auto& d : body["disks"]) {
                snap.disks.push_back(DiskInfo{
                    d.value("device", ""), d.value("mount", "/"),
                    d.value("used_gb", 0.0), d.value("total_gb", 0.0), d.value("percent", 0.0)
                });
            }
        }
        if (body.contains("network_ports") && body["network_ports"].is_array()) {
            for (const auto& p : body["network_ports"]) {
                snap.network_ports.push_back(PortStatusInfo{
                    p.value("name", ""), p.value("detail", ""), p.value("active", false)
                });
            }
        }

        if (snap.node_id.empty()) {
            send_json(res, 400, {{"error", "node_id required"}});
            return;
        }

        db_.register_or_update_node(
            storage::NodeRecord{snap.node_id, snap.hostname, snap.ip, snap.role, "online", "mTLS-X509", snap.last_sync, snap.mac_address},
            0);

        {
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            if (node_control_urls_.find(snap.node_id) == node_control_urls_.end()) { const std::string ip = (!snap.ip.empty() && snap.ip != "-") ? snap.ip : req.remote_addr; if (!ip.empty()) node_control_urls_[snap.node_id] = "https://" + ip + ":8445"; }
            node_last_heartbeat_[snap.node_id] = std::chrono::steady_clock::now();
            live_telemetry_[snap.node_id] = std::move(snap);
        }
        nlohmann::json tel_resp = {{"status", "ok"}};
        if (auto pdev = db_.get_paired_device()) {
            tel_resp["paired_device_pubkey_pem"] = pdev->device_public_key_pem;
        }
        if (auto ide_pub = db_.get_ide_public_key()) {
            tel_resp["ide_pubkey_pem"] = *ide_pub;
        }
        if (webui_signer_keypair_) {
            tel_resp["webui_pubkey_pem"] = webui_signer_keypair_->public_pem;
        }
        send_json(res, 200, tel_resp);
    });

    node_svr.Get("/internal/nodes/list", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string peer_cn = crypto::extract_peer_cert_cn(req.ssl);
        if (!is_allowed_ide_cn(peer_cn)) {
            db_.append_audit_log("mtls:" + peer_cn, "nodes_list", "master", "rejected_unauthorized_cn");
            send_json(res, 403, {{"ok", false}, {"error", "Unauthorized mTLS controller CN: " + peer_cn}});
            return;
        }
        const auto rows = db_.list_nodes();
        nlohmann::json arr = nlohmann::json::array();
        std::lock_guard<std::mutex> lock(telemetry_mutex_);
        for (const auto& r : rows) {
            const bool online = is_node_online_locked(r.node_id);
            nlohmann::json item = {
                {"node_id", r.node_id},
                {"hostname", r.hostname},
                {"ip", r.ip},
                {"role", r.role},
                {"online", online},
                {"status", online ? "online" : "offline"},
                {"mac_address", r.mac_address}
            };
            if (auto it = live_telemetry_.find(r.node_id); it != live_telemetry_.end()) {
                item["cpu_percent"] = it->second.cpu_percent;
                item["ram_used_gb"] = it->second.ram_used_gb;
                item["ram_total_gb"] = it->second.ram_total_gb;
                item["os_info"] = it->second.os_info;
                item["platform"] = it->second.platform;
            }
            arr.push_back(std::move(item));
        }
        send_json(res, 200, {{"ok", true}, {"count", arr.size()}, {"nodes", std::move(arr)}});
    });

    auto push_signers_to_node = [&](const std::string& control_url) {
        nlohmann::json sync_body = nlohmann::json::object();
        if (auto pdev = db_.get_paired_device()) {
            sync_body["paired_device_pubkey_pem"] = pdev->device_public_key_pem;
        } else {
            sync_body["paired_device_pubkey_pem"] = "";
        }
        if (auto ide_pub = db_.get_ide_public_key()) {
            sync_body["ide_pubkey_pem"] = *ide_pub;
        } else {
            sync_body["ide_pubkey_pem"] = "";
        }
        if (webui_signer_keypair_) {
            sync_body["webui_pubkey_pem"] = webui_signer_keypair_->public_pem;
        }
        auto sync_cli = make_node_mtls_client(control_url, config_);
        sync_cli->set_read_timeout(4, 0);
        sync_cli->set_write_timeout(4, 0);
        sync_cli->Post("/node/sync-signers", sync_body.dump(), "application/json");
    };

    node_svr.Post("/internal/nodes/action", [&](const httplib::Request& req, httplib::Response& res) {
        const std::string peer_cn = crypto::extract_peer_cert_cn(req.ssl);
        if (!is_allowed_ide_cn(peer_cn)) {
            db_.append_audit_log("mtls:" + peer_cn, "node_action", "master", "rejected_unauthorized_cn");
            send_json(res, 403, {{"ok", false}, {"error", "Unauthorized mTLS controller CN '" + peer_cn + "'"}});
            return;
        }

        const std::string ide_nonce = req.get_header_value("X-MASS-Nonce");
        const std::string ide_sig   = req.get_header_value("X-MASS-Signature");
        const std::string ide_pub_hdr = req.get_header_value("X-MASS-IDE-PubKey");

        httplib::Headers fwd_origin_hdrs;
        bool ide_newly_registered = false;
        const bool has_sig_hdrs = !ide_nonce.empty() || !ide_sig.empty();
        if (config_.require_ide_sig || peer_cn == "mass-ide" || has_sig_hdrs) {
            if (!has_sig_hdrs) {
                db_.append_audit_log("ide:" + peer_cn, "node_action", "master", "rejected_missing_sig");
                send_json(res, 401, {{"ok", false}, {"error", "IDE actions require X-MASS-Nonce and X-MASS-Signature"}});
                return;
            }
            std::optional<std::string> pinned_ide_pub = db_.get_ide_public_key();
            if (!pinned_ide_pub && !ide_pub_hdr.empty()) {
                std::string pub_pem = ide_pub_hdr;
                if (pub_pem.find("BEGIN PUBLIC KEY") == std::string::npos) {
                    if (auto der = crypto::base64_decode(ide_pub_hdr)) {
                        if (auto pem = crypto::spki_der_to_public_key_pem(*der)) {
                            pub_pem = *pem;
                        }
                    }
                }
                if (db_.register_ide_public_key(pub_pem, peer_cn) == storage::PairResult::Success) {
                    pinned_ide_pub = pub_pem;
                    ide_newly_registered = true;
                    db_.append_audit_log("ide:" + peer_cn, "ide_register", "master", "ok");
                }
            }
            const auto ide_auth = auth::verify_request_signature(
                ide_nonce_store_, pinned_ide_pub, "POST", "/internal/nodes/action", req.body, ide_nonce, ide_sig);
            if (!ide_auth.ok) {
                db_.append_audit_log("ide:" + peer_cn, "node_action", "master", "rejected_invalid_sig");
                send_json(res, ide_auth.http_status, {{"ok", false}, {"error", ide_auth.error}});
                return;
            }
            fwd_origin_hdrs.emplace("X-MASS-Origin-Actor", "ide");
            fwd_origin_hdrs.emplace("X-MASS-Origin-Method", "POST");
            fwd_origin_hdrs.emplace("X-MASS-Origin-Path", "/internal/nodes/action");
            fwd_origin_hdrs.emplace("X-MASS-Origin-Nonce", ide_nonce);
            fwd_origin_hdrs.emplace("X-MASS-Origin-Signature", ide_sig);
            fwd_origin_hdrs.emplace("X-MASS-Origin-Body-B64", b64_encode_utf8(req.body));
        }

        nlohmann::json body;
        try {
            body = nlohmann::json::parse(req.body);
        } catch (...) {
            send_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string action = body.value("action", "");
        const nlohmann::json params =
            (body.contains("params") && body["params"].is_object()) ? body["params"] : nlohmann::json::object();
        if (node_id.empty() || action.empty()) {
            send_json(res, 400, {{"ok", false}, {"error", "node_id and action are required"}});
            return;
        }

        if (action == "wol.wake") {
            const auto node_rec = db_.get_node(node_id);
            std::string mac = params.value("mac_address", node_rec ? node_rec->mac_address : "");
            const std::string ip_hint = node_rec ? node_rec->ip : "";
            if (mac.empty()) {
                send_json(res, 400, {{"ok", false}, {"error", "No MAC address recorded for node " + node_id}});
                return;
            }
            const bool sent = send_wol_magic_packet(mac, ip_hint);
            db_.append_audit_log("dynamicplato_mtls", "wol_wake:" + mac, node_id, sent ? "ok" : "failed");
            send_json(res, sent ? 200 : 500, {
                {"ok", sent},
                {"action", "wol.wake"},
                {"summary", sent ? ("Sent Wake-on-LAN magic packet to " + node_id + " (" + mac + ")")
                                 : ("Failed to send Wake-on-LAN packet to " + node_id)},
                {"output", sent ? ("Magic packet broadcast to " + mac) : ""},
                {"error", sent ? "" : "UDP broadcast failed"}
            });
            return;
        }

        auto target = resolve_online_target(node_id);
        if (!target) {
            send_json(res, 404, {{"ok", false}, {"error", "Target node '" + node_id + "' is offline or not registered"}});
            return;
        }
        if (ide_newly_registered) {
            push_signers_to_node(target->second);
        }
        auto node_cli = make_node_mtls_client(target->second, config_, target->first);
        node_cli->set_read_timeout(120, 0);
        node_cli->set_write_timeout(60, 0);
        const nlohmann::json act_req = {{"action", action}, {"params", params}};
        auto node_res = node_cli->Post("/node/action", fwd_origin_hdrs, act_req.dump(), "application/json");
        if (node_res && node_res->status == 401 &&
            node_res->body.find("No trusted signer public key") != std::string::npos) {
            push_signers_to_node(target->second);
            node_res = node_cli->Post("/node/action", fwd_origin_hdrs, act_req.dump(), "application/json");
        }
        const std::string masked_detail = action == "shell.exec"
            ? ("shell.exec:" + auth::mask_sensitive_command_for_audit(params.value("command", "")))
            : action;
        db_.append_audit_log(
            "dynamicplato_mtls",
            masked_detail,
            target->first,
            (node_res && node_res->status == 200) ? "ok" : "failed");
        if (!node_res) {
            send_json(res, 502, {{"ok", false}, {"error", "Failed to reach target node over mTLS"}});
            return;
        }
        res.status = node_res->status;
        res.set_content(node_res->body, "application/json");
    });

    std::atomic<bool> webui_stop{false};
    std::thread webui_thread;
    if (config_.enable_webui && config_.webui_port > 0) {
        WebUiConfig wcfg;
        wcfg.bind_host = config_.webui_bind_host;
        wcfg.port = config_.webui_port;
        wcfg.access_token = config_.webui_token;
        wcfg.webui_dir = config_.webui_dir;
        wcfg.tls_cert_path = config_.server_cert_path;
        wcfg.tls_key_path = config_.server_key_path;

        WebUiCallbacks wcb;
        wcb.get_mesh_status = [&]() -> nlohmann::json {
            const auto net_id = detect_local_network_identity();
            const auto pdev = db_.get_paired_device();
            return {
                {"ok", true},
                {"version", MASS_VERSION_TAG},
                {"machine_id", machine_id_},
                {"base_nodes", std::max(16, license_.max_nodes)},
                {"max_nodes", 0},
                {"unlimited_nodes", true},
                {"active_nodes", db_.count_active_nodes()},
                {"full_access", db_.get_full_access()},
                {"paired_device", pdev.has_value()},
                {"master_hostname", net_id.hostname},
                {"master_ip", net_id.ip_address},
                {"master_mac", net_id.mac_address},
                {"webui_bind", config_.webui_bind_host},
                {"webui_port", config_.webui_port}
            };
        };
        wcb.list_nodes = [&]() -> nlohmann::json {
            db_.mark_stale_nodes_offline(20);
            const auto rows = db_.list_nodes();
            nlohmann::json arr = nlohmann::json::array();
            std::lock_guard<std::mutex> lock(telemetry_mutex_);
            for (const auto& r : rows) {
                const bool online = is_node_online_locked(r.node_id);
                std::string mac = r.mac_address;
                if (auto it = live_telemetry_.find(r.node_id);
                    online && it != live_telemetry_.end() && !it->second.mac_address.empty()) {
                    mac = it->second.mac_address;
                }
                nlohmann::json item = {
                    {"node_id", r.node_id},
                    {"hostname", r.hostname},
                    {"ip", r.ip},
                    {"role", r.role},
                    {"online", online},
                    {"status", online ? "online" : "offline"},
                    {"last_seen", r.last_seen},
                    {"mac_address", mac}
                };
                if (auto it = live_telemetry_.find(r.node_id); it != live_telemetry_.end() && online) {
                    const auto& t = it->second;
                    item["cpu_percent"]       = t.cpu_percent;
                    item["cpu_temp_c"]        = t.cpu_temp_c;
                    item["gpu_percent"]       = t.gpu_percent;
                    item["gpu_temp_c"]        = t.gpu_temp_c;
                    item["gpu_vram_used_gb"]  = t.gpu_vram_used_gb;
                    item["gpu_vram_total_gb"] = t.gpu_vram_total_gb;
                    item["gpu_name"]          = t.gpu_name;
                    item["ram_used_gb"]       = t.ram_used_gb;
                    item["ram_total_gb"]      = t.ram_total_gb;
                    item["disk_used_gb"]      = t.disk_used_gb;
                    item["disk_total_gb"]     = t.disk_total_gb;
                    item["uptime"]            = t.uptime;
                    item["os_info"]           = t.os_info;
                    item["platform"]          = t.platform;
                    item["username"]          = t.username;
                    item["home_dir"]          = t.home_dir;
                    item["desktop_dir"]       = t.desktop_dir;
                    item["last_sync"]         = t.last_sync;
                    item["si_status"] = {
                        {"ollama_online", t.si_info.ollama_online},
                        {"state", t.si_info.state},
                        {"loaded_model", t.si_info.loaded_model},
                        {"vram_used_gb", t.si_info.vram_used_gb},
                        {"available_models_count", t.si_info.available_models_count},
                        {"inference_gpu_percent", t.si_info.inference_gpu_percent},
                        {"inference_gpu_temp_c", t.si_info.inference_gpu_temp_c}
                    };
                    nlohmann::json gpus_j = nlohmann::json::array();
                    for (const auto& g : t.gpus) {
                        gpus_j.push_back({
                            {"name", g.name}, {"kind", g.kind}, {"util_percent", g.util_percent},
                            {"temp_c", g.temp_c}, {"vram_used_gb", g.vram_used_gb}, {"vram_total_gb", g.vram_total_gb}
                        });
                    }
                    nlohmann::json disks_j = nlohmann::json::array();
                    for (const auto& d : t.disks) {
                        disks_j.push_back({
                            {"device", d.device}, {"mount", d.mount}, {"used_gb", d.used_gb},
                            {"total_gb", d.total_gb}, {"percent", d.percent}
                        });
                    }
                    nlohmann::json ports_j = nlohmann::json::array();
                    for (const auto& p : t.network_ports) {
                        ports_j.push_back({{"name", p.name}, {"detail", p.detail}, {"active", p.active}});
                    }
                    item["gpus"] = std::move(gpus_j);
                    item["disks"] = std::move(disks_j);
                    item["network_ports"] = std::move(ports_j);
                } else {
                    item["cpu_percent"]       = 0.0;
                    item["cpu_temp_c"]        = 0.0;
                    item["gpu_percent"]       = 0.0;
                    item["gpu_temp_c"]        = 0.0;
                    item["gpu_vram_used_gb"]  = 0.0;
                    item["gpu_vram_total_gb"] = 0.0;
                    item["gpu_name"]          = "N/A";
                    item["ram_used_gb"]       = 0.0;
                    item["ram_total_gb"]      = 0.0;
                    item["disk_used_gb"]      = 0.0;
                    item["disk_total_gb"]     = 0.0;
                    item["uptime"]            = 0;
                    item["last_sync"]         = r.last_seen;
                    item["gpus"]              = nlohmann::json::array();
                    item["disks"]             = nlohmann::json::array();
                    item["network_ports"]     = nlohmann::json::array();
                    item["si_status"] = {
                        {"ollama_online", false},
                        {"state", "offline"},
                        {"loaded_model", ""},
                        {"vram_used_gb", 0.0},
                        {"available_models_count", 0},
                        {"inference_gpu_percent", 0.0},
                        {"inference_gpu_temp_c", 0.0}
                    };
                }
                arr.push_back(std::move(item));
            }
            return {{"ok", true}, {"nodes", std::move(arr)}};
        };
        wcb.delete_node = [&](const std::string& node_id) -> std::pair<int, nlohmann::json> {
            const bool db_deleted = db_.delete_node(node_id);
            bool mem_deleted = false;
            {
                std::lock_guard<std::mutex> lock(telemetry_mutex_);
                mem_deleted = (live_telemetry_.erase(node_id) > 0) || mem_deleted;
                mem_deleted = (node_control_urls_.erase(node_id) > 0) || mem_deleted;
                mem_deleted = (node_last_heartbeat_.erase(node_id) > 0) || mem_deleted;
            }
            if (!db_deleted && !mem_deleted) {
                return {404, {{"ok", false}, {"error", "Unknown node_id: " + node_id}}};
            }
            db_.append_audit_log("master_webui", "node_delete", node_id, "ok");
            return {200, {{"ok", true}, {"deleted_node_id", node_id}}};
        };
        wcb.create_node_join_token = [&](int ttl_seconds) -> std::pair<int, nlohmann::json> {
            const int ttl = std::clamp(ttl_seconds, 60, 3600);
            const std::string tok = crypto::generate_nonce_hex(16);
            if (tok.empty() || !db_.store_node_join_token(tok, ttl)) {
                return {500, {{"ok", false}, {"error", "Failed to generate node join token"}}};
            }
            const auto net = detect_local_network_identity();
            const std::string master_ip = net.ip_address.empty() ? "127.0.0.1" : net.ip_address;
            const std::string ca_fp = ca_sha256_compact();
            std::string join_uri = "mass-join://" + master_ip + ":" + std::to_string(config_.portal_port) + "/" + tok;
            if (!ca_fp.empty()) join_uri += "/" + ca_fp;
            db_.append_audit_log("master_webui", "node_join_token_create", "master", "ok");
            return {200, {
                {"ok", true},
                {"join_uri", join_uri},
                {"token", tok},
                {"master_ip", master_ip},
                {"portal_port", config_.portal_port},
                {"mtls_port", config_.node_mtls_port},
                {"ca_sha256", ca_fp},
                {"expires_in_sec", ttl}
            }};
        };
        wcb.list_mesh_models = [&]() -> nlohmann::json {
            const auto models = discover_mesh_models();
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& m : models) {
                arr.push_back({
                    {"id", m.id},
                    {"name", m.name},
                    {"runtime", m.runtime},
                    {"quant", m.quant},
                    {"context_window", m.context_window},
                    {"running", m.running},
                    {"vram_gb", m.vram_gb},
                    {"status", m.status},
                    {"endpoint_url", m.endpoint_url},
                    {"compute_node_id", m.compute_node_id},
                    {"compute_hostname", m.compute_hostname}
                });
            }
            return {{"ok", true}, {"models", std::move(arr)}};
        };
        wcb.run_mesh_query = [&](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            nlohmann::json norm = body;
            if (!norm.contains("policy_mode") || !norm["policy_mode"].is_string() ||
                norm["policy_mode"].get<std::string>().empty()) {
                norm["policy_mode"] = "hybrid";
            }
            const auto v = validate_ssa_request(norm.dump());
            if (!v.ok) return {v.err_status, v.err_body};
            return run_ssa_turn(v, nullptr, nullptr);
        };
        wcb.get_session_memory = [&](const std::string& sid) -> nlohmann::json {
            auto safe_id = [](const std::string& raw) -> std::string {
                std::string out;
                for (unsigned char ch : raw) {
                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
                        out.push_back(static_cast<char>(ch));
                        if (out.size() >= 64) break;
                    }
                }
                return out.empty() ? "default" : out;
            }(sid);
            std::filesystem::path base = std::filesystem::path(config_.db_path).parent_path();
            if (base.empty()) base = std::filesystem::current_path();
            const auto p = base / "si_memory" / safe_id / "mem.md";
            std::string content;
            std::error_code ec;
            if (std::filesystem::is_regular_file(p, ec)) {
                std::ifstream ifs(p, std::ios::binary);
                if (ifs.is_open()) {
                    content.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                }
            }
            return {
                {"ok", true},
                {"session_id", safe_id},
                {"filename", "mem.md"},
                {"exists", !content.empty()},
                {"bytes", content.size()},
                {"content", content}
            };
        };
        wcb.save_session_memory = [&](const std::string& sid, const std::string& content) -> std::pair<int, nlohmann::json> {
            std::string safe_id;
            for (unsigned char ch : sid) {
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
                    safe_id.push_back(static_cast<char>(ch));
                    if (safe_id.size() >= 64) break;
                }
            }
            if (safe_id.empty()) safe_id = "default";
            std::filesystem::path base = std::filesystem::path(config_.db_path).parent_path();
            if (base.empty()) base = std::filesystem::current_path();
            const auto p = base / "si_memory" / safe_id / "mem.md";
            std::error_code ec;
            std::filesystem::create_directories(p.parent_path(), ec);
            if (ec) return {500, {{"ok", false}, {"error", "Failed to create memory directory"}}};
            std::string clipped = content.size() > 65536 ? content.substr(0, 65536) : content;
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) return {500, {{"ok", false}, {"error", "Failed to write mem.md"}}};
            ofs.write(clipped.data(), static_cast<std::streamsize>(clipped.size()));
            return {200, {{"ok", true}, {"session_id", safe_id}, {"bytes", clipped.size()}}};
        };
        wcb.delete_session_memory = [&](const std::string& sid) -> std::pair<int, nlohmann::json> {
            std::string safe_id;
            for (unsigned char ch : sid) {
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
                    safe_id.push_back(static_cast<char>(ch));
                    if (safe_id.size() >= 64) break;
                }
            }
            if (safe_id.empty()) safe_id = "default";
            std::filesystem::path base = std::filesystem::path(config_.db_path).parent_path();
            if (base.empty()) base = std::filesystem::current_path();
            const auto p = base / "si_memory" / safe_id / "mem.md";
            std::error_code ec;
            std::filesystem::remove(p, ec);
            std::filesystem::remove(p.parent_path(), ec);
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                ssa_sessions_.erase(sid);
                ssa_sessions_.erase(safe_id);
            }
            return {200, {{"ok", true}, {"session_id", safe_id}}};
        };
        wcb.list_approvals = [&]() -> nlohmann::json {
            std::lock_guard<std::mutex> slock(ssa_mutex_);
            nlohmann::json pend_arr = nlohmann::json::array();
            nlohmann::json rec_arr = nlohmann::json::array();
            for (const auto& p : pending_ssa_actions_) pend_arr.push_back(p.to_json());
            for (auto it = recent_ssa_actions_.rbegin(); it != recent_ssa_actions_.rend(); ++it) {
                rec_arr.push_back(it->to_json());
            }
            return {
                {"ok", true},
                {"full_access", db_.get_full_access()},
                {"pending_actions", std::move(pend_arr)},
                {"recent_actions", std::move(rec_arr)}
            };
        };
        wcb.decide_approval = [&](const std::string& action_id, bool approve) -> std::pair<int, nlohmann::json> {
            ssa::PendingActionRecord target_pending;
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                auto it = std::find_if(
                    pending_ssa_actions_.begin(), pending_ssa_actions_.end(),
                    [&](const ssa::PendingActionRecord& item) { return item.action_id == action_id; });
                if (it == pending_ssa_actions_.end()) {
                    return {404, {{"ok", false}, {"error", "Pending action not found: " + action_id}}};
                }
                target_pending = *it;
                pending_ssa_actions_.erase(it);
                decided_ssa_action_ids_.insert(action_id);
            }
            if (!approve) {
                db_.append_audit_log("master_webui", "ssa_reject:" + target_pending.action, target_pending.target_node_id, "rejected");
                return {200, {{"ok", true}, {"status", "rejected"}, {"action_id", action_id}}};
            }
            ssa::ProposedAction to_run{
                target_pending.target_node_id, target_pending.action,
                target_pending.params, target_pending.description
            };
            auto exec_rec = execute_action_on_node(target_pending.action_id, to_run, target_pending.target_node_id);
            exec_rec.compute_node_id = target_pending.compute_node_id;
            {
                std::lock_guard<std::mutex> slock(ssa_mutex_);
                recent_ssa_actions_.push_back(exec_rec);
                if (recent_ssa_actions_.size() > 100) recent_ssa_actions_.erase(recent_ssa_actions_.begin());
            }
            db_.append_audit_log("master_webui", "ssa_approve:" + target_pending.action, exec_rec.target_node_id, exec_rec.ok ? "ok" : "failed");
            return {200, {{"ok", true}, {"status", "approved"}, {"executed_action", exec_rec.to_json()}}};
        };
        wcb.direct_node_action = [&](const std::string& node_id, const std::string& action, const nlohmann::json& params)
            -> std::pair<int, nlohmann::json> {
            if (action == "wol.wake") {
                const auto node_rec = db_.get_node(node_id);
                const std::string mac = params.value("mac_address", node_rec ? node_rec->mac_address : "");
                const std::string ip_hint = node_rec ? node_rec->ip : "";
                if (mac.empty()) return {400, {{"ok", false}, {"error", "No MAC address recorded for " + node_id}}};
                const bool sent = send_wol_magic_packet(mac, ip_hint);
                db_.append_audit_log("master_webui", "wol_wake:" + mac, node_id, sent ? "ok" : "failed");
                return {sent ? 200 : 500, {{"ok", sent}, {"summary", sent ? ("Wake-on-LAN packet sent to " + mac) : "Wake-on-LAN broadcast failed"}}};
            }
            auto target = resolve_online_target(node_id);
            if (!target) {
                return {404, {{"ok", false}, {"error", "Target node '" + node_id + "' is offline or not registered"}}};
            }
            auto node_cli = make_node_mtls_client(target->second, config_, target->first);
            node_cli->set_read_timeout(120, 0);
            node_cli->set_write_timeout(60, 0);
            const nlohmann::json act_req = {{"action", action}, {"params", params.is_object() ? params : nlohmann::json::object()}};
            httplib::Headers hdrs = make_webui_cmd_sig_headers(target->first, action, act_req["params"]);
            auto node_res = node_cli->Post("/node/action", hdrs, act_req.dump(), "application/json");
            if (node_res && node_res->status == 401 && webui_signer_keypair_ &&
                node_res->body.find("No trusted signer public key") != std::string::npos) {
                sync_webui_signer_to_node(target->second, target->first);
                hdrs = make_webui_cmd_sig_headers(target->first, action, act_req["params"]);
                node_res = node_cli->Post("/node/action", hdrs, act_req.dump(), "application/json");
            }
            const std::string detail = (action == "shell.exec")
                ? ("direct:shell.exec:" + auth::mask_sensitive_command_for_audit(params.value("command", "")))
                : ("direct:" + action);
            if (!node_res) {
                db_.append_audit_log("master_webui", detail, target->first, "transport_error");
                return {502, {{"ok", false}, {"error", "Failed to reach target node over mTLS"}}};
            }
            auto parsed = nlohmann::json::parse(node_res->body, nullptr, false);
            if (!parsed.is_object()) {
                db_.append_audit_log("master_webui", detail, target->first, "malformed");
                return {502, {{"ok", false}, {"error", "Malformed action response from node"}}};
            }
            parsed["target_node_id"] = target->first;
            const bool act_ok = (node_res->status == 200) && parsed.value("ok", false);
            db_.append_audit_log("master_webui", detail, target->first, act_ok ? "ok" : "failed");
            return {node_res->status, parsed};
        };
        wcb.console_exec = [&](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            const std::string target_node_id = body.value("target_node_id", body.value("node_id", ""));
            const std::string command = body.value("command", "");
            if (target_node_id.empty() || command.empty()) {
                return {400, {{"ok", false}, {"error", "target_node_id and command are required"}}};
            }
            const std::string masked_cmd = auth::mask_sensitive_command_for_audit(command);
            auto target = resolve_online_target(target_node_id);
            if (!target) {
                db_.append_audit_log("master_webui", "console_exec:" + masked_cmd, target_node_id, "node_offline");
                return {404, {{"ok", false}, {"error", "Target node is offline or not connected"}}};
            }
            auto node_cli = make_node_mtls_client(target->second, config_, target->first);
            node_cli->set_read_timeout(60, 0);

            nlohmann::json forward = {{"command", command}};
            std::string sudo_pw_plain;
            crypto::SecureStringGuard sudo_guard(sudo_pw_plain);
            if (body.contains("sudo_password") && body["sudo_password"].is_string()) {
                sudo_pw_plain = body["sudo_password"].get<std::string>();
                forward["sudo_password"] = sudo_pw_plain;
            }
            std::string forward_wire = forward.dump();
            crypto::SecureStringGuard fwd_wire_guard(forward_wire);

            httplib::Headers hdrs = make_webui_cmd_sig_headers(
                target->first, "shell.exec", nlohmann::json{{"command", command}});
            auto node_res = node_cli->Post("/node/exec", hdrs, forward_wire, "application/json");
            if (node_res && node_res->status == 401 && webui_signer_keypair_ &&
                node_res->body.find("No trusted signer public key") != std::string::npos) {
                sync_webui_signer_to_node(target->second, target->first);
                hdrs = make_webui_cmd_sig_headers(
                    target->first, "shell.exec", nlohmann::json{{"command", command}});
                node_res = node_cli->Post("/node/exec", hdrs, forward_wire, "application/json");
            }
            crypto::secure_zero_string(forward_wire);
            crypto::secure_zero_string(sudo_pw_plain);

            db_.append_audit_log(
                "master_webui", "console_exec:" + masked_cmd, target->first,
                (node_res && node_res->status == 200) ? "ok" : "failed");
            if (!node_res) {
                return {502, {{"ok", false}, {"error", "Failed to reach target node over mTLS"}}};
            }
            auto parsed = nlohmann::json::parse(node_res->body, nullptr, false);
            if (!parsed.is_object()) {
                return {node_res->status, {{"ok", false}, {"error", "Malformed node console response"}}};
            }
            parsed["ok"] = (node_res->status == 200);
            return {node_res->status, parsed};
        };
        wcb.get_node_monitors = [&](const std::string& node_id) -> std::pair<int, nlohmann::json> {
            auto ep = resolve_online_target(node_id);
            if (!ep) return {404, {{"ok", false}, {"error", "Node offline: " + node_id}}};
            auto cli = make_node_mtls_client(ep->second, config_, ep->first);
            cli->set_connection_timeout(3, 0);
            cli->set_read_timeout(8, 0);
            if (auto mr = cli->Get("/node/desktop/monitors"); mr && mr->status == 200) {
                auto mj = nlohmann::json::parse(mr->body, nullptr, false);
                if (mj.is_object()) {
                    mj["ok"] = true;
                    return {200, mj};
                }
            }
            return {502, {{"ok", false}, {"error", "Failed to query monitors from " + ep->first}}};
        };
        wcb.get_node_screenshot = [&](const std::string& node_id, int quality, int monitor) -> std::pair<int, nlohmann::json> {
            auto ep = resolve_online_target(node_id);
            if (!ep) return {404, {{"ok", false}, {"error", "Node offline: " + node_id}}};
            auto cli = make_node_mtls_client(ep->second, config_, ep->first);
            cli->set_connection_timeout(3, 0);
            cli->set_read_timeout(8, 0);
            const std::string path = "/node/desktop/frame?quality=" + std::to_string(quality) +
                "&monitor=" + std::to_string(monitor) + "&format=json";
            if (auto fr = cli->Get(path); fr && fr->status == 200) {
                const auto fj = nlohmann::json::parse(fr->body, nullptr, false);
                if (fj.is_object()) return {200, fj};
            }
            return {502, {{"ok", false}, {"error", "Failed to capture frame from " + ep->first}}};
        };
        wcb.stream_node_desktop = [&](const httplib::Request& req, httplib::Response& res) {
            const std::string node_id = req.get_param_value("node_id");
            if (node_id.empty()) {
                send_json(res, 400, {{"ok", false}, {"error", "node_id query parameter is required"}});
                return;
            }
            auto ep = resolve_online_target(node_id);
            if (!ep) {
                send_json(res, 404, {{"ok", false}, {"error", "Target node is not connected"}});
                return;
            }
            int fps = 30;
            int quality = 75;
            int scale = 1920;
            int monitor = 0;
            if (req.has_param("fps")) { try { fps = std::clamp(std::stoi(req.get_param_value("fps")), 5, 60); } catch (...) {} }
            if (req.has_param("quality")) { try { quality = std::clamp(std::stoi(req.get_param_value("quality")), 25, 96); } catch (...) {} }
            if (req.has_param("scale")) { try { scale = std::clamp(std::stoi(req.get_param_value("scale")), 0, 3840); } catch (...) {} }
            if (req.has_param("monitor")) { try { monitor = std::max(0, std::stoi(req.get_param_value("monitor"))); } catch (...) {} }
            const std::string node_path =
                "/node/desktop/stream?fps=" + std::to_string(fps) +
                "&quality=" + std::to_string(quality) +
                "&scale=" + std::to_string(scale) +
                "&monitor=" + std::to_string(monitor);
            proxy_node_desktop_stream(res, ep->second, node_path, "multipart/x-mixed-replace; boundary=massframe");
        };
        wcb.send_desktop_input = [&](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            const std::string target_node_id = body.value("target_node_id", body.value("node_id", ""));
            if (target_node_id.empty()) {
                return {400, {{"ok", false}, {"error", "target_node_id is required"}}};
            }
            auto ep = resolve_online_target(target_node_id);
            if (!ep) {
                return {404, {{"ok", false}, {"error", "Target node is not connected"}}};
            }
            static std::mutex webui_input_cli_mu;
            static std::unordered_map<std::string, decltype(make_node_mtls_client(ep->second, config_))> webui_input_clients;
            std::lock_guard<std::mutex> cli_lock(webui_input_cli_mu);
            auto& node_cli = webui_input_clients[ep->second];
            if (!node_cli) {
                node_cli = make_node_mtls_client(ep->second, config_);
                node_cli->set_keep_alive(true);
                node_cli->set_read_timeout(5, 0);
            }
            auto node_res = node_cli->Post("/node/desktop/input", body.dump(), "application/json");
            if (!node_res) {
                node_cli = make_node_mtls_client(ep->second, config_);
                node_cli->set_keep_alive(true);
                node_cli->set_read_timeout(5, 0);
                node_res = node_cli->Post("/node/desktop/input", body.dump(), "application/json");
            }
            if (!node_res) {
                webui_input_clients.erase(ep->second);
                return {502, {{"ok", false}, {"error", "Failed to forward desktop input over mTLS"}}};
            }
            const auto parsed = nlohmann::json::parse(node_res->body, nullptr, false);
            return {node_res->status, parsed.is_object() ? parsed : nlohmann::json{{"ok", node_res->status == 200}}};
        };
        wcb.list_files = [&](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            const std::string node_id = body.value("node_id", "");
            std::string req_path = body.value("path", "");
            const bool include_roots = req_path.empty() || body.value("include_roots", false);
            if (node_id.empty()) {
                return {400, {{"ok", false}, {"error", "node_id is required"}}};
            }
            auto ep = resolve_online_target(node_id);
            if (!ep) {
                return {404, {{"ok", false}, {"error", "Target node is not connected"}}};
            }
            auto node_cli = make_node_mtls_client(ep->second, config_);
            node_cli->set_read_timeout(30, 0);

            nlohmann::json roots = nlohmann::json::array();
            if (include_roots) {
                auto r_res = node_cli->Post("/node/action", nlohmann::json({{"action", "files.roots"}}).dump(), "application/json");
                if (r_res && r_res->status == 200) {
                    const auto rj = nlohmann::json::parse(r_res->body, nullptr, false);
                    if (rj.is_object() && rj.value("ok", false) && rj.contains("data") && rj["data"].is_object() &&
                        rj["data"].contains("roots") && rj["data"]["roots"].is_array()) {
                        roots = rj["data"]["roots"];
                    }
                }
            }
            if (req_path.empty() && !roots.empty() && roots[0].is_object()) {
                req_path = roots[0].value("path", "");
            }
            if (req_path == "@roots" || req_path.empty()) {
                return {200, {
                    {"ok", !roots.empty()},
                    {"node_id", ep->first},
                    {"path", ""},
                    {"parent_path", ""},
                    {"roots", std::move(roots)},
                    {"entries", nlohmann::json::array()},
                    {"error", roots.empty() ? "No accessible root directories found on node" : ""}
                }};
            }
            const auto list_res = node_cli->Post(
                "/node/action",
                nlohmann::json({{"action", "files.list"}, {"params", {{"path", req_path}, {"recursive", false}}}}).dump(),
                "application/json");
            if (!list_res) {
                return {502, {{"ok", false}, {"error", "Failed to list directory on node over mTLS"}}};
            }
            const auto lj = nlohmann::json::parse(list_res->body, nullptr, false);
            if (!lj.is_object()) {
                return {502, {{"ok", false}, {"error", "Malformed directory listing response from node"}}};
            }
            const auto& data = lj.contains("data") && lj["data"].is_object() ? lj["data"] : nlohmann::json::object();
            const std::string actual_path = data.value("path", req_path);
            return {200, {
                {"ok", lj.value("ok", false)},
                {"node_id", ep->first},
                {"path", actual_path},
                {"parent_path", compute_remote_parent(actual_path)},
                {"roots", std::move(roots)},
                {"entries", data.contains("entries") && data["entries"].is_array() ? data["entries"] : nlohmann::json::array()},
                {"truncated", data.value("truncated", false)},
                {"error", lj.value("error", "")}
            }};
        };
        wcb.download_file = [&](const httplib::Request& req, httplib::Response& res) {
            const std::string node_id = req.get_param_value("node_id");
            std::string remote_path;
            if (req.has_param("path_b64")) {
                if (auto dec = crypto::base64_decode(req.get_param_value("path_b64"))) {
                    remote_path.assign(dec->begin(), dec->end());
                }
            } else if (req.has_param("path")) {
                remote_path = req.get_param_value("path");
            }
            if (node_id.empty() || remote_path.empty()) {
                send_json(res, 400, {{"ok", false}, {"error", "node_id and path_b64 (or path) are required"}});
                return;
            }
            auto ep = resolve_online_target(node_id);
            if (!ep) {
                send_json(res, 404, {{"ok", false}, {"error", "Target node is not connected"}});
                return;
            }
            auto stat_cli = make_node_mtls_client(ep->second, config_);
            stat_cli->set_read_timeout(15, 0);
            auto st_res = stat_cli->Post(
                "/node/action",
                nlohmann::json({{"action", "files.stat"}, {"params", {{"path", remote_path}}}}).dump(),
                "application/json");
            if (!st_res) {
                send_json(res, 502, {{"ok", false}, {"error", "Failed to reach target node"}});
                return;
            }
            const auto sj = nlohmann::json::parse(st_res->body, nullptr, false);
            if (!sj.is_object() || !sj.value("ok", false) ||
                !sj.contains("data") || !sj["data"].is_object() ||
                !sj["data"].value("is_file", false)) {
                send_json(res, 404, {{"ok", false}, {"error", sj.is_object() ? sj.value("error", "File not found") : "File not found"}});
                return;
            }
            const uint64_t total_size = sj["data"].value("size", uint64_t{0});
            std::string fname = "download.bin";
            const auto slash = remote_path.find_last_of("/\\");
            if (slash != std::string::npos && slash + 1 < remote_path.size()) {
                fname = remote_path.substr(slash + 1);
            }
            std::string safe_fname;
            for (char c : fname) {
                if (c != '"' && c != '\r' && c != '\n' && c != '\\' && c != '/') safe_fname.push_back(c);
            }
            if (safe_fname.empty()) safe_fname = "download.bin";

            db_.append_audit_log("master_webui", "file_download:" + remote_path, ep->first, "ok");
            res.set_header("X-MASS-File-Size", std::to_string(total_size));
            res.set_header("Content-Disposition", "attachment; filename=\"" + safe_fname + "\"");
            if (total_size == 0) {
                res.status = 200;
                res.set_content(std::string{}, "application/octet-stream");
                return;
            }

            const std::string target_url = ep->second;
            const std::string path_b64 = b64_encode_utf8(remote_path);
            struct WebDlRelay {
                std::mutex mu;
                std::condition_variable cv;
                std::deque<std::string> chunks;
                bool upstream_done = false;
                bool upstream_ok = false;
                bool client_aborted = false;
                uint64_t bytes_received = 0;
            };
            auto relay = std::make_shared<WebDlRelay>();
            auto cfg_copy = config_;
            std::thread([relay, target_url, path_b64, total_size, cfg_copy]() {
                auto ncli = make_node_mtls_client(target_url, cfg_copy);
                ncli->set_connection_timeout(5, 0);
                ncli->set_read_timeout(300, 0);
                httplib::Request ureq;
                ureq.method = "GET";
                ureq.path = "/node/files/stream?offset=0";
                ureq.headers.emplace("X-MASS-Path-B64", path_b64);
                int st = 0;
                ureq.response_handler = [&](const httplib::Response& r) -> bool { st = r.status; return true; };
                ureq.content_receiver = [&](const char* data, size_t len, uint64_t, uint64_t) -> bool {
                    if (st != 200 || len == 0) return true;
                    std::unique_lock<std::mutex> lk(relay->mu);
                    relay->cv.wait(lk, [&]() { return relay->client_aborted || relay->chunks.size() < 16; });
                    if (relay->client_aborted) return false;
                    relay->chunks.emplace_back(data, len);
                    relay->bytes_received += static_cast<uint64_t>(len);
                    relay->cv.notify_all();
                    return true;
                };
                httplib::Response ures;
                httplib::Error uerr = httplib::Error::Success;
                const bool sent_ok = ncli->send(ureq, ures, uerr);
                std::lock_guard<std::mutex> lk(relay->mu);
                relay->upstream_ok = sent_ok && (st == 200) && (relay->bytes_received >= total_size);
                relay->upstream_done = true;
                relay->cv.notify_all();
            }).detach();

            auto sent_total = std::make_shared<uint64_t>(0);
            res.status = 200;
            res.set_content_provider(
                static_cast<size_t>(total_size),
                "application/octet-stream",
                [relay, total_size, sent_total](size_t, size_t, httplib::DataSink& sink) -> bool {
                    for (;;) {
                        std::string next_chunk;
                        {
                            std::unique_lock<std::mutex> qlk(relay->mu);
                            relay->cv.wait(qlk, [&]() {
                                return !relay->chunks.empty() || relay->upstream_done || !sink.is_writable();
                            });
                            if (!sink.is_writable()) {
                                relay->client_aborted = true;
                                relay->cv.notify_all();
                                return false;
                            }
                            if (relay->chunks.empty() && relay->upstream_done) {
                                return relay->upstream_ok && (*sent_total == total_size);
                            }
                            next_chunk = std::move(relay->chunks.front());
                            relay->chunks.pop_front();
                            relay->cv.notify_all();
                        }
                        if (!sink.write(next_chunk.data(), next_chunk.size())) {
                            std::lock_guard<std::mutex> qlk(relay->mu);
                            relay->client_aborted = true;
                            relay->cv.notify_all();
                            return false;
                        }
                        *sent_total += static_cast<uint64_t>(next_chunk.size());
                        if (*sent_total >= total_size) return true;
                    }
                },
                [relay](bool) {
                    std::lock_guard<std::mutex> qlk(relay->mu);
                    relay->client_aborted = true;
                    relay->cv.notify_all();
                });
        };
        wcb.upload_file_chunk = [&](const httplib::Request& req, httplib::Response& res) {
            const std::string node_id = req.has_param("node_id")
                ? req.get_param_value("node_id")
                : req.get_header_value("X-MASS-Node-Id");
            const std::string path_b64 = req.get_header_value("X-MASS-Path-B64");
            if (node_id.empty() || path_b64.empty()) {
                send_json(res, 400, {{"ok", false}, {"error", "node_id and X-MASS-Path-B64 are required"}});
                return;
            }
            auto dec_path = crypto::base64_decode(path_b64);
            if (!dec_path || dec_path->empty()) {
                send_json(res, 400, {{"ok", false}, {"error", "Invalid X-MASS-Path-B64"}});
                return;
            }
            const std::string target_path(dec_path->begin(), dec_path->end());
            auto ep = resolve_online_target(node_id);
            if (!ep) {
                send_json(res, 404, {{"ok", false}, {"error", "Target node is not connected"}});
                return;
            }
            auto node_cli = make_node_mtls_client(ep->second, config_);
            node_cli->set_read_timeout(120, 0);
            node_cli->set_write_timeout(120, 0);
            httplib::Headers fwd_hdrs = {{"X-MASS-Path-B64", path_b64}};
            if (req.has_header("X-MASS-Offset")) fwd_hdrs.emplace("X-MASS-Offset", req.get_header_value("X-MASS-Offset"));
            if (req.has_header("X-MASS-Truncate")) fwd_hdrs.emplace("X-MASS-Truncate", req.get_header_value("X-MASS-Truncate"));
            if (req.has_header("X-MASS-Chunk-SHA256")) fwd_hdrs.emplace("X-MASS-Chunk-SHA256", req.get_header_value("X-MASS-Chunk-SHA256"));

            auto chunk_res = node_cli->Post(
                "/node/files/chunk", fwd_hdrs, req.body.data(), req.body.size(), "application/octet-stream");
            if (!chunk_res) {
                send_json(res, 502, {{"ok", false}, {"error", "Failed to forward chunk to target node"}});
                return;
            }
            if (chunk_res->status != 200) {
                res.status = chunk_res->status;
                res.set_content(chunk_res->body, "application/json");
                return;
            }
            if (req.get_header_value("X-MASS-Finalize") == "1") {
                const std::string expected_sha = req.get_header_value("X-MASS-Expected-SHA256");
                auto fin_res = node_cli->Post(
                    "/node/files/finalize",
                    nlohmann::json({{"path", target_path}, {"expected_sha256", expected_sha}}).dump(),
                    "application/json");
                const bool fin_ok = fin_res && fin_res->status == 200;
                db_.append_audit_log("master_webui", "file_upload:" + target_path, ep->first, fin_ok ? "ok" : "failed");
                if (!fin_res) {
                    send_json(res, 502, {{"ok", false}, {"error", "Failed to finalize uploaded file"}});
                    return;
                }
                res.status = fin_res->status;
                res.set_content(fin_res->body, "application/json");
                return;
            }
            res.status = 200;
            res.set_content(chunk_res->body, "application/json");
        };
        wcb.list_file_transfers = [&]() -> nlohmann::json {
            nlohmann::json arr = nlohmann::json::array();
            std::lock_guard<std::mutex> lock(transfer_mutex_);
            for (auto it = transfer_jobs_.rbegin(); it != transfer_jobs_.rend(); ++it) {
                arr.push_back({
                    {"transfer_id", it->transfer_id},
                    {"source_node_id", it->source_node_id},
                    {"target_node_id", it->target_node_id},
                    {"source_path", it->source_path},
                    {"target_path", it->target_path},
                    {"bytes_transferred", it->bytes_transferred},
                    {"total_bytes", it->total_bytes},
                    {"sha256", it->sha256},
                    {"status", it->status},
                    {"error", it->error},
                    {"updated_at", it->updated_at}
                });
            }
            return {{"ok", true}, {"transfers", std::move(arr)}};
        };
        wcb.start_file_transfer = [&](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            FileTransferRequest xfer{
                body.value("source_node_id", ""),
                body.value("target_node_id", ""),
                body.value("source_path", ""),
                body.value("target_path", ""),
                body.value("expected_sha256", "")
            };
            if (xfer.source_node_id.empty() || xfer.target_node_id.empty() ||
                xfer.source_path.empty() || xfer.target_path.empty()) {
                return {400, {{"ok", false}, {"error", "source_node_id, target_node_id, source_path, target_path are required"}}};
            }
            std::unordered_map<std::string, std::string> endpoints_copy;
            {
                std::lock_guard<std::mutex> lock(telemetry_mutex_);
                for (const auto& [nid, url] : node_control_urls_) {
                    if (is_node_online_locked(nid)) endpoints_copy[nid] = url;
                }
            }
            if (endpoints_copy.find(xfer.source_node_id) == endpoints_copy.end() ||
                endpoints_copy.find(xfer.target_node_id) == endpoints_copy.end()) {
                return {404, {{"ok", false}, {"error", "Source or target node is offline"}}};
            }
            const std::string job_id = "job-" + crypto::generate_nonce_hex(6);
            const auto now_sec = []() -> int64_t {
                return std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
            };
            {
                std::lock_guard<std::mutex> lock(transfer_mutex_);
                transfer_jobs_.push_back(FileTransferJob{
                    job_id, xfer.source_node_id, xfer.target_node_id, xfer.source_path, xfer.target_path,
                    0, 0, "", "running", "", now_sec()
                });
                if (transfer_jobs_.size() > 30) transfer_jobs_.erase(transfer_jobs_.begin());
            }
            const auto cfg_copy = config_;
            std::thread([this, xfer, endpoints_copy, job_id, cfg_copy, now_sec]() {
                const auto xfer_res = execute_node_file_transfer(
                    xfer, endpoints_copy,
                    cfg_copy.ca_cert_path, cfg_copy.server_cert_path, cfg_copy.server_key_path,
                    [&](uint64_t done_b, uint64_t total_b) {
                        std::lock_guard<std::mutex> lock(transfer_mutex_);
                        for (auto& j : transfer_jobs_) {
                            if (j.transfer_id == job_id) {
                                j.bytes_transferred = done_b;
                                j.total_bytes = total_b;
                                j.updated_at = now_sec();
                                break;
                            }
                        }
                    });
                {
                    std::lock_guard<std::mutex> lock(transfer_mutex_);
                    for (auto& j : transfer_jobs_) {
                        if (j.transfer_id == job_id) {
                            j.status = xfer_res.ok ? "completed" : "failed";
                            j.bytes_transferred = xfer_res.bytes_transferred;
                            j.sha256 = xfer_res.sha256;
                            j.error = xfer_res.error;
                            j.updated_at = now_sec();
                            break;
                        }
                    }
                }
                db_.append_audit_log(
                    "master_webui",
                    "file_transfer:" + xfer.source_path + "->" + xfer.target_path,
                    xfer.target_node_id,
                    xfer_res.ok ? "ok" : "failed");
            }).detach();
            return {200, {{"ok", true}, {"transfer_id", job_id}, {"status", "running"}}};
        };
        wcb.get_audit_log = [&](int limit) -> nlohmann::json {
            const auto rows = db_.list_recent_audit_logs(limit);
            nlohmann::json arr = nlohmann::json::array();
            for (const auto& r : rows) {
                arr.push_back({
                    {"id", r.id},
                    {"timestamp", r.created_at},
                    {"actor", r.actor},
                    {"action", r.action},
                    {"target", r.target_node},
                    {"result", r.status}
                });
            }
            return {{"ok", true}, {"entries", std::move(arr)}};
        };
        wcb.get_ai_endpoints = [&]() -> nlohmann::json {
            return {{"ok", true}, {"endpoints", ssa::get_custom_ai_endpoints()}};
        };
        wcb.set_ai_endpoints = [&](const std::vector<std::string>& eps) -> std::pair<int, nlohmann::json> {
            ssa::set_custom_ai_endpoints(eps);
            db_.append_audit_log("master_webui", "settings_ai_endpoints", "master", "ok");
            return {200, {{"ok", true}, {"endpoints", ssa::get_custom_ai_endpoints()}}};
        };
        auto build_webui_settings = [&]() -> nlohmann::json {
            const bool full_access = db_.get_full_access();
            const auto lcfg = ssa::get_llm_generation_config();
            const auto net_id = detect_local_network_identity();
            const auto pdev = db_.get_paired_device();
            return {
                {"ok", true},
                {"full_access", full_access},
                {"policy_mode", full_access ? "full_access" : "restricted"},
                {"llm_config", {
                    {"num_ctx", lcfg.num_ctx},
                    {"max_tokens", lcfg.max_tokens},
                    {"temperature", lcfg.temperature}
                }},
                {"ai_endpoints", ssa::get_custom_ai_endpoints()},
                {"master", {
                    {"version", MASS_VERSION_TAG},
                    {"machine_id", machine_id_},
                    {"hostname", net_id.hostname},
                    {"ip", net_id.ip_address},
                    {"mac", net_id.mac_address},
                    {"base_nodes", std::max(16, license_.max_nodes)},
                    {"max_nodes", 0},
                    {"unlimited_nodes", true},
                    {"active_nodes", db_.count_active_nodes()},
                    {"paired_device", pdev.has_value()},
                    {"webui_bind", config_.webui_bind_host},
                    {"webui_port", config_.webui_port}
                }}
            };
        };
        wcb.get_settings = build_webui_settings;
        wcb.update_settings = [&, build_webui_settings](const nlohmann::json& body) -> std::pair<int, nlohmann::json> {
            if (body.contains("full_access") && body["full_access"].is_boolean()) {
                const bool fa = body["full_access"].get<bool>();
                if (!db_.set_full_access(fa)) {
                    return {500, {{"ok", false}, {"error", "Failed to persist full_access"}}};
                }
                db_.append_audit_log("master_webui", std::string("settings_full_access:") + (fa ? "true" : "false"), "master", "ok");
            }
            if (body.contains("llm_config") && body["llm_config"].is_object()) {
                auto lcfg = ssa::get_llm_generation_config();
                const auto& gc = body["llm_config"];
                if (gc.contains("num_ctx") && gc["num_ctx"].is_number_integer()) {
                    lcfg.num_ctx = std::clamp(gc["num_ctx"].get<int>(), 2048, 131072);
                }
                if (gc.contains("max_tokens") && gc["max_tokens"].is_number_integer()) {
                    lcfg.max_tokens = std::clamp(gc["max_tokens"].get<int>(), 256, 32768);
                }
                if (gc.contains("temperature") && gc["temperature"].is_number()) {
                    lcfg.temperature = std::clamp(gc["temperature"].get<double>(), 0.0, 2.0);
                }
                ssa::set_llm_generation_config(lcfg);
                db_.append_audit_log("master_webui", "settings_llm_config", "master", "ok");
            }
            if (body.contains("ai_endpoints") && body["ai_endpoints"].is_array()) {
                std::vector<std::string> eps;
                for (const auto& item : body["ai_endpoints"]) {
                    if (item.is_string() && !item.get<std::string>().empty()) eps.push_back(item.get<std::string>());
                }
                ssa::set_custom_ai_endpoints(eps);
                db_.append_audit_log("master_webui", "settings_ai_endpoints", "master", "ok");
            }
            return {200, build_webui_settings()};
        };

        wcb.get_password_hash = [&]() -> std::string {
            return db_.get_setting("webui_password_hash").value_or("");
        };
        wcb.set_password_hash = [&](const std::string& hash) -> bool {
            return db_.set_setting("webui_password_hash", hash);
        };
        wcb.on_auth_audit = [&](const std::string& action, const std::string& status) {
            db_.append_audit_log("master_webui", action, "master", status);
        };

        webui_thread = std::thread([wcfg, wcb, &webui_stop]() {
            run_master_webui_server(wcfg, wcb, webui_stop);
        });
    }

    std::atomic<bool> discovery_running{true};
    std::thread discovery_thread;
    if (config_.enable_discovery) {
        discovery_thread = std::thread([&]() {
            run_opt_in_lan_discovery(config_.portal_port, config_.portal_port, discovery_running);
        });
    }

    std::thread node_thread([&]() {
        std::cout << "[MASS Master " MASS_VERSION_TAG "] mTLS Node Coordinator listening on https://"
                  << config_.bind_host << ":" << config_.node_mtls_port << " (TLS 1.3 + mTLS)\n";
        node_svr.listen(config_.bind_host, config_.node_mtls_port);
    });

    std::cout << "[MASS Master " MASS_VERSION_TAG "] Android Portal HTTPS listening on https://"
              << config_.bind_host << ":" << config_.portal_port << " (TLS 1.3 ONLY)\n";
    const bool ok = portal_svr.listen(config_.bind_host, config_.portal_port);

    webui_stop = true;
    discovery_running = false;
    node_svr.stop();
    if (webui_thread.joinable()) webui_thread.join();
    if (node_thread.joinable()) node_thread.join();
    if (discovery_thread.joinable()) discovery_thread.join();
    return ok ? 0 : 1;
}

} // namespace mass::master
