#include "mass/webui.hpp"
#include "mass/crypto.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <iostream>
#include <memory>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <optional>
#include <sstream>
#include <thread>
#include <unordered_map>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace mass::master {
namespace {

std::string random_hex(std::size_t num_bytes) {
    std::vector<uint8_t> buf(num_bytes, 0);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2);
    for (uint8_t b : buf) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

std::string random_setup_code(std::size_t len = 6) {
    static constexpr char kAlpha[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    std::vector<uint8_t> buf(len, 0);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) return {};
    std::string out;
    out.reserve(len);
    for (uint8_t b : buf) out.push_back(kAlpha[b % (sizeof(kAlpha) - 1)]);
    return out;
}

std::string bytes_to_hex(const uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0xF]);
        out.push_back(kHex[data[i] & 0xF]);
    }
    return out;
}

bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string hash_webui_password(const std::string& password) {
    uint8_t salt[16]{};
    uint8_t dk[32]{};
    if (RAND_bytes(salt, sizeof(salt)) != 1) return {};
    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            salt, sizeof(salt), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        return {};
    }
    return "pbkdf2_sha256$" + bytes_to_hex(salt, sizeof(salt)) + "$" + bytes_to_hex(dk, sizeof(dk));
}

bool verify_webui_password(const std::string& password, const std::string& stored) {
    if (stored.rfind("pbkdf2_sha256$", 0) != 0) return false;
    const std::size_t sep = stored.find('$', 14);
    if (sep == std::string::npos) return false;
    const std::string salt_hex = stored.substr(14, sep - 14);
    const std::string expected_hex = stored.substr(sep + 1);
    std::vector<uint8_t> salt;
    if (!hex_to_bytes(salt_hex, salt) || salt.size() < 8 || expected_hex.size() != 64) return false;
    uint8_t dk[32]{};
    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            salt.data(), static_cast<int>(salt.size()), 210000, EVP_sha256(), sizeof(dk), dk) != 1) {
        return false;
    }
    return crypto::constant_time_equals(bytes_to_hex(dk, sizeof(dk)), expected_hex);
}

bool is_loopback_host(const std::string& host) {
    return host == "127.0.0.1" || host == "::1" || host == "localhost" || host == "::ffff:127.0.0.1";
}

std::string extract_cookie(const httplib::Request& req, const std::string& name) {
    const std::string cookie_hdr = req.get_header_value("Cookie");
    if (cookie_hdr.empty()) return {};
    std::size_t pos = 0;
    while (pos < cookie_hdr.size()) {
        while (pos < cookie_hdr.size() && (cookie_hdr[pos] == ' ' || cookie_hdr[pos] == ';')) ++pos;
        const std::size_t eq = cookie_hdr.find('=', pos);
        if (eq == std::string::npos) break;
        const std::string key = cookie_hdr.substr(pos, eq - pos);
        const std::size_t semi = cookie_hdr.find(';', eq + 1);
        const std::string val = (semi == std::string::npos)
            ? cookie_hdr.substr(eq + 1)
            : cookie_hdr.substr(eq + 1, semi - (eq + 1));
        if (key == name) return val;
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return {};
}

std::string load_webui_index_html(const std::string& configured_dir) {
    const std::vector<std::filesystem::path> candidates = {
        std::filesystem::path(configured_dir) / "index.html",
        std::filesystem::path("webui") / "index.html",
        std::filesystem::path("../webui") / "index.html",
        std::filesystem::path("../../webui") / "index.html"
    };
    for (const auto& p : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) {
            std::ifstream ifs(p, std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                return ss.str();
            }
        }
    }
    return R"(<!DOCTYPE html><html><body style="background:#0e1013;color:#e4e7ec;font-family:sans-serif;padding:32px">
<h2>MASS Portal Master Control Panel</h2><p>webui/index.html not found. Specify the folder via --webui-dir.</p></body></html>)";
}

std::optional<std::string> load_webui_vendor_asset(const std::string& configured_dir, const std::string& filename) {
    if (filename.empty() || filename.size() > 96) return std::nullopt;
    for (unsigned char ch : filename) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                        (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (!ok) return std::nullopt;
    }
    if (filename.find("..") != std::string::npos) return std::nullopt;
    const std::vector<std::filesystem::path> candidates = {
        std::filesystem::path(configured_dir) / "vendor" / filename,
        std::filesystem::path("webui") / "vendor" / filename,
        std::filesystem::path("../webui") / "vendor" / filename,
        std::filesystem::path("../../webui") / "vendor" / filename
    };
    for (const auto& p : candidates) {
        std::error_code ec;
        if (std::filesystem::is_regular_file(p, ec)) {
            std::ifstream ifs(p, std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream ss;
                ss << ifs.rdbuf();
                return ss.str();
            }
        }
    }
    return std::nullopt;
}

void apply_security_headers(httplib::Response& res, bool is_html = false) {
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("Cache-Control", "no-store, max-age=0");
    if (is_html) {
        res.set_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'");
    }
}

void send_webui_json(httplib::Response& res, int status, const nlohmann::json& j) {
    apply_security_headers(res, false);
    res.status = status;
    res.set_content(
        j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
        "application/json; charset=utf-8");
}

bool verify_same_origin_post(const httplib::Request& req, httplib::Response& res) {
    const std::string sfs = req.get_header_value("Sec-Fetch-Site");
    if (!sfs.empty() && sfs != "same-origin" && sfs != "none") {
        send_webui_json(res, 403, {{"ok", false}, {"error", "Cross-site request blocked"}});
        return false;
    }
    const std::string origin = req.get_header_value("Origin");
    const std::string host = req.get_header_value("Host");
    if (!origin.empty() && !host.empty()) {
        const std::string expected_http = "http://" + host;
        const std::string expected_https = "https://" + host;
        if (origin != expected_http && origin != expected_https) {
            send_webui_json(res, 403, {{"ok", false}, {"error", "Origin mismatch"}});
            return false;
        }
    }
    return true;
}

void write_token_file_safe(const std::string& token) {
    const std::string path = "webui_token.txt";
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return;
    ofs << token << "\n";
    ofs.close();
#ifndef _WIN32
    chmod(path.c_str(), 0600);
#endif
}

struct SessionRecord {
    std::string csrf_token;
    std::chrono::steady_clock::time_point expires_at;
};

struct WebUiRuntimeState {
    std::string access_token;
    std::string setup_code;
    bool use_tls = false;
    std::mutex mu;
    std::unordered_map<std::string, SessionRecord> sessions;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> login_fails;

    bool check_login_rate_limit(const std::string& ip) {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        auto& q = login_fails[ip];
        while (!q.empty() && now - q.front() > std::chrono::seconds(60)) {
            q.pop_front();
        }
        return q.size() < 5;
    }

    void record_login_failure(const std::string& ip) {
        std::lock_guard<std::mutex> lk(mu);
        login_fails[ip].push_back(std::chrono::steady_clock::now());
    }

    std::pair<std::string, std::string> create_session() {
        std::lock_guard<std::mutex> lk(mu);
        const auto now = std::chrono::steady_clock::now();
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->second.expires_at < now) it = sessions.erase(it);
            else ++it;
        }
        const std::string sid = random_hex(32);
        const std::string csrf = random_hex(24);
        sessions[sid] = SessionRecord{csrf, now + std::chrono::hours(12)};
        return {sid, csrf};
    }

    std::optional<std::string> validate_session(const std::string& sid) {
        if (sid.empty()) return std::nullopt;
        std::lock_guard<std::mutex> lk(mu);
        const auto it = sessions.find(sid);
        if (it == sessions.end()) return std::nullopt;
        if (it->second.expires_at < std::chrono::steady_clock::now()) {
            sessions.erase(it);
            return std::nullopt;
        }
        return it->second.csrf_token;
    }

    void revoke_session(const std::string& sid) {
        if (sid.empty()) return;
        std::lock_guard<std::mutex> lk(mu);
        sessions.erase(sid);
    }
};

bool require_webui_auth(
    WebUiRuntimeState& state,
    const httplib::Request& req,
    httplib::Response& res,
    bool require_csrf) {
    const std::string sid = extract_cookie(req, "mass_webui_sid");
    const auto csrf = state.validate_session(sid);
    if (!csrf) {
        send_webui_json(res, 401, {{"ok", false}, {"error", "Authentication required"}});
        return false;
    }
    if (require_csrf) {
        if (!verify_same_origin_post(req, res)) return false;
        const std::string got_csrf = req.get_header_value("X-MASS-CSRF");
        if (got_csrf.empty() || !crypto::constant_time_equals(got_csrf, *csrf)) {
            send_webui_json(res, 403, {{"ok", false}, {"error", "Invalid or missing CSRF token"}});
            return false;
        }
    }
    return true;
}

template <typename ServerT>
void mount_webui_routes(
    ServerT& svr,
    const WebUiConfig& cfg,
    const WebUiCallbacks& cb,
    WebUiRuntimeState& state) {

    const std::string webui_dir = cfg.webui_dir;
    const WebUiCallbacks* cbp = &cb;
    WebUiRuntimeState* st = &state;

    svr.Get("/", [webui_dir](const httplib::Request&, httplib::Response& res) {
        apply_security_headers(res, true);
        res.status = 200;
        res.set_content(load_webui_index_html(webui_dir), "text/html; charset=utf-8");
    });

    svr.Get(R"(/vendor/([A-Za-z0-9._-]+))", [webui_dir](const httplib::Request& req, httplib::Response& res) {
        const std::string fname = req.matches.size() > 1 ? req.matches[1].str() : "";
        auto asset = load_webui_vendor_asset(webui_dir, fname);
        if (!asset) {
            apply_security_headers(res, false);
            res.status = 404;
            res.set_content("Not found", "text/plain; charset=utf-8");
            return;
        }
        apply_security_headers(res, false);
        res.set_header("Cache-Control", "public, max-age=86400");
        std::string mime = "application/octet-stream";
        if (fname.size() >= 3 && fname.substr(fname.size() - 3) == ".js") {
            mime = "application/javascript; charset=utf-8";
        } else if (fname.size() >= 4 && fname.substr(fname.size() - 4) == ".css") {
            mime = "text/css; charset=utf-8";
        }
        res.status = 200;
        res.set_content(std::move(*asset), mime);
    });

    svr.Get("/api/auth/status", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        const std::string sid = extract_cookie(req, "mass_webui_sid");
        const auto csrf = st->validate_session(sid);
        const bool pwd_set = cbp->get_password_hash && !cbp->get_password_hash().empty();
        const bool is_local = is_loopback_host(req.remote_addr);
        nlohmann::json out = {
            {"authenticated", csrf.has_value()},
            {"password_configured", pwd_set},
            {"is_local_client", is_local}
        };
        if (csrf) out["csrf_token"] = *csrf;
        send_webui_json(res, 200, out);
    });

    svr.Post("/api/auth/setup", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit(ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many attempts. Wait 60 seconds."}});
            return;
        }
        if (!cbp->get_password_hash || !cbp->set_password_hash) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Password storage unavailable"}});
            return;
        }
        if (!cbp->get_password_hash().empty()) {
            send_webui_json(res, 409, {{"ok", false}, {"error", "Master password is already configured. Sign in instead."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("password") || !body["password"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "password is required"}});
            return;
        }
        const std::string pw = body["password"].get<std::string>();
        if (pw.size() < 8 || pw.size() > 128) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Password must be between 8 and 128 characters."}});
            return;
        }
        const bool is_local = is_loopback_host(ip);
        if (!is_local) {
            std::string code = body.value("setup_code", "");
            for (char& c : code) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            if (code.empty() || !crypto::constant_time_equals(code, st->setup_code)) {
                st->record_login_failure(ip);
                send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid 6-character Setup Code from Master terminal."}});
                return;
            }
        }
        const std::string hashed = hash_webui_password(pw);
        if (hashed.empty() || !cbp->set_password_hash(hashed)) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to save Master password"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_password_setup", "ok");
        const auto [sid, csrf] = st->create_session();
        std::string cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {{"ok", true}, {"csrf_token", csrf}, {"password_configured", true}});
    });

    svr.Post("/api/auth/login", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string ip = req.remote_addr.empty() ? "unknown" : req.remote_addr;
        if (!st->check_login_rate_limit(ip)) {
            send_webui_json(res, 429, {{"ok", false}, {"error", "Too many failed attempts. Wait 60 seconds."}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        std::string supplied;
        if (body.contains("password") && body["password"].is_string()) {
            supplied = body["password"].get<std::string>();
        } else if (body.contains("token") && body["token"].is_string()) {
            supplied = body["token"].get<std::string>();
        }
        if (supplied.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Password or access token is required"}});
            return;
        }
        bool authed = crypto::constant_time_equals(supplied, st->access_token);
        if (!authed && cbp->get_password_hash) {
            const std::string stored = cbp->get_password_hash();
            if (!stored.empty() && verify_webui_password(supplied, stored)) {
                authed = true;
            }
        }
        if (!authed) {
            st->record_login_failure(ip);
            if (cbp->on_auth_audit) cbp->on_auth_audit("webui_login", "rejected");
            send_webui_json(res, 401, {{"ok", false}, {"error", "Invalid Master password or access token"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_login", "ok");
        const auto [sid, csrf] = st->create_session();
        std::string cookie = "mass_webui_sid=" + sid + "; HttpOnly; SameSite=Strict; Path=/";
        if (st->use_tls) cookie += "; Secure";
        res.set_header("Set-Cookie", cookie);
        send_webui_json(res, 200, {{"ok", true}, {"csrf_token", csrf}});
    });

    svr.Post("/api/auth/change-password", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        if (!cbp->get_password_hash || !cbp->set_password_hash) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Password storage unavailable"}});
            return;
        }
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("new_password") || !body["new_password"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "new_password is required"}});
            return;
        }
        const std::string current = body.value("current_password", "");
        const std::string next_pw = body["new_password"].get<std::string>();
        if (next_pw.size() < 8 || next_pw.size() > 128) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "New password must be 8 to 128 characters"}});
            return;
        }
        const std::string stored = cbp->get_password_hash();
        if (!stored.empty()) {
            const bool ok_cur = (!current.empty()) &&
                (verify_webui_password(current, stored) || crypto::constant_time_equals(current, st->access_token));
            if (!ok_cur) {
                send_webui_json(res, 401, {{"ok", false}, {"error", "Current password or recovery token is incorrect"}});
                return;
            }
        }
        const std::string hashed = hash_webui_password(next_pw);
        if (hashed.empty() || !cbp->set_password_hash(hashed)) {
            send_webui_json(res, 500, {{"ok", false}, {"error", "Failed to update password"}});
            return;
        }
        if (cbp->on_auth_audit) cbp->on_auth_audit("webui_password_change", "ok");
        send_webui_json(res, 200, {{"ok", true}, {"password_configured", true}});
    });

    svr.Post("/api/auth/logout", [st](const httplib::Request& req, httplib::Response& res) {
        if (!verify_same_origin_post(req, res)) return;
        const std::string sid = extract_cookie(req, "mass_webui_sid");
        st->revoke_session(sid);
        res.set_header("Set-Cookie", "mass_webui_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
        send_webui_json(res, 200, {{"ok", true}});
    });

    svr.Get("/api/mesh/status", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->get_mesh_status ? cbp->get_mesh_status() : nlohmann::json{{"ok", true}});
    });

    svr.Get("/api/nodes", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->list_nodes ? cbp->list_nodes() : nlohmann::json{{"nodes", nlohmann::json::array()}});
    });

    svr.Post("/api/nodes/delete", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string node_id = body.is_object() ? body.value("node_id", "") : "";
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id is required"}});
            return;
        }
        if (!cbp->delete_node) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node deletion unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->delete_node(node_id);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/nodes/join-token", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        if (!cbp->create_node_join_token) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node join-token enrollment unavailable"}});
            return;
        }
        int ttl = 600;
        if (!req.body.empty()) {
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_object() && body.contains("ttl_seconds") && body["ttl_seconds"].is_number_integer()) {
                ttl = std::clamp(body["ttl_seconds"].get<int>(), 60, 3600);
            }
        }
        const auto [status, payload] = cbp->create_node_join_token(ttl);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/mesh/models", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->list_mesh_models ? cbp->list_mesh_models() : nlohmann::json{{"models", nlohmann::json::array()}});
    });

    svr.Post("/api/mesh/query", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->run_mesh_query) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Mesh orchestrator unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->run_mesh_query(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/mesh/memory", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        const std::string sid = req.has_param("session_id") ? req.get_param_value("session_id") : "";
        if (!cbp->get_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        send_webui_json(res, 200, cbp->get_session_memory(sid));
    });

    svr.Post("/api/mesh/memory", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("session_id") || !body["session_id"].is_string() ||
            !body.contains("content") || !body["content"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "session_id and content are required"}});
            return;
        }
        if (!cbp->save_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->save_session_memory(
            body["session_id"].get<std::string>(), body["content"].get<std::string>());
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/mesh/memory/clear", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        const std::string sid = (body.is_object() && body.contains("session_id") && body["session_id"].is_string())
            ? body["session_id"].get<std::string>() : "";
        if (!cbp->delete_session_memory) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Session memory unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->delete_session_memory(sid);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/approvals", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->list_approvals ? cbp->list_approvals() : nlohmann::json{{"pending_actions", nlohmann::json::array()}});
    });

    svr.Post("/api/approvals/decide", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("action_id") || !body["action_id"].is_string()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "action_id is required"}});
            return;
        }
        const std::string action_id = body["action_id"].get<std::string>();
        const bool approve = body.value("approve", false);
        const auto [status, payload] = cbp->decide_approval(action_id, approve);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/node/action", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        const std::string node_id = body.value("node_id", "");
        const std::string action = body.value("action", "");
        const nlohmann::json params =
            (body.contains("params") && body["params"].is_object()) ? body["params"] : nlohmann::json::object();
        if (node_id.empty() || action.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id and action are required"}});
            return;
        }
        const auto [status, payload] = cbp->direct_node_action(node_id, action, params);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/console/exec", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->console_exec) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Console exec unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->console_exec(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/desktop/monitors", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        const std::string node_id = req.get_param_value("node_id");
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id query param is required"}});
            return;
        }
        if (!cbp->get_node_monitors) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Monitors endpoint unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->get_node_monitors(node_id);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/node/screenshot", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        const std::string node_id = req.get_param_value("node_id");
        if (node_id.empty()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "node_id query param is required"}});
            return;
        }
        int quality = 75;
        int monitor = 0;
        if (req.has_param("quality")) {
            try { quality = std::clamp(std::stoi(req.get_param_value("quality")), 20, 98); } catch (...) {}
        }
        if (req.has_param("monitor")) {
            try { monitor = std::max(0, std::stoi(req.get_param_value("monitor"))); } catch (...) {}
        }
        const auto [status, payload] = cbp->get_node_screenshot(node_id, quality, monitor);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/desktop/stream", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        if (!cbp->stream_node_desktop) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Desktop stream unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->stream_node_desktop(req, res);
    });

    svr.Post("/api/desktop/input", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->send_desktop_input) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Desktop input unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->send_desktop_input(body);
        send_webui_json(res, status, payload);
    });

    svr.Post("/api/files/list", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->list_files) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File listing unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->list_files(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/files/download", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        if (!cbp->download_file) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File download unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->download_file(req, res);
    });

    svr.Post("/api/files/upload_chunk", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        if (!cbp->upload_file_chunk) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "File upload unavailable"}});
            return;
        }
        apply_security_headers(res, false);
        cbp->upload_file_chunk(req, res);
    });

    svr.Get("/api/files/transfers", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(
            res,
            200,
            cbp->list_file_transfers ? cbp->list_file_transfers() : nlohmann::json{{"transfers", nlohmann::json::array()}});
    });

    svr.Post("/api/files/transfer", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->start_file_transfer) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Node file transfer unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->start_file_transfer(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/audit", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        int limit = 80;
        if (req.has_param("limit")) {
            try { limit = std::clamp(std::stoi(req.get_param_value("limit")), 1, 200); } catch (...) {}
        }
        send_webui_json(res, 200, cbp->get_audit_log ? cbp->get_audit_log(limit) : nlohmann::json{{"entries", nlohmann::json::array()}});
    });

    svr.Get("/api/settings", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->get_settings ? cbp->get_settings() : nlohmann::json{{"ok", true}});
    });

    svr.Post("/api/settings", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "Invalid JSON"}});
            return;
        }
        if (!cbp->update_settings) {
            send_webui_json(res, 503, {{"ok", false}, {"error", "Settings update unavailable"}});
            return;
        }
        const auto [status, payload] = cbp->update_settings(body);
        send_webui_json(res, status, payload);
    });

    svr.Get("/api/settings/ai-endpoints", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, false)) return;
        send_webui_json(res, 200, cbp->get_ai_endpoints ? cbp->get_ai_endpoints() : nlohmann::json{{"endpoints", nlohmann::json::array()}});
    });

    svr.Post("/api/settings/ai-endpoints", [st, cbp](const httplib::Request& req, httplib::Response& res) {
        if (!require_webui_auth(*st, req, res, true)) return;
        const auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("endpoints") || !body["endpoints"].is_array()) {
            send_webui_json(res, 400, {{"ok", false}, {"error", "endpoints array is required"}});
            return;
        }
        std::vector<std::string> eps;
        for (const auto& item : body["endpoints"]) {
            if (item.is_string() && !item.get<std::string>().empty()) {
                eps.push_back(item.get<std::string>());
            }
        }
        const auto [status, payload] = cbp->set_ai_endpoints(eps);
        send_webui_json(res, status, payload);
    });
}

} // namespace

void run_master_webui_server(
    const WebUiConfig& cfg,
    const WebUiCallbacks& callbacks,
    std::atomic<bool>& stop_flag) {

    WebUiRuntimeState state;
    state.access_token = cfg.access_token.empty() ? random_hex(32) : cfg.access_token;
    state.setup_code = random_setup_code(6);
    if (state.access_token.empty()) {
        std::cerr << "[MASS WebUI] Failed to generate CSPRNG access token; WebUI disabled.\n";
        return;
    }
    if (cfg.access_token.empty()) {
        write_token_file_safe(state.access_token);
    }

    const bool loopback = is_loopback_host(cfg.bind_host);
    state.use_tls = !loopback;
    const bool pwd_configured = callbacks.get_password_hash && !callbacks.get_password_hash().empty();

    auto print_banner = [&](const std::string& scheme) {
        std::cout << "\n==================================================================\n"
                  << "  MASS Portal Master Control Panel\n"
                  << "  URL         : " << scheme << "://" << cfg.bind_host << ":" << cfg.port << "\n";
        if (pwd_configured) {
            std::cout << "  Auth Mode   : Master Password (set) | Fallback: webui_token.txt\n"
                      << "  Reset Hint  : Start master with --reset-webui-password\n";
        } else {
            std::cout << "  Auth Mode   : First-Time Password Setup (open URL in browser)\n"
                      << "  Setup Code  : " << state.setup_code << " (required only for remote setup)\n"
                      << "  Fallback    : API/Recovery token saved to webui_token.txt\n";
        }
        std::cout << "==================================================================\n";
    };

    if (state.use_tls) {
        httplib::SSLServer ssl_svr(cfg.tls_cert_path.c_str(), cfg.tls_key_path.c_str());
        if (!ssl_svr.is_valid()) {
            std::cerr << "[MASS WebUI] Refusing non-localhost plaintext bind; TLS init failed.\n";
            return;
        }
        if (SSL_CTX* ctx = ssl_svr.ssl_context()) {
            SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        }
        ssl_svr.new_task_queue = [] { return new httplib::ThreadPool(24); };
        ssl_svr.set_payload_max_length(16 * 1024 * 1024);
        ssl_svr.set_read_timeout(900, 0);
        ssl_svr.set_write_timeout(900, 0);
        mount_webui_routes(ssl_svr, cfg, callbacks, state);

        std::thread stopper([&]() {
            while (!stop_flag.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
            ssl_svr.stop();
        });
        print_banner("https");
        ssl_svr.listen(cfg.bind_host, cfg.port);
        if (stopper.joinable()) stopper.join();
    } else {
        httplib::Server svr;
        svr.new_task_queue = [] { return new httplib::ThreadPool(24); };
        svr.set_payload_max_length(16 * 1024 * 1024);
        svr.set_read_timeout(900, 0);
        svr.set_write_timeout(900, 0);
        mount_webui_routes(svr, cfg, callbacks, state);

        std::thread stopper([&]() {
            while (!stop_flag.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
            svr.stop();
        });
        print_banner("http");
        svr.listen(cfg.bind_host, cfg.port);
        if (stopper.joinable()) stopper.join();
    }
}

} // namespace mass::master
