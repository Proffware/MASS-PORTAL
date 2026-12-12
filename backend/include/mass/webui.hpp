#pragma once

#include <atomic>
#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

namespace httplib {
struct Request;
struct Response;
}

namespace mass::master {

struct WebUiConfig {
    std::string bind_host = "127.0.0.1";
    int port = 6280;
    std::string access_token;
    std::string webui_dir = "webui";
    std::string tls_cert_path;
    std::string tls_key_path;
};

struct WebUiCallbacks {
    std::function<nlohmann::json()> list_nodes;
    std::function<std::pair<int, nlohmann::json>(const std::string&)> delete_node;
    std::function<std::pair<int, nlohmann::json>(int)> create_node_join_token;
    std::function<nlohmann::json()> list_mesh_models;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> run_mesh_query;
    std::function<nlohmann::json(const std::string&)> get_session_memory;
    std::function<std::pair<int, nlohmann::json>(const std::string&, const std::string&)> save_session_memory;
    std::function<std::pair<int, nlohmann::json>(const std::string&)> delete_session_memory;
    std::function<nlohmann::json()> list_approvals;
    std::function<std::pair<int, nlohmann::json>(const std::string&, bool)> decide_approval;
    std::function<std::pair<int, nlohmann::json>(const std::string&, const std::string&, const nlohmann::json&)>
        direct_node_action;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> console_exec;
    std::function<std::pair<int, nlohmann::json>(const std::string&)> get_node_monitors;
    std::function<std::pair<int, nlohmann::json>(const std::string&, int, int)> get_node_screenshot;
    std::function<void(const httplib::Request&, httplib::Response&)> stream_node_desktop;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> send_desktop_input;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> list_files;
    std::function<void(const httplib::Request&, httplib::Response&)> download_file;
    std::function<void(const httplib::Request&, httplib::Response&)> upload_file_chunk;
    std::function<nlohmann::json()> list_file_transfers;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> start_file_transfer;
    std::function<nlohmann::json(int)> get_audit_log;
    std::function<nlohmann::json()> get_ai_endpoints;
    std::function<std::pair<int, nlohmann::json>(const std::vector<std::string>&)> set_ai_endpoints;
    std::function<nlohmann::json()> get_settings;
    std::function<std::pair<int, nlohmann::json>(const nlohmann::json&)> update_settings;
    std::function<nlohmann::json()> get_mesh_status;
    std::function<std::string()> get_password_hash;
    std::function<bool(const std::string&)> set_password_hash;
    std::function<void(const std::string&, const std::string&)> on_auth_audit;
};

// Runs the security-hardened Master WebUI server until `stop_flag` becomes true.
// Binds to localhost HTTP by default; automatically upgrades to TLS 1.3 if bound off-localhost.
void run_master_webui_server(
    const WebUiConfig& cfg,
    const WebUiCallbacks& callbacks,
    std::atomic<bool>& stop_flag);

} // namespace mass::master
