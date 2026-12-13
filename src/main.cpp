#include "vault.h"
#include "crypto.h"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

using json = nlohmann::json;

namespace {

std::string env(const char* name, const char* fallback) {
    const char* value = std::getenv(name);
    return value ? value : fallback;
}

std::mutex app_mutex;
std::string session_token;
std::string csrf_token;
std::string public_host;
std::string public_origin;
vault* store_ptr = nullptr;

bool secure_origin() {
    return public_origin.rfind("https://", 0) == 0;
}

void validate_public_address() {
    if (public_host.empty()) {
        throw std::runtime_error("Не задан APP_PUBLIC_HOST");
    }

    const bool valid_http =
        public_origin == "http://" + public_host;
    const bool valid_https =
        public_origin == "https://" + public_host;

    if (!valid_http && !valid_https) {
        throw std::runtime_error(
            "APP_PUBLIC_ORIGIN должен быть http:// или https:// "
            "с тем же адресом, что и APP_PUBLIC_HOST");
    }

    if (public_host.find('/') != std::string::npos ||
        public_host.find('@') != std::string::npos ||
        public_host.find(' ') != std::string::npos) {
        throw std::runtime_error(
            "APP_PUBLIC_HOST должен содержать только имя хоста "
            "и, при необходимости, порт");
    }
}

void json_reply(httplib::Response& response, int status, const json& body) {
    response.status = status;
    response.set_content(body.dump(), "application/json; charset=utf-8");
    response.set_header("Cache-Control", "no-store");
}

std::string cookie_value(const httplib::Request& request) {
    const std::string all = request.get_header_value("Cookie");
    const std::string key = "lpv_session=";
    std::size_t position = all.find(key);

    if (position == std::string::npos) {
        return {};
    }

    position += key.size();
    const std::size_t end = all.find(';', position);

    return all.substr(
        position,
        end == std::string::npos ? end : end - position);
}

bool same_origin(const httplib::Request& request) {
    return request.get_header_value("Host") == public_host &&
           request.get_header_value("Origin") == public_origin;
}

bool authenticated(const httplib::Request& request, bool check_csrf) {
    if (session_token.empty() ||
        cookie_value(request) != session_token) {
        return false;
    }

    if (check_csrf &&
        request.get_header_value("X-CSRF-Token") != csrf_token) {
        return false;
    }

    return store_ptr && store_ptr->is_unlocked();
}

std::string new_hex_token() {
    std::vector<unsigned char> bytes = crypto::random_bytes(32);
    static const char hex[] = "0123456789abcdef";

    std::string result;
    result.reserve(64);

    for (const unsigned char value : bytes) {
        result.push_back(hex[value >> 4]);
        result.push_back(hex[value & 15]);
    }

    crypto::cleanse(bytes);
    return result;
}

void set_session(httplib::Response& response) {
    session_token = new_hex_token();
    csrf_token = new_hex_token();

    std::string cookie =
        "lpv_session=" + session_token +
        "; HttpOnly; SameSite=Strict; Path=/";

    if (secure_origin()) {
        cookie += "; Secure";
    }

    response.set_header("Set-Cookie", cookie);
}

void clear_session_cookie(httplib::Response& response) {
    std::string cookie =
        "lpv_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";

    if (secure_origin()) {
        cookie += "; Secure";
    }

    response.set_header("Set-Cookie", cookie);
}

json parse_body(const httplib::Request& request) {
    try {
        return json::parse(request.body);
    } catch (...) {
        throw std::runtime_error("Некорректный формат запроса");
    }
}

std::string required_string(
    const json& body,
    const char* key,
    std::size_t maximum_length) {

    if (!body.is_object() ||
        !body.contains(key) ||
        !body[key].is_string()) {
        throw std::runtime_error("Проверьте заполнение полей");
    }

    std::string value = body[key].get<std::string>();

    if (value.size() > maximum_length) {
        throw std::runtime_error("Одно из полей слишком длинное");
    }

    return value;
}

entry read_entry(const json& body) {
    entry value;

    value.entry_name = required_string(body, "entryName", 200);
    value.site = required_string(body, "site", 2000);
    value.login = required_string(body, "login", 1000);
    value.password = required_string(body, "password", 4096);
    value.category = required_string(body, "category", 200);
    value.note = body.contains("note")
        ? required_string(body, "note", 4000)
        : std::string{};

    if (value.entry_name.empty() ||
        value.login.empty() ||
        value.password.empty() ||
        value.category.empty()) {
        throw std::runtime_error(
            "Название, логин, пароль и категория обязательны");
    }

    return value;
}

std::uint64_t parse_entry_id(const std::string& text) {
    std::uint64_t value = 0;
    const char* begin = text.data();
    const char* end = begin + text.size();

    const auto result = std::from_chars(begin, end, value);

    if (result.ec != std::errc{} ||
        result.ptr != end ||
        value == 0) {
        throw std::runtime_error("Некорректный идентификатор записи");
    }

    return value;
}

json entry_json(const entry& value) {
    return {
        {"entryId", value.entry_id},
        {"entryName", value.entry_name},
        {"site", value.site},
        {"login", value.login},
        {"password", value.password},
        {"category", value.category},
        {"note", value.note},
        {"updatedAt", value.updated_at}
    };
}

json entries_json(const std::vector<entry>& entries) {
    json result = json::array();

    for (const entry& value : entries) {
        result.push_back(entry_json(value));
    }

    return result;
}

void fail(
    httplib::Response& response,
    const std::exception& error,
    int status = 400) {

    json_reply(response, status, {{"error", error.what()}});
}

bool require_write_access(
    const httplib::Request& request,
    httplib::Response& response) {

    if (!same_origin(request) ||
        !authenticated(request, true)) {
        fail(
            response,
            std::runtime_error("Сессия завершена или запрос не подтверждён"),
            401);
        return false;
    }

    return true;
}

} // namespace

int main() {
    try {
        public_host = env("APP_PUBLIC_HOST", "127.0.0.1:8080");
        public_origin = env(
            "APP_PUBLIC_ORIGIN",
            "http://127.0.0.1:8080");

        validate_public_address();

        const std::string data_dir = env("APP_DATA_DIR", "./data");
        std::filesystem::create_directories(data_dir);

        const std::string file_path =
            (std::filesystem::path(data_dir) / "vault.lpv").string();

        vault store(file_path);
        store_ptr = &store;

        const std::string bind_address = env("APP_BIND", "127.0.0.1");
        const int port = std::stoi(env("APP_PORT", "8080"));
        const std::string web_dir = env("APP_WEB_DIR", "./web");

        httplib::Server server;
        server.set_payload_max_length(1024U * 1024U);

        server.set_default_headers({
            {"X-Content-Type-Options", "nosniff"},
            {"X-Frame-Options", "DENY"},
            {"Referrer-Policy", "no-referrer"},
            {"Content-Security-Policy",
             "default-src 'self'; script-src 'self'; style-src 'self'; "
             "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
             "base-uri 'none'; frame-ancestors 'none'"}
        });

        server.set_mount_point("/", web_dir);

        server.Get("/api/state", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            const bool unlocked = authenticated(request, false);

            json_reply(response, 200, {
                {"exists", store.exists()},
                {"unlocked", unlocked},
                {"csrfToken", unlocked ? csrf_token : ""}
            });
        });

        server.Post("/api/setup", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!same_origin(request)) {
                fail(
                    response,
                    std::runtime_error("Недопустимый источник запроса"),
                    403);
                return;
            }

            try {
                if (store.exists()) {
                    throw std::runtime_error("Хранилище уже создано");
                }

                const json body = parse_body(request);
                std::string password =
                    required_string(body, "masterPassword", 1024);

                try {
                    store.create(password);
                } catch (...) {
                    if (!password.empty()) {
                        OPENSSL_cleanse(password.data(), password.size());
                    }
                    throw;
                }

                if (!password.empty()) {
                    OPENSSL_cleanse(password.data(), password.size());
                }

                set_session(response);
                json_reply(response, 200, {{"csrfToken", csrf_token}});
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        server.Post("/api/unlock", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!same_origin(request)) {
                fail(
                    response,
                    std::runtime_error("Недопустимый источник запроса"),
                    403);
                return;
            }

            try {
                const json body = parse_body(request);
                std::string password =
                    required_string(body, "masterPassword", 1024);

                try {
                    store.unlock(password);
                } catch (...) {
                    if (!password.empty()) {
                        OPENSSL_cleanse(password.data(), password.size());
                    }
                    throw;
                }

                if (!password.empty()) {
                    OPENSSL_cleanse(password.data(), password.size());
                }

                set_session(response);
                json_reply(response, 200, {{"csrfToken", csrf_token}});
            } catch (const std::exception& error) {
                // Диагностика остаётся только в терминале сервера.
                // Введённый мастер-пароль здесь не записывается.
                std::cerr << "[unlock] " << error.what() << std::endl;

                fail(
                    response,
                    std::runtime_error(
                        "Неверный мастер-пароль или файл повреждён"),
                    401);
            }
        });

        server.Post("/api/lock", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!require_write_access(request, response)) {
                return;
            }

            store.lock();
            session_token.clear();
            csrf_token.clear();
            clear_session_cookie(response);

            json_reply(response, 200, {{"ok", true}});
        });

        server.Get("/api/entries", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!authenticated(request, false)) {
                fail(
                    response,
                    std::runtime_error("Сначала разблокируйте хранилище"),
                    401);
                return;
            }

            json_reply(response, 200, {
                {"entries", entries_json(store.entries())}
            });
        });

        server.Post("/api/entries", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!require_write_access(request, response)) {
                return;
            }

            try {
                store.add(read_entry(parse_body(request)));
                json_reply(response, 201, {{"ok", true}});
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        server.Put(
            R"(/api/entries/([0-9]+))",
            [&](const auto& request, auto& response) {
                std::lock_guard<std::mutex> guard(app_mutex);

                if (!require_write_access(request, response)) {
                    return;
                }

                try {
                    store.update(
                        parse_entry_id(request.matches[1]),
                        read_entry(parse_body(request)));

                    json_reply(response, 200, {{"ok", true}});
                } catch (const std::exception& error) {
                    fail(response, error);
                }
            });

        server.Delete(
            R"(/api/entries/([0-9]+))",
            [&](const auto& request, auto& response) {
                std::lock_guard<std::mutex> guard(app_mutex);

                if (!require_write_access(request, response)) {
                    return;
                }

                try {
                    store.remove(parse_entry_id(request.matches[1]));
                    json_reply(response, 200, {{"ok", true}});
                } catch (const std::exception& error) {
                    fail(response, error);
                }
            });

        server.Post("/api/selected", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!require_write_access(request, response)) {
                return;
            }

            try {
                const json body = parse_body(request);
                const std::string category =
                    required_string(body, "category", 200);
                const std::size_t count =
                    store.create_selected_file(category);

                json_reply(response, 200, {
                    {"ok", true},
                    {"count", count}
                });
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        server.Get("/api/selected", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!authenticated(request, false)) {
                fail(
                    response,
                    std::runtime_error("Сначала разблокируйте хранилище"),
                    401);
                return;
            }

            try {
                json_reply(response, 200, {
                    {"entries", entries_json(store.selected_entries())}
                });
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        server.Post("/api/export", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!require_write_access(request, response)) {
                return;
            }

            try {
                const json body = parse_body(request);

                if (!body.value("confirmPlaintext", false)) {
                    throw std::runtime_error(
                        "Для экспорта требуется явное подтверждение");
                }

                response.set_content(
                    store.export_json(),
                    "application/json; charset=utf-8");
                response.set_header(
                    "Content-Disposition",
                    "attachment; filename=local-vault-export.json");
                response.set_header("Cache-Control", "no-store");
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        server.Post("/api/generate", [&](const auto& request, auto& response) {
            std::lock_guard<std::mutex> guard(app_mutex);

            if (!require_write_access(request, response)) {
                return;
            }

            try {
                const json body = parse_body(request);
                const int length = body.value("length", 20);

                if (length < 12 || length > 64) {
                    throw std::runtime_error(
                        "Длина должна быть от 12 до 64 символов");
                }

                const bool lower = body.value("lower", true);
                const bool upper = body.value("upper", true);
                const bool numbers = body.value("numbers", true);
                const bool symbols = body.value("symbols", true);

                const std::string sets[] = {
                    "abcdefghijkmnopqrstuvwxyz",
                    "ABCDEFGHJKLMNPQRSTUVWXYZ",
                    "23456789",
                    "!@#$%^&*()-_=+[]{}"
                };

                const bool selected[] = {
                    lower, upper, numbers, symbols
                };

                std::string alphabet;
                std::vector<unsigned char> output;

                for (int i = 0; i < 4; ++i) {
                    if (selected[i]) {
                        alphabet += sets[i];
                    }
                }

                if (alphabet.empty()) {
                    throw std::runtime_error(
                        "Выберите хотя бы один набор символов");
                }

                auto sample = [&](const std::string& chars) {
                    const unsigned int size =
                        static_cast<unsigned int>(chars.size());
                    const unsigned int limit = 256U - (256U % size);

                    for (;;) {
                        std::vector<unsigned char> random_byte =
                            crypto::random_bytes(1);
                        const unsigned int value = random_byte[0];
                        crypto::cleanse(random_byte);

                        if (value < limit) {
                            return static_cast<unsigned char>(
                                chars[value % size]);
                        }
                    }
                };

                for (int i = 0; i < 4; ++i) {
                    if (selected[i]) {
                        output.push_back(sample(sets[i]));
                    }
                }

                while (output.size() < static_cast<std::size_t>(length)) {
                    output.push_back(sample(alphabet));
                }

                for (std::size_t i = output.size(); i > 1; --i) {
                    const std::size_t bound = i;
                    const std::size_t limit = 256U - (256U % bound);
                    std::size_t selected_index = 0;

                    for (;;) {
                        std::vector<unsigned char> random_byte =
                            crypto::random_bytes(1);
                        const unsigned int value = random_byte[0];
                        crypto::cleanse(random_byte);

                        if (value < limit) {
                            selected_index = value % bound;
                            break;
                        }
                    }

                    std::swap(output[i - 1], output[selected_index]);
                }

                std::string password(output.begin(), output.end());
                crypto::cleanse(output);

                json result{{"password", password}};

                if (!password.empty()) {
                    OPENSSL_cleanse(password.data(), password.size());
                }

                json_reply(response, 200, result);
            } catch (const std::exception& error) {
                fail(response, error);
            }
        });

        std::cout << "Локальное хранилище слушает "
                  << bind_address << ":" << port << std::endl;
        std::cout << "Разрешённый адрес: "
                  << public_origin << std::endl;

        if (!server.listen(bind_address.c_str(), port)) {
            std::cerr << "Не удалось запустить HTTP-сервер" << std::endl;
            return 1;
        }
    } catch (const std::exception& error) {
        std::cerr << "Ошибка запуска: " << error.what() << std::endl;
        return 1;
    }

    return 0;
}