#include "vault.h"
#include "crypto.h"

#include <nlohmann/json.hpp>
#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <utility>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

using json = nlohmann::json;

namespace {

constexpr std::size_t header_size = 36;
constexpr std::size_t tag_size = 16;
constexpr std::size_t max_file_size = 20U * 1024U * 1024U;

void cleanse_string(std::string& value) noexcept {
    if (!value.empty()) {
        OPENSSL_cleanse(value.data(), value.size());
    }
    value.clear();
}

void append_u32(std::vector<unsigned char>& out, std::uint32_t value) {
    out.push_back(static_cast<unsigned char>((value >> 24) & 255U));
    out.push_back(static_cast<unsigned char>((value >> 16) & 255U));
    out.push_back(static_cast<unsigned char>((value >> 8) & 255U));
    out.push_back(static_cast<unsigned char>(value & 255U));
}

std::uint32_t read_u32(const unsigned char* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::vector<unsigned char> read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Не удалось открыть файл хранилища");
    }

    input.seekg(0, std::ios::end);
    const std::streamoff length = input.tellg();
    if (length < static_cast<std::streamoff>(header_size + tag_size) ||
        length > static_cast<std::streamoff>(max_file_size)) {
        throw std::runtime_error("Файл хранилища повреждён или имеет неверный размер");
    }

    input.seekg(0, std::ios::beg);
    std::vector<unsigned char> data(static_cast<std::size_t>(length));
    input.read(reinterpret_cast<char*>(data.data()), length);
    if (!input) {
        throw std::runtime_error("Не удалось прочитать файл хранилища");
    }
    return data;
}

json entries_json(const std::vector<entry>& values, std::uint64_t next_id) {
    json result = json::array();
    for (const entry& value : values) {
        result.push_back({
            {"entry_id", value.entry_id},
            {"entry_name", value.entry_name},
            {"site", value.site},
            {"login", value.login},
            {"password", value.password},
            {"category", value.category},
            {"note", value.note},
            {"updated_at", value.updated_at}
        });
    }
    return json{{"format", 2}, {"next_id", next_id}, {"entries", result}};
}

std::vector<entry> parse_entries(const std::string& text,
                                std::uint64_t& next_id) {
    const json root = json::parse(text);
    if (!root.is_object() || !root.contains("format") ||
        !root.contains("entries") || !root["entries"].is_array()) {
        throw std::runtime_error("Повреждённые данные хранилища");
    }

    const int format = root["format"].get<int>();
    if (format != 1 && format != 2) {
        throw std::runtime_error("Версия данных хранилища не поддерживается");
    }

    std::vector<entry> values;
    std::uint64_t largest_id = 0;

    for (const json& item : root["entries"]) {
        if (!item.is_object()) {
            throw std::runtime_error("Повреждённые данные хранилища");
        }

        entry value;
        if (format == 1) {
            // В старом прототипе использовался строковый случайный ID.
            // При чтении старых данных назначаются новые внутренние номера.
            if (largest_id == std::numeric_limits<std::uint64_t>::max()) {
                throw std::runtime_error("Недопустимый идентификатор записи");
            }
            value.entry_id = ++largest_id;
        } else {
            value.entry_id = item.at("entry_id").get<std::uint64_t>();
            if (value.entry_id == 0) {
                throw std::runtime_error("Недопустимый идентификатор записи");
            }
            largest_id = std::max(largest_id, value.entry_id);
        }

        value.entry_name = item.at("entry_name").get<std::string>();
        value.site = item.value("site", std::string{});
        value.login = item.at("login").get<std::string>();
        value.password = item.at("password").get<std::string>();
        value.category = item.value("category", std::string("Без категории"));
        value.note = item.value("note", std::string{});
        value.updated_at = item.value("updated_at", std::string{});
        values.push_back(std::move(value));

        if (values.size() > 10000) {
            throw std::runtime_error("В хранилище слишком много записей");
        }
    }

    if (largest_id == std::numeric_limits<std::uint64_t>::max()) {
        throw std::runtime_error("Исчерпан диапазон идентификаторов записей");
    }
    const std::uint64_t minimum_next_id = largest_id + 1;
    next_id = minimum_next_id;

    if (format == 2 && root.contains("next_id")) {
        const std::uint64_t stored_next_id = root["next_id"].get<std::uint64_t>();
        if (stored_next_id >= minimum_next_id && stored_next_id != 0) {
            next_id = stored_next_id;
        }
    }
    return values;
}

void write_all(int fd, const unsigned char* data, std::size_t size) {
    std::size_t written = 0;
    while (written < size) {
        const ssize_t count = ::write(fd, data + written, size - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            throw std::runtime_error("Ошибка записи файла");
        }
        written += static_cast<std::size_t>(count);
    }
}

void atomic_write(const std::string& path,
                  const std::vector<unsigned char>& data) {
    const std::string temporary_path = path + ".tmp";
    const int fd = ::open(temporary_path.c_str(),
                          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                          0600);
    if (fd < 0) {
        throw std::runtime_error(
            "Не удалось создать временный файл; проверьте права и наличие .tmp");
    }

    bool closed = false;
    try {
        write_all(fd, data.data(), data.size());
        if (::fsync(fd) != 0) {
            throw std::runtime_error("Не удалось синхронизировать файл");
        }
        if (::close(fd) != 0) {
            throw std::runtime_error("Не удалось закрыть временный файл");
        }
        closed = true;

        if (::rename(temporary_path.c_str(), path.c_str()) != 0) {
            throw std::runtime_error("Не удалось заменить файл хранилища");
        }

        std::filesystem::path parent = std::filesystem::path(path).parent_path();
        if (parent.empty()) {
            parent = ".";
        }
        const int directory_fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directory_fd >= 0) {
            const int sync_result = ::fsync(directory_fd);
            ::close(directory_fd);
            if (sync_result != 0) {
                throw std::runtime_error("Не удалось синхронизировать каталог");
            }
        }
    } catch (...) {
        if (!closed) {
            ::close(fd);
        }
        ::unlink(temporary_path.c_str());
        throw;
    }
}

std::string make_timestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm value{};
    gmtime_r(&now, &value);

    char buffer[32]{};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &value);
    return buffer;
}

} // namespace

vault::vault(std::string file_path)
    : file_path_(std::move(file_path)) {
    selected_path_ = (std::filesystem::path(file_path_).parent_path() /
                      "selected.dat").string();
}

vault::~vault() {
    lock();
}

bool vault::exists() const {
    return std::filesystem::exists(file_path_);
}

bool vault::selected_exists() const {
    return std::filesystem::exists(selected_path_);
}

bool vault::is_unlocked() const {
    return !key_.empty();
}

void vault::require_unlocked() const {
    if (!is_unlocked()) {
        throw std::runtime_error("Хранилище заблокировано");
    }
}

void vault::create(const std::string& master_password) {
    if (exists()) {
        throw std::runtime_error("Файл хранилища уже существует");
    }
    if (master_password.size() < 12 || master_password.size() > 1024) {
        throw std::runtime_error("Мастер-пароль должен содержать от 12 до 1024 байт");
    }

    salt_ = crypto::random_bytes(16);
    key_ = crypto::derive_key(master_password, salt_, iterations_);
    next_id_ = 1;
    try {
        persist({}, next_id_);
        entries_.clear();
    } catch (...) {
        lock();
        throw;
    }
}

void vault::unlock(const std::string& master_password) {
    lock();
    const std::vector<unsigned char> data = read_file(file_path_);
    if (std::memcmp(data.data(), "LPV1", 4) != 0) {
        throw std::runtime_error("Файл хранилища повреждён");
    }

    const std::uint32_t iterations = read_u32(data.data() + 4);
    if (iterations < 100000U || iterations > 5000000U) {
        throw std::runtime_error("Недопустимые параметры файла хранилища");
    }
    iterations_ = static_cast<int>(iterations);
    salt_.assign(data.begin() + 8, data.begin() + 24);
    const std::vector<unsigned char> nonce(data.begin() + 24, data.begin() + 36);
    const std::vector<unsigned char> aad(data.begin(), data.begin() + header_size);
    const std::vector<unsigned char> cipher(
        data.begin() + header_size,
        data.end() - static_cast<std::ptrdiff_t>(tag_size));
    const std::vector<unsigned char> tag(
        data.end() - static_cast<std::ptrdiff_t>(tag_size), data.end());

    key_ = crypto::derive_key(master_password, salt_, iterations_);
    try {
        std::string plaintext = crypto::decrypt_gcm(key_, nonce, aad, cipher, tag);
        entries_ = parse_entries(plaintext, next_id_);
        cleanse_string(plaintext);
    } catch (...) {
        lock();
        throw;
    }
}

void vault::lock() noexcept {
    crypto::cleanse(key_);
    crypto::cleanse(salt_);
    for (entry& value : entries_) {
        cleanse_string(value.entry_name);
        cleanse_string(value.site);
        cleanse_string(value.login);
        cleanse_string(value.password);
        cleanse_string(value.category);
        cleanse_string(value.note);
        cleanse_string(value.updated_at);
    }
    entries_.clear();
    next_id_ = 1;
}

const std::vector<entry>& vault::entries() const {
    require_unlocked();
    return entries_;
}

void vault::persist(const std::vector<entry>& values, std::uint64_t next_id) {
    persist_to(file_path_, values, next_id);
}

void vault::persist_to(const std::string& path,
                       const std::vector<entry>& values,
                       std::uint64_t next_id) {
    require_unlocked();
    const std::vector<unsigned char> nonce = crypto::random_bytes(12);
    std::vector<unsigned char> header{'L', 'P', 'V', '1'};
    append_u32(header, static_cast<std::uint32_t>(iterations_));
    header.insert(header.end(), salt_.begin(), salt_.end());
    header.insert(header.end(), nonce.begin(), nonce.end());

    std::string plaintext = entries_json(values, next_id).dump();
    std::vector<unsigned char> cipher;
    std::vector<unsigned char> tag;
    try {
        crypto::encrypt_gcm(key_, nonce, header, plaintext, cipher, tag);
        cleanse_string(plaintext);
    } catch (...) {
        cleanse_string(plaintext);
        throw;
    }

    std::vector<unsigned char> file = header;
    file.insert(file.end(), cipher.begin(), cipher.end());
    file.insert(file.end(), tag.begin(), tag.end());
    atomic_write(path, file);
}

void vault::add(entry value) {
    require_unlocked();
    if (next_id_ == 0 || next_id_ == std::numeric_limits<std::uint64_t>::max()) {
        throw std::runtime_error("Невозможно назначить новый идентификатор записи");
    }
    value.entry_id = next_id_;
    value.updated_at = make_timestamp();

    std::vector<entry> next = entries_;
    next.push_back(std::move(value));
    const std::uint64_t following_id = next_id_ + 1;
    persist(next, following_id);
    entries_ = std::move(next);
    next_id_ = following_id;
}

void vault::update(std::uint64_t entry_id, entry value) {
    require_unlocked();
    std::vector<entry> next = entries_;
    const auto found = std::find_if(next.begin(), next.end(),
        [entry_id](const entry& item) { return item.entry_id == entry_id; });
    if (found == next.end()) {
        throw std::runtime_error("Запись не найдена");
    }

    value.entry_id = entry_id;
    value.updated_at = make_timestamp();
    *found = std::move(value);
    persist(next, next_id_);
    entries_ = std::move(next);
}

void vault::remove(std::uint64_t entry_id) {
    require_unlocked();
    std::vector<entry> next = entries_;
    const std::size_t old_size = next.size();
    next.erase(std::remove_if(next.begin(), next.end(),
        [entry_id](const entry& item) { return item.entry_id == entry_id; }), next.end());
    if (next.size() == old_size) {
        throw std::runtime_error("Запись не найдена");
    }
    persist(next, next_id_);
    entries_ = std::move(next);
}

std::size_t vault::create_selected_file(const std::string& category) {
    require_unlocked();
    if (category.empty()) {
        throw std::runtime_error("Выберите категорию для второго файла");
    }

    std::vector<entry> selected;
    for (const entry& value : entries_) {
        if (value.category == category) {
            selected.push_back(value);
        }
    }
    // Пустой список тоже сериализуется и защищается тем же AEAD-форматом.
    persist_to(selected_path_, selected, next_id_);
    return selected.size();
}

std::vector<entry> vault::selected_entries() const {
    require_unlocked();
    if (!selected_exists()) {
        throw std::runtime_error("Файл selected.dat ещё не сформирован");
    }

    const std::vector<unsigned char> data = read_file(selected_path_);
    if (std::memcmp(data.data(), "LPV1", 4) != 0) {
        throw std::runtime_error("Файл selected.dat повреждён");
    }
    const std::uint32_t iterations = read_u32(data.data() + 4);
    if (iterations != static_cast<std::uint32_t>(iterations_) ||
        !std::equal(salt_.begin(), salt_.end(), data.begin() + 8)) {
        throw std::runtime_error("selected.dat не относится к текущему хранилищу");
    }

    const std::vector<unsigned char> nonce(data.begin() + 24, data.begin() + 36);
    const std::vector<unsigned char> aad(data.begin(), data.begin() + header_size);
    const std::vector<unsigned char> cipher(
        data.begin() + header_size,
        data.end() - static_cast<std::ptrdiff_t>(tag_size));
    const std::vector<unsigned char> tag(
        data.end() - static_cast<std::ptrdiff_t>(tag_size), data.end());

    std::string plaintext = crypto::decrypt_gcm(key_, nonce, aad, cipher, tag);
    std::uint64_t ignored_next_id = 1;
    try {
        std::vector<entry> result = parse_entries(plaintext, ignored_next_id);
        cleanse_string(plaintext);
        return result;
    } catch (...) {
        cleanse_string(plaintext);
        throw;
    }
}

std::string vault::export_json() const {
    require_unlocked();
    return entries_json(entries_, next_id_).dump(2);
}
