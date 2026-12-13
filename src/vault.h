#ifndef VAULT_H
#define VAULT_H

#include <cstdint>
#include <string>
#include <vector>

struct entry {
    std::uint64_t entry_id = 0;
    std::string entry_name;
    std::string site;
    std::string login;
    std::string password;
    std::string category;
    std::string note;
    std::string updated_at;
};

class vault {
public:
    explicit vault(std::string file_path);
    ~vault();

    bool exists() const;
    bool selected_exists() const;
    bool is_unlocked() const;

    void create(const std::string& master_password);
    void unlock(const std::string& master_password);
    void lock() noexcept;

    const std::vector<entry>& entries() const;
    void add(entry value);
    void update(std::uint64_t entry_id, entry value);
    void remove(std::uint64_t entry_id);

    std::size_t create_selected_file(const std::string& category);
    std::vector<entry> selected_entries() const;

    std::string export_json() const;

private:
    std::string file_path_;
    std::string selected_path_;
    std::vector<entry> entries_;
    std::vector<unsigned char> key_;
    std::vector<unsigned char> salt_;
    std::uint64_t next_id_ = 1;
    int iterations_ = 600000;

    void require_unlocked() const;
    void persist(const std::vector<entry>& values, std::uint64_t next_id);
    void persist_to(const std::string& path,
                    const std::vector<entry>& values,
                    std::uint64_t next_id);
};

#endif
