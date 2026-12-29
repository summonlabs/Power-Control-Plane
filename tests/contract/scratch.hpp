// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

#ifndef POWER_CONTROL_PLANE_TESTS_CONTRACT_SCRATCH_HPP
#define POWER_CONTROL_PLANE_TESTS_CONTRACT_SCRATCH_HPP

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace pcp_test {

// A folder no other case, program or run uses. It is removed at the end. Declare it before the
// stores and engines that work in it.
class Scratch {
 public:
  Scratch() {
    static std::atomic<unsigned> number{0};
#ifdef _WIN32
    const auto process = static_cast<long>(::_getpid());
#else
    const auto process = static_cast<long>(::getpid());
#endif
    path_ = std::filesystem::temp_directory_path() /
            ("pcp-contract-" + std::to_string(process) + "-" +
             std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "-" +
             std::to_string(++number));
    std::filesystem::create_directories(path_);
  }
  ~Scratch() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  Scratch(const Scratch&) = delete;
  Scratch& operator=(const Scratch&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
  // The UTF-8 path of a name in the folder, as the library takes it.
  [[nodiscard]] std::string file(const std::string& name) const {
    return utf8(path_ / std::filesystem::path(std::u8string(name.begin(), name.end())));
  }
  // The names in a folder below this one (or in this one), sorted.
  [[nodiscard]] std::vector<std::string> names(const std::string& below = std::string()) const {
    std::vector<std::string> found;
    for (const auto& entry : std::filesystem::directory_iterator(path_ / below)) {
      found.push_back(utf8(entry.path().filename()));
    }
    std::sort(found.begin(), found.end());
    return found;
  }

  [[nodiscard]] static std::string utf8(const std::filesystem::path& path) {
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
  }

 private:
  std::filesystem::path path_;
};

// The bytes of a file below a UTF-8 path; empty when it cannot be read.
[[nodiscard]] inline std::filesystem::path from_utf8(const std::string& path) {
  return std::filesystem::path(std::u8string(path.begin(), path.end()));
}

[[nodiscard]] inline std::string read_bytes(const std::string& path) {
  std::ifstream in(from_utf8(path), std::ios::binary);
  std::ostringstream bytes;
  bytes << in.rdbuf();
  return bytes.str();
}

inline bool write_bytes(const std::string& path, const std::string& bytes) {
  std::ofstream out(from_utf8(path), std::ios::binary | std::ios::trunc);
  out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  out.close();
  return !out.fail();
}

}  // namespace pcp_test

#endif  // POWER_CONTROL_PLANE_TESTS_CONTRACT_SCRATCH_HPP
