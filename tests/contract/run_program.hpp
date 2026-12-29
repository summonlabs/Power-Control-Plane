// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

#ifndef POWER_CONTROL_PLANE_TESTS_CONTRACT_RUN_PROGRAM_HPP
#define POWER_CONTROL_PLANE_TESTS_CONTRACT_RUN_PROGRAM_HPP

#include <atomic>
#include <string>
#include <utility>
#include <vector>

#include "contract/scratch.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#endif

namespace pcp_test {

struct Finished {
  int code = -1;
  std::string out;
  std::string err;
};

// A started program whose output goes into files of the scratch folder. finish() waits for its
// end, however long it takes, and must be called once.
class Program {
 public:
  // `folder` is the working folder. Without `writable` every write to the standard output fails.
  Program(const Scratch& scratch, const std::string& program,
          const std::vector<std::string>& arguments, const std::string& folder,
          bool writable = true) {
    static std::atomic<unsigned> number{0};
    const std::string name = "output-" + std::to_string(++number);
    out_ = scratch.file(name + ".out");
    err_ = scratch.file(name + ".err");
    write_bytes(out_, "");
#if defined(_WIN32)
    SECURITY_ATTRIBUTES inherited{};
    inherited.nLength = sizeof(inherited);
    inherited.bInheritHandle = TRUE;
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const HANDLE out =
        ::CreateFileW(from_utf8(out_).c_str(), writable ? GENERIC_WRITE : GENERIC_READ, share,
                      &inherited, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const HANDLE err = ::CreateFileW(from_utf8(err_).c_str(), GENERIC_WRITE, share, &inherited,
                                     CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    const HANDLE in = ::CreateFileW(L"NUL", GENERIC_READ, share, &inherited, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    std::wstring line = quoted(program);
    for (const std::string& argument : arguments) {
      line += L' ';
      line += quoted(argument);
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = in;
    startup.hStdOutput = out;
    startup.hStdError = err;
    PROCESS_INFORMATION information{};
    if (::CreateProcessW(from_utf8(program).c_str(), line.data(), nullptr, nullptr, TRUE,
                         CREATE_NO_WINDOW, nullptr, from_utf8(folder).c_str(), &startup,
                         &information) != 0) {
      ::CloseHandle(information.hThread);
      process_ = information.hProcess;
    }
    ::CloseHandle(out);
    ::CloseHandle(err);
    ::CloseHandle(in);
#else
    std::vector<std::string> storage{program};
    storage.insert(storage.end(), arguments.begin(), arguments.end());
    std::vector<char*> words;
    for (std::string& word : storage) {
      words.push_back(word.data());
    }
    words.push_back(nullptr);
    process_ = ::fork();
    if (process_ == 0) {
      const int out = ::open(out_.c_str(), writable ? O_WRONLY : O_RDONLY);
      const int err = ::open(err_.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (out < 0 || err < 0 || ::dup2(out, 1) < 0 || ::dup2(err, 2) < 0 ||
          ::chdir(folder.c_str()) != 0) {
        ::_exit(126);
      }
      ::execv(program.c_str(), words.data());
      ::_exit(127);
    }
#endif
  }
  Program(const Program&) = delete;
  Program& operator=(const Program&) = delete;

  [[nodiscard]] Finished finish() {
    Finished finished;
#if defined(_WIN32)
    if (process_ != nullptr) {
      DWORD code = 0;
      ::WaitForSingleObject(process_, INFINITE);
      ::GetExitCodeProcess(process_, &code);
      ::CloseHandle(process_);
      process_ = nullptr;
      finished.code = static_cast<int>(code);
    }
#else
    int status = 0;
    while (::waitpid(process_, &status, 0) < 0 && errno == EINTR) {
    }
    finished.code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
#endif
    finished.out = read_bytes(out_);
    finished.err = read_bytes(err_);
    return finished;
  }

 private:
#if defined(_WIN32)
  static std::wstring quoted(const std::string& argument) {
    std::wstring line = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t letter : from_utf8(argument).wstring()) {
      if (letter == L'\\') {
        ++backslashes;
        continue;
      }
      line.append(letter == L'"' ? backslashes * 2U + 1U : backslashes, L'\\');
      backslashes = 0;
      line += letter;
    }
    line.append(backslashes * 2U, L'\\');
    line += L'"';
    return line;
  }

  HANDLE process_ = nullptr;
#else
  pid_t process_ = -1;
#endif
  std::string out_;
  std::string err_;
};

}  // namespace pcp_test

#endif  // POWER_CONTROL_PLANE_TESTS_CONTRACT_RUN_PROGRAM_HPP
