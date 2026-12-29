// The file, path and lock primitives under the store.

#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "contract/store_fixture.hpp"
#include "src/detail/file_io.hpp"
#include "src/detail/paths.hpp"
#include "src/detail/process_lock.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

using namespace power_control_plane;
using namespace pcp_test;
namespace files = power_control_plane::detail;

namespace {

Bytes bytes_of(const std::string& text) { return Bytes(text.begin(), text.end()); }

}  // namespace

PCP_TEST(a_file_is_read_whole_or_refused) {
  const Scratch scratch;
  const std::string path = scratch.file("data");
  PCP_CHECK(!files::read_file_bounded(path, 10).has_value());
  const Bytes data = bytes_of("0123456789");
  PCP_CHECK(files::write_new_file_durable(path, data.data(), data.size()).ok());
  PCP_CHECK_EQ(files::write_new_file_durable(path, data.data(), 1).code(), ErrorCode::conflict);
  PCP_CHECK(files::read_file_bounded(path, 10).value() == data);
  PCP_CHECK_EQ(files::read_file_bounded(path, 9).code(), ErrorCode::limit_exceeded);
  PCP_CHECK(files::write_file_durable(path, data.data(), 0).ok());
  PCP_CHECK(files::read_file_bounded(path, 0).value().empty());
  PCP_CHECK(!files::read_file_bounded(scratch.file(""), 10).has_value());
  PCP_CHECK(files::remove_file_if_present(path).ok());
  PCP_CHECK(files::remove_file_if_present(path).ok());
  PCP_CHECK(!files::path_exists(path));
}

PCP_TEST(a_replacement_is_whole_beside_a_reader) {
  const Scratch scratch;
  const std::string from = scratch.file("from");
  const std::string to = scratch.file("to");
  PCP_CHECK(write_bytes(to, "old"));
  PCP_CHECK(write_bytes(from, "new"));
  PCP_CHECK(files::replace_file_atomic(from, to).ok());
  PCP_CHECK_EQ(read_bytes(to), std::string("new"));
  PCP_CHECK(!files::path_exists(from));
  PCP_CHECK(!files::replace_file_atomic(from, to).ok());
  PCP_CHECK_EQ(read_bytes(to), std::string("new"));
}

#if defined(_WIN32)
PCP_TEST(a_file_somebody_looks_at_is_read_a_moment_later) {
  const Scratch scratch;
  const std::string path = scratch.file("data");
  PCP_CHECK(write_bytes(path, "content"));
  const HANDLE handle = CreateFileW(from_utf8(path).c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
  PCP_CHECK(handle != INVALID_HANDLE_VALUE);
  std::thread closer([handle] {
    Sleep(15);
    CloseHandle(handle);
  });
  auto read = files::read_file_bounded(path, 100);
  closer.join();
  PCP_CHECK(read.has_value());
  PCP_CHECK(read.value() == bytes_of("content"));
}
#endif

PCP_TEST(a_link_to_nowhere_is_no_free_name) {
  const Scratch scratch;
  const std::string link = scratch.file("link");
#if defined(_WIN32)
  // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
  if (CreateSymbolicLinkW(from_utf8(link).c_str(), from_utf8(scratch.file("nowhere")).c_str(), 0x2) == 0) {
    context.note("this host creates no symbolic links");
    return;
  }
#else
  std::filesystem::create_symlink(from_utf8(scratch.file("nowhere")), from_utf8(link));
#endif
  PCP_CHECK(files::path_exists(link));
  PCP_CHECK_EQ(files::reject_substitution(link).code(), ErrorCode::path_rejected);
  PCP_CHECK(files::remove_file_if_present(link).ok());
  PCP_CHECK(!files::path_exists(link));
}

PCP_TEST(names_that_leave_the_root_are_refused) {
  for (const char* name : {"", ".", "..", "a/b", "a\\b", "a:b", "a*", "nul", "NUL.txt", "com1", "a.", "a ",
                           "a\n", "\x7f"}) {
    PCP_CHECK_MSG(!files::validate_child_name(name).ok(), std::string("accepted: ") + name);
  }
  for (const char* name : {"state-1.bin", "nullable", "a b", ".hidden", "com10"}) {
    PCP_CHECK_MSG(files::validate_child_name(name).ok(), std::string("refused: ") + name);
  }
  PCP_CHECK(!files::validate_child_name(std::string(129, 'a')).ok());
  PCP_CHECK(files::validate_child_name(std::string(128, 'a')).ok());
}

#if defined(_WIN32)
PCP_TEST(a_root_that_is_no_utf8_is_refused) {
  const Scratch scratch;
  for (const StoreOpenMode mode : {StoreOpenMode::read_write, StoreOpenMode::read_only}) {
    auto plane = open_plane(scratch.file("store-") + "\xfc", mode);
    PCP_CHECK(!plane.has_value());
    PCP_CHECK_EQ(plane.error().code(), ErrorCode::path_rejected);
  }
  PCP_CHECK(scratch.names().empty());
}
#endif

PCP_TEST(every_revision_has_one_name) {
  const std::uint64_t last = std::numeric_limits<std::uint64_t>::max();
  for (const std::uint64_t value : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{999}, last}) {
    auto parsed = parse_state_file_name(state_file_name(StateRevision(value)));
    PCP_CHECK(parsed.has_value());
    PCP_CHECK_EQ(parsed.value().value(), value);
  }
  PCP_CHECK(!parse_state_file_name("state-18446744073709551616.bin").has_value());
  PCP_CHECK(!parse_state_file_name("state-99999999999999999999.bin").has_value());
  PCP_CHECK(!parse_state_file_name("state-00000000000000000001.bin.tmp").has_value());
  PCP_CHECK(!parse_state_file_name("state-+0000000000000000001.bin").has_value());
}

PCP_TEST(the_writer_lock_has_one_holder_and_is_given_back) {
  const Scratch scratch;
  const std::string path = scratch.file("lock");
  auto first = files::ProcessLock::try_acquire(path);
  PCP_CHECK(first.has_value() && first.value().held());
  PCP_CHECK_EQ(files::ProcessLock::try_acquire(path).code(), ErrorCode::lock_unavailable);
  files::ProcessLock moved = std::move(first).value();
  PCP_CHECK(moved.held());
  PCP_CHECK_EQ(files::ProcessLock::try_acquire(path).code(), ErrorCode::lock_unavailable);
  moved.release();
  moved.release();
  {
    auto second = files::ProcessLock::try_acquire(path);
    PCP_CHECK(second.has_value());
  }
  PCP_CHECK(files::ProcessLock::try_acquire(path).has_value());
}

PCP_TEST(a_store_may_have_any_name) {
  const Scratch scratch;
  for (const char* name : {"plain", "with blank", "St\xc3\xb6rung \xe6\x9d\xb1\xe4\xba\xac", "a.b.c"}) {
    const std::string root = scratch.file(name);
    PCP_CHECK_MSG(make_store(root, 2), name);
    auto plane = open_plane(root, StoreOpenMode::read_only);
    PCP_CHECK_MSG(plane.has_value(), name);
    PCP_CHECK_EQ(plane.value().store().head().revision.value(), std::uint64_t{2});
    PCP_CHECK(plane.value().verify_store().value().ok);
  }
}

PCP_TEST_MAIN("test_contract_files")
