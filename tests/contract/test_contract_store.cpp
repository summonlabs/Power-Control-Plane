// The store on disk: what it reports about itself, what it keeps, and what it refuses.

#include <functional>
#include <initializer_list>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "contract/store_fixture.hpp"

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

namespace {

std::vector<std::uint64_t> numbers(const std::vector<StateRevision>& revisions) {
  std::vector<std::uint64_t> out;
  for (const StateRevision revision : revisions) {
    out.push_back(revision.value());
  }
  return out;
}

bool opens(const std::string& root, StoreOpenMode mode = StoreOpenMode::read_only) {
  return open_plane(root, mode).has_value();
}

}  // namespace

PCP_TEST(an_empty_store_reports_itself_whole) {
  const Scratch scratch;
  auto plane = open_plane(scratch.file("store"));
  PCP_CHECK(plane.has_value());
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value());
  PCP_CHECK(!report.value().head_present);
  PCP_CHECK_MSG(report.value().ok, report.value().detail);
  auto replay = plane.value().verify_replay();
  PCP_CHECK(replay.has_value() && replay.value().ok);
}

PCP_TEST(a_store_that_lost_its_head_does_not_report_itself_whole) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 3));
  auto plane = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK(plane.has_value());
  PCP_CHECK(std::filesystem::remove(from_utf8(root + "/pcp-head.bin")));
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value());
  PCP_CHECK(!report.value().ok);
  PCP_CHECK(!opens(root));
}

PCP_TEST(a_store_that_reports_itself_whole_can_be_opened) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 3));
  auto plane = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK(plane.has_value());
  const std::string path = state_path(root, 3);
  const std::string whole = read_bytes(path);
  // Every number of the header, each with a valid seal: version, generation, revision, both
  // halves of the incarnation, tick.
  for (const std::size_t offset : std::initializer_list<std::size_t>{8, 16, 24, 32, 40, 88}) {
    std::string changed = whole;
    changed[offset] = static_cast<char>(changed[offset] ^ 1);
    seal(changed, kStateDomain);
    PCP_CHECK(write_bytes(path, changed));
    auto report = plane.value().verify_store();
    PCP_CHECK(report.has_value());
    PCP_CHECK_MSG(!opens(root), "opened with a changed header at " + std::to_string(offset));
    PCP_CHECK_MSG(!report.value().ok, "called whole with a changed header at " + std::to_string(offset));
  }
  PCP_CHECK(write_bytes(path, whole));
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value() && report.value().ok);
  PCP_CHECK(opens(root));
}

PCP_TEST(the_head_names_the_file_of_its_revision) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 3));
  // The same content under the name of an older generation, and a head that names it.
  PCP_CHECK(write_bytes(state_path(root, 1), read_bytes(state_path(root, 3))));
  const std::string head = read_bytes(root + "/pcp-head.bin");
  std::string changed = head;
  changed.replace(100, 30, state_file_name(StateRevision(1)));
  seal(changed, kHeadDomain);
  PCP_CHECK(write_bytes(root + "/pcp-head.bin", changed));
  auto plane = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK(!plane.has_value());
  PCP_CHECK_EQ(plane.error().code(), ErrorCode::corrupt_store);
  PCP_CHECK(write_bytes(root + "/pcp-head.bin", head));
  PCP_CHECK(opens(root));
}

PCP_TEST(no_changed_byte_of_a_marker_is_accepted) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  for (const char* name : {"/pcp-head.bin", "/pcp-authority.bin"}) {
    const std::string whole = read_bytes(root + name);
    for (std::size_t offset = 0; offset < whole.size(); offset += 3) {
      std::string changed = whole;
      changed[offset] = static_cast<char>(changed[offset] ^ 0x40);
      PCP_CHECK(write_bytes(root + name, changed));
      PCP_CHECK_MSG(!opens(root), std::string(name) + " at " + std::to_string(offset));
    }
    PCP_CHECK(write_bytes(root + name, whole));
  }
  PCP_CHECK(opens(root));
}

PCP_TEST(a_generation_no_head_ever_named_is_residue) {
  const Scratch scratch;
  const std::string other = scratch.file("other");
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(other, 1));
  {
    auto plane = open_plane(root);
    PCP_CHECK(plane.has_value());
  }
  // The very first publication ended before its head marker was written.
  PCP_CHECK(write_bytes(state_path(root, 1), read_bytes(state_path(other, 1))));
  {
    auto reader = open_plane(root, StoreOpenMode::read_only);
    PCP_CHECK(reader.has_value());
    PCP_CHECK(reader.value().store().retained_publications().empty());
    auto report = reader.value().verify_store();
    PCP_CHECK(report.has_value());
    PCP_CHECK(!report.value().ok);
    PCP_CHECK_EQ(report.value().orphan_generation_files.size(), std::size_t{1});
  }
  auto plane = open_plane(root);
  PCP_CHECK(plane.has_value());
  PCP_CHECK_EQ(plane.value().store().open_report().retired_orphan_states, std::size_t{1});
  PCP_CHECK(!std::filesystem::exists(from_utf8(state_path(root, 1))));
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  PCP_CHECK(found(plane.value(), lease.value()));
  PCP_CHECK(opens(root));
}

PCP_TEST(the_retained_run_is_consecutive_and_ends_with_the_head) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  EngineOptions options;
  options.retained_publications = 3;
  PCP_CHECK(make_store(root, 2, options));
  const std::string old = read_bytes(state_path(root, 1));
  {
    auto plane = open_plane(root, StoreOpenMode::read_write, options);
    PCP_CHECK(plane.has_value());
    auto lease = plane.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    for (int next = 3; next <= 7; ++next) {
      PCP_CHECK(publish(plane.value(), lease.value(), "later-" + std::to_string(next)));
    }
  }
  // An old generation that could not be removed in its turn, and one that was never named.
  PCP_CHECK(write_bytes(state_path(root, 1), old));
  PCP_CHECK(write_bytes(state_path(root, 9), read_bytes(state_path(root, 7))));
  auto plane = open_plane(root, StoreOpenMode::read_only, options);
  PCP_CHECK(plane.has_value());
  PCP_CHECK(numbers(plane.value().store().retained_publications()) ==
            (std::vector<std::uint64_t>{5, 6, 7}));
  auto replay = plane.value().verify_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
  PCP_CHECK_EQ(replay.value().steps_checked, std::size_t{2});
}

PCP_TEST(no_more_generations_are_retained_than_the_limits_allow) {
  const Scratch scratch;
  EngineOptions options;
  options.retained_publications = options.limits.max_retained_generations;
  PCP_CHECK(open_plane(scratch.file("store"), StoreOpenMode::read_write, options).has_value());
  options.retained_publications += 1;
  auto refused = open_plane(scratch.file("store"), StoreOpenMode::read_write, options);
  PCP_CHECK(!refused.has_value());
  PCP_CHECK_EQ(refused.error().code(), ErrorCode::limit_exceeded);
  options.limits.max_retained_generations += 1;
  PCP_CHECK(open_plane(scratch.file("store"), StoreOpenMode::read_write, options).has_value());
}

PCP_TEST(a_crowded_store_folder_closes_no_store) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  for (int index = 0; index < 130; ++index) {
    PCP_CHECK(write_bytes(root + "/note-" + std::to_string(index) + ".txt", "x"));
    PCP_CHECK(write_bytes(state_path(root, static_cast<std::uint64_t>(100 + index)), "x"));
  }
  auto reader = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK(reader.has_value());
  PCP_CHECK_EQ(reader.value().store().retained_publications().size(), std::size_t{2});
  auto plane = open_plane(root);
  PCP_CHECK_MSG(plane.has_value(), plane.error().message());
  PCP_CHECK_EQ(plane.value().store().open_report().retired_orphan_states, std::size_t{130});
  PCP_CHECK(std::filesystem::exists(from_utf8(root + "/note-7.txt")));
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value() && report.value().ok);
}

PCP_TEST(a_generation_is_what_its_name_says) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  const std::string other = scratch.file("other");
  PCP_CHECK(make_store(root, 4));
  PCP_CHECK(make_store(other, 4));
  auto plane = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK(plane.has_value());
  const DurableStore& store = plane.value().store();
  auto third = store.load_publication(StateRevision(3));
  PCP_CHECK(third.has_value());
  PCP_CHECK_EQ(third.value().revision().value(), std::uint64_t{3});
  PCP_CHECK(!store.load_publication(StateRevision(5)).has_value());
  const std::string whole = read_bytes(state_path(root, 3));
  // Another revision, another store, and a header that contradicts its content.
  PCP_CHECK(write_bytes(state_path(root, 3), read_bytes(state_path(root, 2))));
  PCP_CHECK(!store.load_publication(StateRevision(3)).has_value());
  PCP_CHECK(write_bytes(state_path(root, 3), read_bytes(state_path(other, 3))));
  PCP_CHECK(!store.load_publication(StateRevision(3)).has_value());
  std::string changed = whole;
  put_number(changed, 16, number_at(changed, 16) + 1);
  seal(changed, kStateDomain);
  PCP_CHECK(write_bytes(state_path(root, 3), changed));
  PCP_CHECK(!store.load_publication(StateRevision(3)).has_value());
  PCP_CHECK(write_bytes(state_path(root, 3), whole));
  PCP_CHECK(store.load_publication(StateRevision(3)).has_value());
}

PCP_TEST(a_state_beyond_the_payload_bound_is_never_published) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  const std::size_t payload = read_bytes(state_path(root, 2)).size() - 128;
  EngineOptions options;
  options.limits.max_payload_bytes = payload + 3000;
  auto plane = open_plane(root, StoreOpenMode::read_write, options);
  PCP_CHECK(plane.has_value());
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  bool refused = false;
  for (int index = 0; index < 30 && !refused; ++index) {
    const StateRevision before = plane.value().store().head().revision;
    auto done = record(plane.value(), lease.value(), "large-" + std::to_string(index),
                       std::string(200, 'x'));
    refused = !done.has_value() || !decision_committed(done.value().outcome);
    if (refused) {
      PCP_CHECK(plane.value().store().head().revision == before);
      PCP_CHECK(plane.value().snapshot().value().revision() == before);
    }
    PCP_CHECK_MSG(open_plane(root, StoreOpenMode::read_only, options).has_value(),
                  "not readable after publication " + std::to_string(index));
  }
  PCP_CHECK(refused);
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value());
  PCP_CHECK_MSG(report.value().ok, report.value().detail);
}

#if defined(_WIN32)
namespace {

// Opens a file as a scanner does: others may read it, but not replace it.
HANDLE hold(const std::string& path) {
  return CreateFileW(from_utf8(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, nullptr);
}

struct AtStage final : CommitObserver {
  explicit AtStage(CommitStage wanted) : stage(wanted) {}
  void on_commit_stage(CommitStage now, const CommitReport&) override {
    if (now == stage && action) {
      action();
    }
  }
  CommitStage stage;
  std::function<void()> action;
};

}  // namespace

PCP_TEST(a_publication_waits_for_somebody_who_looks_at_the_head) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  AtStage observer(CommitStage::generation_published);
  EngineOptions options;
  options.commit_observer = &observer;
  auto plane = open_plane(root, StoreOpenMode::read_write, options);
  PCP_CHECK(plane.has_value());
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  std::thread closer;
  observer.action = [&] {
    const HANDLE handle = hold(root + "/pcp-head.bin");
    closer = std::thread([handle] {
      Sleep(15);
      CloseHandle(handle);
    });
  };
  auto done = record(plane.value(), lease.value(), "scanned");
  if (closer.joinable()) {
    closer.join();
  }
  PCP_CHECK_MSG(done.has_value(), done.error().message());
  PCP_CHECK(decision_committed(done.value().outcome));
  PCP_CHECK_EQ(plane.value().store().head().revision.value(), std::uint64_t{3});
}

PCP_TEST(a_publication_that_cannot_replace_the_head_leaves_no_generation) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  auto plane = open_plane(root);
  PCP_CHECK(plane.has_value());
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  const HANDLE handle = hold(root + "/pcp-head.bin");
  PCP_CHECK(handle != INVALID_HANDLE_VALUE);
  auto refused = record(plane.value(), lease.value(), "held");
  CloseHandle(handle);
  PCP_CHECK(!refused.has_value() || !decision_committed(refused.value().outcome));
  PCP_CHECK(!std::filesystem::exists(from_utf8(state_path(root, 3))));
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value());
  PCP_CHECK_MSG(report.value().ok, report.value().detail);
  PCP_CHECK(publish(plane.value(), lease.value(), "held"));
  PCP_CHECK(opens(root));
}
#endif

PCP_TEST_MAIN("test_contract_store")
