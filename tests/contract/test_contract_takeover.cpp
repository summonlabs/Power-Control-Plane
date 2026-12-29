// Several handles and processes on one store: who may touch what, and what a successor
// continues from.

#include <atomic>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "contract/store_fixture.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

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

void copy_store(const std::string& from, const std::string& to) {
  std::filesystem::remove_all(from_utf8(to));
  std::filesystem::copy(from_utf8(from), from_utf8(to), std::filesystem::copy_options::recursive);
}

}  // namespace

PCP_TEST(opening_a_store_leaves_the_publication_of_a_live_writer_alone) {
  for (const CommitStage stage :
       {CommitStage::staging_written, CommitStage::staging_read_back_verified,
        CommitStage::generation_published}) {
    const Scratch scratch;
    const std::string root = scratch.file("store");
    PCP_CHECK(make_store(root, 2));
    AtStage observer(stage);
    EngineOptions options;
    options.commit_observer = &observer;
    auto writer = open_plane(root, StoreOpenMode::read_write, options);
    PCP_CHECK(writer.has_value());
    auto lease = writer.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    bool opened = false;
    observer.action = [&] {
      auto second = open_plane(root);
      opened = second.has_value() && second.value().store().head().revision.value() == 2;
    };
    PCP_CHECK_MSG(publish(writer.value(), lease.value(), "alone"),
                  "stage " + std::string(to_string(stage)));
    PCP_CHECK(opened);
    observer.action = nullptr;
    auto after = open_plane(root, StoreOpenMode::read_only);
    PCP_CHECK_MSG(after.has_value(), "stage " + std::string(to_string(stage)) + ": " +
                                         after.error().message());
    PCP_CHECK_EQ(after.value().store().head().revision.value(), std::uint64_t{3});
  }
}

PCP_TEST(an_older_handle_continues_from_the_newest_publication) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 2));
  auto first = open_plane(root);
  PCP_CHECK(first.has_value());
  {
    auto second = open_plane(root);
    PCP_CHECK(second.has_value());
    auto lease = second.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    PCP_CHECK(publish(second.value(), lease.value(), "second-3"));
    PCP_CHECK(publish(second.value(), lease.value(), "second-4"));
  }
  auto lease = first.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  PCP_CHECK_EQ(first.value().snapshot().value().revision().value(), std::uint64_t{4});
  PCP_CHECK(publish(first.value(), lease.value(), "first-5"));
  PCP_CHECK_EQ(first.value().snapshot().value().interlocks().size(), std::size_t{4});
  auto after = open_plane(root, StoreOpenMode::read_only);
  PCP_CHECK_MSG(after.has_value(), after.error().message());
  PCP_CHECK_EQ(after.value().store().head().revision.value(), std::uint64_t{5});
  auto replay = after.value().verify_replay();
  PCP_CHECK(replay.has_value() && replay.value().ok);
}

PCP_TEST(a_handle_opened_on_an_empty_store_finds_the_facility_of_another) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  auto first = open_plane(root);
  PCP_CHECK(first.has_value());
  PCP_CHECK(!first.value().snapshot().has_value());
  PCP_CHECK(make_store(root, 2));
  auto lease = first.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  PCP_CHECK(first.value().snapshot().has_value());
  PCP_CHECK(!found(first.value(), lease.value()) ||
            first.value().store().head().revision.value() == 2);
  PCP_CHECK(publish(first.value(), lease.value(), "third"));
  PCP_CHECK(open_plane(root, StoreOpenMode::read_only).has_value());
}

PCP_TEST(a_store_that_was_rewound_or_replaced_is_not_taken_over) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  const std::string early = scratch.file("early");
  const std::string other = scratch.file("other");
  PCP_CHECK(make_store(root, 2));
  PCP_CHECK(make_store(other, 6));
  copy_store(root, early);
  auto plane = open_plane(root);
  PCP_CHECK(plane.has_value());
  {
    auto lease = plane.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    PCP_CHECK(publish(plane.value(), lease.value(), "third"));
    PCP_CHECK(plane.value().release_writer(lease.value()).ok());
  }
  const std::string current = scratch.file("current");
  copy_store(root, current);
  copy_store(early, root);
  auto rewound = plane.value().acquire_writer();
  PCP_CHECK(!rewound.has_value());
  PCP_CHECK_EQ(rewound.error().code(), ErrorCode::rollback_detected);
  copy_store(other, root);
  auto replaced = plane.value().acquire_writer();
  PCP_CHECK(!replaced.has_value());
  PCP_CHECK_EQ(replaced.error().code(), ErrorCode::stale_incarnation);
  // A refusal gives the writer lock back.
  PCP_CHECK(open_plane(root).value().acquire_writer().has_value());
  copy_store(current, root);
  PCP_CHECK(plane.value().acquire_writer().has_value());
}

PCP_TEST(only_the_current_authority_gives_itself_back) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 1));
  auto plane = open_plane(root);
  PCP_CHECK(plane.has_value());
  auto stale = plane.value().acquire_writer();
  PCP_CHECK(stale.has_value());
  PCP_CHECK(plane.value().release_writer(stale.value()).ok());
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  auto other = open_plane(scratch.file("other"));
  PCP_CHECK(other.has_value());
  auto foreign_first = other.value().acquire_writer();
  PCP_CHECK(foreign_first.has_value());
  PCP_CHECK(other.value().release_writer(foreign_first.value()).ok());
  auto foreign = other.value().acquire_writer();
  PCP_CHECK(foreign.has_value());
  for (const WriterLease& wrong : {WriterLease{}, stale.value(), foreign.value()}) {
    PCP_CHECK(!plane.value().release_writer(wrong).ok());
    PCP_CHECK(plane.value().store().writer_status().held_by_this_store);
    PCP_CHECK(plane.value().store().validate_writer(lease.value()).ok());
  }
  auto second = open_plane(root);
  PCP_CHECK(second.has_value());
  PCP_CHECK_EQ(second.value().acquire_writer().code(), ErrorCode::lock_unavailable);
  PCP_CHECK(plane.value().release_writer(lease.value()).ok());
  PCP_CHECK(second.value().acquire_writer().has_value());
}

PCP_TEST(a_successor_brings_the_fence_up_to_the_head) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  PCP_CHECK(make_store(root, 3));
  const std::string fence = root + "/pcp-authority.bin";
  // As if the last writer had died after the head of revision 3 and before the fence.
  std::string behind = read_bytes(fence);
  put_number(behind, 56, 2);
  seal(behind, kAuthorityDomain);
  PCP_CHECK(write_bytes(fence, behind));
  {
    auto plane = open_plane(root);
    PCP_CHECK(plane.has_value());
    PCP_CHECK(plane.value().acquire_writer().has_value());
  }
  PCP_CHECK_EQ(number_at(read_bytes(fence), 56), std::uint64_t{3});
}

PCP_TEST(everybody_who_creates_a_store_at_once_gets_the_same_one) {
  const Scratch scratch;
  for (int round = 0; round < 12; ++round) {
    const std::string root = scratch.file("store-" + std::to_string(round));
    std::filesystem::create_directories(from_utf8(root));
    constexpr std::size_t kThreads = 6;
    std::vector<StoreIncarnation> seen(kThreads);
    std::atomic<std::size_t> ready{0};
    std::atomic<int> wrong{0};
    std::vector<std::thread> threads;
    for (std::size_t index = 0; index < kThreads; ++index) {
      threads.emplace_back([&, index] {
        ++ready;
        while (ready.load() < kThreads) {
          std::this_thread::yield();
        }
        while (true) {
          auto plane = open_plane(root);
          if (plane.has_value()) {
            seen[index] = plane.value().store().incarnation();
            return;
          }
          if (plane.error().code() != ErrorCode::lock_unavailable) {
            ++wrong;
            return;
          }
          std::this_thread::yield();
        }
      });
    }
    for (std::thread& thread : threads) {
      thread.join();
    }
    PCP_CHECK_EQ(wrong.load(), 0);
    auto plane = open_plane(root, StoreOpenMode::read_only);
    PCP_CHECK(plane.has_value());
    for (const StoreIncarnation& incarnation : seen) {
      PCP_CHECK(incarnation == plane.value().store().incarnation());
    }
  }
}

PCP_TEST(readers_beside_a_writer_see_whole_states_and_no_damage) {
  const Scratch scratch;
  const std::string root = scratch.file("store");
  EngineOptions options;
  options.retained_publications = 2;
  PCP_CHECK(make_store(root, 2, options));
  auto writer = open_plane(root, StoreOpenMode::read_write, options);
  PCP_CHECK(writer.has_value());
  auto lease = writer.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  std::atomic<bool> stop{false};
  std::atomic<int> looks{0};
  std::atomic<int> refused{0};
  std::atomic<int> back{0};
  std::atomic<int> damaged{0};
  std::atomic<int> unsteady{0};
  std::vector<std::thread> readers;
  for (int reader = 0; reader < 3; ++reader) {
    readers.emplace_back([&] {
      std::uint64_t newest = 0;
      while (!stop.load()) {
        auto plane = open_plane(root, StoreOpenMode::read_only, options);
        ++looks;
        if (!plane.has_value()) {
          ++refused;
          continue;
        }
        const std::uint64_t revision = plane.value().store().head().revision.value();
        back += revision < newest ? 1 : 0;
        newest = revision;
        auto report = plane.value().verify_store();
        damaged += report.has_value() && report.value().ok ? 0 : 1;
        auto replay = plane.value().verify_replay();
        unsteady += replay.has_value() && replay.value().ok ? 0 : 1;
      }
    });
  }
  int failed = 0;
  for (int index = 0; index < 60; ++index) {
    failed += publish(writer.value(), lease.value(), "busy-" + std::to_string(index % 9)) ? 0 : 1;
    failed += publish(writer.value(), lease.value(), "free-" + std::to_string(index)) ? 0 : 1;
  }
  while (looks.load() < 3) {
    std::this_thread::yield();
  }
  stop = true;
  for (std::thread& reader : readers) {
    reader.join();
  }
  const std::string counts = std::to_string(looks.load()) + " looks: " + std::to_string(refused.load()) +
                             " refused, " + std::to_string(back.load()) + " older, " +
                             std::to_string(damaged.load()) + " damaged, " +
                             std::to_string(unsteady.load()) + " not replayed";
  PCP_CHECK_MSG(refused.load() + back.load() + damaged.load() + unsteady.load() == 0, counts);
  PCP_CHECK_MSG(failed <= 60, std::to_string(failed) + " publications refused");
}

PCP_TEST_MAIN("test_contract_takeover")
