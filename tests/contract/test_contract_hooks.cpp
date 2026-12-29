// The publication hook: it sees every stage of a publication, cannot change its outcome, and
// is refused when it re-enters the store.

#include <functional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "contract/store_fixture.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

struct Watcher final : CommitObserver {
  void on_commit_stage(CommitStage stage, const CommitReport& report) override {
    stages.push_back(stage);
    if (action) {
      action(stage, report);
    }
  }
  std::vector<CommitStage> stages;
  std::function<void(CommitStage, const CommitReport&)> action;
};

const std::vector<CommitStage>& all_stages() {
  static const std::vector<CommitStage> stages = {
      CommitStage::staging_written,      CommitStage::staging_flushed,
      CommitStage::staging_read_back_verified, CommitStage::generation_published,
      CommitStage::head_committed,       CommitStage::authority_marked,
      CommitStage::residue_retired};
  return stages;
}

struct Place {
  explicit Place(CommitObserver* observer) : root(scratch.file("store")) {
    ready = make_store(root, 2);
    EngineOptions options;
    options.commit_observer = observer;
    auto opened = open_plane(root, StoreOpenMode::read_write, options);
    ready = ready && opened.has_value();
    if (ready) {
      plane = std::make_unique<ControlPlane>(std::move(opened).value());
      auto taken = plane->acquire_writer();
      ready = taken.has_value();
      lease = ready ? taken.value() : WriterLease{};
    }
  }
  Scratch scratch;
  std::string root;
  std::unique_ptr<ControlPlane> plane;
  WriterLease lease;
  bool ready = false;
};

}  // namespace

PCP_TEST(a_hook_sees_every_stage_in_order) {
  Watcher watcher;
  Place place(&watcher);
  PCP_CHECK(place.ready);
  PCP_CHECK(publish(*place.plane, place.lease, "third"));
  PCP_CHECK(watcher.stages == all_stages());
}

PCP_TEST(a_hook_that_re_enters_the_store_is_refused) {
  Watcher watcher;
  Place place(&watcher);
  PCP_CHECK(place.ready);
  int calls = 0;
  int served = 0;
  watcher.action = [&](CommitStage, const CommitReport&) {
    ++calls;
    served += place.plane->store().validate_writer(place.lease).ok() ? 1 : 0;
    served += place.plane->acquire_writer().has_value() ? 1 : 0;
    served += place.plane->release_writer(place.lease).ok() ? 1 : 0;
  };
  PCP_CHECK(publish(*place.plane, place.lease, "third"));
  PCP_CHECK_EQ(calls, 7);
  PCP_CHECK_EQ(served, 0);
  watcher.action = nullptr;
  PCP_CHECK(place.plane->store().validate_writer(place.lease).ok());
  PCP_CHECK(publish(*place.plane, place.lease, "fourth"));
}

PCP_TEST(a_failing_hook_does_not_undo_a_publication) {
  for (const CommitStage stage : all_stages()) {
    Watcher watcher;
    Place place(&watcher);
    PCP_CHECK(place.ready);
    watcher.action = [stage](CommitStage now, const CommitReport&) {
      if (now == stage) {
        throw std::runtime_error("the hook failed");
      }
    };
    PCP_CHECK_MSG(publish(*place.plane, place.lease, "third"), std::string(to_string(stage)));
    PCP_CHECK_EQ(place.plane->store().head().revision.value(), std::uint64_t{3});
    PCP_CHECK(watcher.stages == all_stages());
    PCP_CHECK(publish(*place.plane, place.lease, "fourth"));
    PCP_CHECK_EQ(watcher.stages.size(), 2 * all_stages().size());
  }
}

PCP_TEST(a_committed_head_is_the_state_readers_get) {
  Watcher watcher;
  Place place(&watcher);
  PCP_CHECK(place.ready);
  std::vector<std::uint64_t> seen;
  watcher.action = [&](CommitStage, const CommitReport&) {
    seen.push_back(place.plane->snapshot().value().revision().value());
  };
  PCP_CHECK(publish(*place.plane, place.lease, "third"));
  // Before the commit point the old state is authoritative, from it on the new one.
  PCP_CHECK(seen == (std::vector<std::uint64_t>{2, 2, 2, 2, 3, 3, 3}));
}

PCP_TEST(nobody_who_reads_waits_for_a_publication) {
  Watcher watcher;
  Place place(&watcher);
  PCP_CHECK(place.ready);
  int read = 0;
  watcher.action = [&](CommitStage, const CommitReport&) {
    std::thread reader([&] {
      const WriterStatus status = place.plane->store().writer_status();
      auto snapshot = place.plane->snapshot();
      read += status.held_by_this_store && snapshot.has_value() ? 1 : 0;
    });
    reader.join();
  };
  PCP_CHECK(publish(*place.plane, place.lease, "third"));
  PCP_CHECK_EQ(read, 7);
}

PCP_TEST_MAIN("test_contract_hooks")
