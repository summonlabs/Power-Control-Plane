// Several processes on one store: the tool beside a living writer, beside other tools, and
// after a process that died inside a publication.

#include <memory>
#include <string>
#include <vector>

#include "contract/run_program.hpp"
#include "contract/scratch.hpp"
#include "power_control_plane/engine.hpp"
#include "test_harness.hpp"

#if defined(PROGRAM_PCP_CLI) && defined(PROGRAM_PCP_PROBE)
namespace {

using namespace power_control_plane;
using pcp_test::Finished;
using pcp_test::Program;
using pcp_test::Scratch;

using Words = std::vector<std::string>;

struct Place {
  Scratch scratch;
  std::string store = scratch.file("store");

  [[nodiscard]] Words words(const Words& verb) const {
    Words all{"--store", store};
    all.insert(all.end(), verb.begin(), verb.end());
    return all;
  }
  Finished tool(const Words& verb) {
    return Program(scratch, PROGRAM_PCP_CLI, words(verb), scratch.file(".")).finish();
  }
  Finished probe(const Words& all) {
    return Program(scratch, PROGRAM_PCP_PROBE, all, scratch.file(".")).finish();
  }
  // What the library reads; `problem` says why when it reads nothing.
  [[nodiscard]] FacilityState state() {
    auto plane = ControlPlane::open(store, StoreOpenMode::read_only, EngineOptions{});
    problem = plane.error().describe();
    if (!plane.has_value()) {
      return FacilityState{};
    }
    auto snapshot = plane.value().snapshot();
    problem = snapshot.has_value() ? "" : snapshot.error().describe();
    return snapshot.has_value() ? snapshot.value().state() : FacilityState{};
  }
  std::string problem;
};

}  // namespace

PCP_TEST(a_living_writer_keeps_other_writers_out_and_lets_readers_in) {
  Place place;
  PCP_CHECK_EQ(place.tool({"init", "--facility", "dc1"}).code, 0);
  {
    auto plane = ControlPlane::open(place.store, StoreOpenMode::read_write, EngineOptions{});
    PCP_CHECK(plane.has_value());
    auto lease = plane.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    const Finished refused = place.tool({"interlocks", "set", "i1"});
    PCP_CHECK_MSG(refused.code == 3, std::to_string(refused.code) + refused.out);
    PCP_CHECK_MSG(refused.err.find("lock_unavailable") != std::string::npos, refused.err);
    for (const Words& verb : std::vector<Words>{{"state"}, {"interlocks"}, {"authority"}}) {
      PCP_CHECK_EQ(place.tool(verb).code, 0);
    }
  }
  const Finished later = place.tool({"interlocks", "set", "i1"});
  PCP_CHECK_MSG(later.code == 0, later.out + later.err);
  PCP_CHECK_EQ(place.state().interlocks().size(), std::size_t{1});
}

PCP_TEST(tools_at_the_same_time_lose_no_accepted_change) {
  Place place;
  PCP_CHECK_EQ(place.tool({"init", "--facility", "dc1"}).code, 0);
  std::size_t accepted = 0;
  for (int round = 0; round < 4; ++round) {
    std::vector<std::unique_ptr<Program>> running;
    std::vector<std::string> names;
    for (int number = 0; number < 6; ++number) {
      names.push_back("i-" + std::to_string(round) + "-" + std::to_string(number));
      running.push_back(std::make_unique<Program>(place.scratch, PROGRAM_PCP_CLI,
                                                  place.words({"interlocks", "set", names.back()}),
                                                  place.scratch.file(".")));
    }
    std::vector<Finished> finished;
    for (const auto& program : running) {
      finished.push_back(program->finish());
    }
    const FacilityState state = place.state();
    PCP_CHECK_MSG(place.problem.empty(), place.problem);
    for (std::size_t index = 0; index < finished.size(); ++index) {
      PCP_CHECK_MSG(finished[index].code == 0 || finished[index].code == 3,
                    std::to_string(finished[index].code) + finished[index].out +
                        finished[index].err);
      bool recorded = false;
      for (const Interlock& interlock : state.interlocks()) {
        recorded = recorded || interlock.id.value() == names[index];
      }
      PCP_CHECK_MSG(recorded == (finished[index].code == 0),
                    names[index] + finished[index].out + finished[index].err);
      accepted += finished[index].code == 0 ? 1U : 0U;
    }
  }
  PCP_CHECK_EQ(place.state().revision().value(), std::uint64_t{1} + accepted);
  PCP_CHECK_EQ(place.tool({"verify", "--replay"}).code, 0);
}

PCP_TEST(the_tool_works_on_after_a_process_died_in_any_stage) {
  for (const CommitStage stage :
       {CommitStage::staging_written, CommitStage::staging_flushed,
        CommitStage::staging_read_back_verified, CommitStage::generation_published,
        CommitStage::head_committed, CommitStage::authority_marked,
        CommitStage::residue_retired}) {
    const std::string name(to_string(stage));
    Place place;
    // Bootstrap, policy and evidence are revisions 1 to 3; the process dies in the fourth.
    PCP_CHECK_EQ(place.probe({"crash", place.store, name, "4"}).code, 70);
    const bool committed = commit_stage_is_authoritative(stage);
    const Finished mode = place.tool({"mode"});
    PCP_CHECK_MSG(mode.code == 0, name + mode.out + mode.err);
    PCP_CHECK_MSG(mode.out.find(committed ? "degraded" : "normal") == 0, name + mode.out);
    const Finished set = place.tool({"interlocks", "set", "i1"});
    PCP_CHECK_MSG(set.code == 0, name + set.out + set.err);
    PCP_CHECK_EQ(place.state().revision().value(), std::uint64_t{committed ? 5U : 4U});
    const Finished verify = place.tool({"verify", "--replay"});
    PCP_CHECK_MSG(verify.code == 0, name + verify.out + verify.err);
  }
}
#endif

PCP_TEST_MAIN("test_contract_process")
