// The reports of the library: which stage makes a publication authoritative, what the
// integrity, replay and revalidation reports say about a store in a known condition.

#include <filesystem>
#include <string>
#include <vector>

#include "contract/scratch.hpp"
#include "fixture.hpp"
#include "power_control_plane/engine.hpp"
#include "test_harness.hpp"

namespace {

using namespace power_control_plane;
using pcp_test::Fixture;

}  // namespace

PCP_TEST(a_publication_is_authoritative_from_the_head_marker_on) {
  PCP_CHECK(!commit_stage_is_authoritative(CommitStage::staging_written));
  PCP_CHECK(!commit_stage_is_authoritative(CommitStage::staging_flushed));
  PCP_CHECK(!commit_stage_is_authoritative(CommitStage::staging_read_back_verified));
  PCP_CHECK(!commit_stage_is_authoritative(CommitStage::generation_published));
  PCP_CHECK(commit_stage_is_authoritative(CommitStage::head_committed));
  PCP_CHECK(commit_stage_is_authoritative(CommitStage::authority_marked));
  PCP_CHECK(commit_stage_is_authoritative(CommitStage::residue_retired));
}

PCP_TEST(the_integrity_report_names_residue_and_a_reader_leaves_it) {
  auto fixture = Fixture::create("contract-report-residue");
  PCP_CHECK(fixture.has_value());
  const std::uint64_t head = fixture.value().snapshot().value().revision().value();
  fixture.value().close();
  const std::string root = fixture.value().root();
  const std::string orphan = state_file_name(StateRevision(head + 1));
  PCP_CHECK(pcp_test::write_bytes(root + "/" + orphan, "never named by a head"));
  auto plane = ControlPlane::open(root, StoreOpenMode::read_only, EngineOptions{});
  PCP_CHECK_MSG(plane.has_value(), plane.error().describe());
  auto report = plane.value().verify_store();
  PCP_CHECK(report.has_value());
  PCP_CHECK_EQ(report.value().orphan_generation_files.size(), std::size_t{1});
  PCP_CHECK_EQ(report.value().orphan_generation_files.front(), orphan);
  PCP_CHECK(report.value().head_matches_payload);
  PCP_CHECK(report.value().incarnation_matches);
  PCP_CHECK(std::filesystem::exists(pcp_test::from_utf8(root + "/" + orphan)));
}

PCP_TEST(the_revalidation_report_follows_the_binding) {
  auto fixture = Fixture::create("contract-report-revalidation");
  PCP_CHECK(fixture.has_value());
  const RevalidationReport fresh = fixture.value().plane().revalidation_status();
  PCP_CHECK(fresh.evidence_fresh && fresh.revalidated_in_this_incarnation);
  PCP_CHECK(fresh.bound_digest == fresh.fresh_digest);
  PCP_CHECK_EQ(fresh.bound_sources, std::size_t{4});
  PCP_CHECK_EQ(fresh.revalidated_revision.value(),
               fixture.value().snapshot().value().revision().value());
  fixture.value().close();
  auto plane = ControlPlane::open(fixture.value().root(), StoreOpenMode::read_only, EngineOptions{});
  PCP_CHECK(plane.has_value());
  const RevalidationReport reopened = plane.value().revalidation_status();
  PCP_CHECK(!reopened.evidence_fresh && !reopened.revalidated_in_this_incarnation);
  PCP_CHECK_EQ(reopened.bound_sources, std::size_t{4});
}

PCP_TEST(the_replay_report_has_one_step_for_every_retained_pair) {
  auto fixture = Fixture::create("contract-report-replay");
  PCP_CHECK(fixture.has_value());
  auto replay = fixture.value().plane().verify_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
  const std::size_t retained = fixture.value().plane().store().retained_publications().size();
  PCP_CHECK_EQ(replay.value().steps_checked, retained - 1);
  PCP_CHECK_EQ(replay.value().steps.size(), retained - 1);
  for (const ReplayStepReport& step : replay.value().steps) {
    PCP_CHECK(step.matched && step.expected_digest == step.actual_digest);
    PCP_CHECK_EQ(step.to_revision.value(), step.from_revision.value() + 1);
  }
  fixture.value().close();
}

PCP_TEST_MAIN("test_contract_report")
