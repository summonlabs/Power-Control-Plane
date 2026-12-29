// Example: process death during a durable publication, then reopen and revalidation.
//
// The example re-executes itself as an independent child process. The child commits
// a transition and terminates abruptly at the exact durable stage where the new
// generation file has been published but the authoritative head marker has not yet
// been committed. The parent then reopens the store and shows that:
//
//   * the authoritative generation is still the pre-crash one,
//   * the published-but-uncommitted generation is retired as residue, never adopted,
//   * the bound evidence is not treated as fresh,
//   * revalidation re-establishes freshness, and
//   * the store verifies and replays deterministically afterwards.
//
// The child terminates through std::_Exit, which ends the process immediately
// without running destructors, flushing streams, or entering any error-reporting
// path.

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

#include "example_support.hpp"

#if !defined(_WIN32)
#include <sys/wait.h>
#endif

namespace {

using namespace power_control_plane;
using namespace pcp_examples;

constexpr int kCrashExitCode = 70;

class CrashAtStage final : public CommitObserver {
 public:
  CrashAtStage(CommitStage target, std::uint64_t arm_revision)
      : target_(target), arm_revision_(arm_revision) {}

  void on_commit_stage(CommitStage stage, const CommitReport& report) override {
    if (stage != target_ || report.revision.value() < arm_revision_) {
      return;
    }
    std::cout << "child: terminating inside the publication at stage " << to_string(stage)
              << " (revision " << report.revision.value() << ")" << std::endl;
    std::cout.flush();
    std::_Exit(kCrashExitCode);
  }

 private:
  CommitStage target_;
  std::uint64_t arm_revision_;
};

int run_child(const std::string& root) {
  // The bootstrap publication must succeed; the crash is armed for the next one.
  CrashAtStage observer(CommitStage::generation_published, 2);
  EngineOptions options;
  options.commit_observer = &observer;
  auto plane = ControlPlane::open(root, StoreOpenMode::read_write, options);
  if (!plane.has_value()) {
    return fail(plane.error().describe());
  }
  auto lease = plane.value().acquire_writer();
  if (!lease.has_value()) {
    return fail(lease.error().describe());
  }
  auto topology = make_evidence("power-topology", EvidenceKind::power_topology, 31, 1);
  if (!topology.has_value()) {
    return fail("evidence construction failed");
  }
  const auto facility = FacilityId::parse("dc1");
  auto key = IdempotencyKey::derive("crash/bootstrap");
  auto booted = plane.value().bootstrap(lease.value(), facility.value(), OperatingMode::normal,
                                        topology.value(), key.value());
  if (!booted.has_value() || !decision_committed(booted.value().outcome)) {
    return fail("the child could not bootstrap the facility");
  }
  auto first = plane.value().snapshot();
  if (!first.has_value()) {
    return fail(first.error().describe());
  }
  line("child: bootstrap committed at revision " +
       std::to_string(first.value().revision().value()));

  ModeTransitionRequest transition;
  transition.target = OperatingMode::degraded;
  transition.authority = AuthorityReference::parse("watchdog").value();
  auto request = make_request(first.value().state(), "crash/degrade");
  if (!request.has_value()) {
    return fail(request.error().describe());
  }
  transition.planned = request.value().planned;
  transition.key = request.value().key;
  auto decision = plane.value().request_mode_transition(lease.value(), transition);
  if (!decision.has_value()) {
    return fail(decision.error().describe());
  }
  return fail("the child was expected to terminate inside the publication");
}

// `root_argument` is the root as it came, in the encoding of the command line.
int run_parent(const std::string& root_argument, const std::string& executable) {
  const std::string root = utf8(path_argument(root_argument.c_str()));
  heading("crash child");
  // Both paths may contain spaces, so both are quoted. The command interpreter of
  // Windows strips the outermost quotes of the whole line, hence the extra pair there.
  std::string command = "\"" + executable + "\" --crash-child \"" + root_argument + "\"";
#if defined(_WIN32)
  command = "\"" + command + "\"";
#endif
  std::cout.flush();
  int child_status = std::system(command.c_str());
#if !defined(_WIN32)
  child_status = WIFEXITED(child_status) ? WEXITSTATUS(child_status) : -1;
#endif
  line("child exit status: " + std::to_string(child_status));
  if (child_status != kCrashExitCode) {
    return fail("the crash child did not end inside the publication");
  }

  heading("reopen after process death");
  auto plane = ControlPlane::open(root, StoreOpenMode::read_write, EngineOptions{});
  if (!plane.has_value()) {
    return fail(plane.error().describe());
  }
  const StoreOpenReport& report = plane.value().store().open_report();
  line("head present: " + std::string(plane.value().store().head().present ? "yes" : "no"));
  line("head revision: " + std::to_string(plane.value().store().head().revision.value()) +
       " (the crashed revision was never committed)");
  line("retired orphan generations: " + std::to_string(report.retired_orphan_states));
  line("retired staging files: " + std::to_string(report.retired_staging_files));
  line("recovery detail: " + report.detail);

  auto status = plane.value().status();
  if (!status.has_value()) {
    return fail(status.error().describe());
  }
  line("operating mode after recovery: " + std::string(to_string(status.value().mode)));
  if (report.retired_orphan_states == 0) {
    return fail("the interrupted publication should have left an orphan generation");
  }
  if (status.value().mode != OperatingMode::normal) {
    return fail("the uncommitted mode transition must not be visible after recovery");
  }

  heading("recovered evidence is not fresh");
  const RevalidationReport freshness = plane.value().revalidation_status();
  line("evidence fresh after reopen: " +
       std::string(freshness.evidence_fresh ? "yes" : "no"));
  line("detail: " + freshness.detail);

  heading("revalidation");
  auto lease = plane.value().acquire_writer();
  if (!lease.has_value()) {
    return fail(lease.error().describe());
  }
  auto topology = make_evidence("power-topology", EvidenceKind::power_topology, 31, 1);
  auto snapshot = plane.value().snapshot();
  auto request = make_request(snapshot.value().state(), "crash/revalidate");
  auto revalidated =
      plane.value().revalidate(lease.value(), topology.value(), request.value());
  if (!committed(revalidated)) {
    return fail(reason(revalidated));
  }
  show_decision(plane.value().limits(), revalidated.value());
  line("evidence fresh after revalidation: " +
       std::string(plane.value().revalidation_status().evidence_fresh ? "yes" : "no"));
  if (freshness.evidence_fresh || !plane.value().revalidation_status().evidence_fresh) {
    return fail("evidence must be fresh after the revalidation and not before");
  }

  heading("verification");
  auto integrity = plane.value().verify_store();
  auto replay = plane.value().verify_replay();
  if (!integrity.has_value() || !replay.has_value()) {
    return fail("verification could not run");
  }
  line("store integrity ok: " + std::string(integrity.value().ok ? "yes" : "no"));
  line("deterministic replay ok: " + std::string(replay.value().ok ? "yes" : "no") +
       " steps=" + std::to_string(replay.value().steps_checked));
  if (!integrity.value().ok || !replay.value().ok) {
    return fail("the store did not verify");
  }
  static_cast<void>(plane.value().release_writer(lease.value()));
  plane.value().close();
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const bool child = argc > 2 && std::string(argv[1]) == "--crash-child";
  const char* const argument = child      ? argv[2]
                               : argc > 1 ? argv[1]
                                          : "example-crash-recovery-store";
  const std::filesystem::path root = path_argument(argument);
  if (child) {
    return run_child(utf8(root));
  }
  std::error_code error;
  std::filesystem::remove_all(root, error);
  const int code = run_parent(argument, argv[0]);
  std::filesystem::remove_all(root, error);
  return code;
}
