// actuate(): what leaves for the equipment is recorded first, what an adapter says is
// recorded or refused, and the outcome tells what the attempt record says.

#include <filesystem>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "contract/scratch.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

// Issues and observes under one identity and verifies under another. Every call can be
// replaced by one of the case.
class Hands final : public ActuationAdapter {
 public:
  [[nodiscard]] AdapterId id() const override { return actor_.id(); }
  [[nodiscard]] Result<Acknowledgement> issue(const IssuedCommand& command) override {
    ++issued;
    return on_issue ? on_issue(command) : actor_.issue(command);
  }
  [[nodiscard]] Result<ObservedEffect> observe(const IssuedCommand& command) override {
    ++observed;
    return on_observe ? on_observe(command) : actor_.observe(command);
  }
  [[nodiscard]] Result<VerificationReport> verify(const IssuedCommand& command,
                                                  const ObservedEffect& effect) override {
    ++verified;
    return on_verify ? on_verify(command, effect) : verifier_.verify(command, effect);
  }
  [[nodiscard]] bool synthetic() const noexcept override { return true; }

  std::function<Result<Acknowledgement>(const IssuedCommand&)> on_issue;
  std::function<Result<ObservedEffect>(const IssuedCommand&)> on_observe;
  std::function<Result<VerificationReport>(const IssuedCommand&, const ObservedEffect&)> on_verify;
  int issued = 0;
  int observed = 0;
  int verified = 0;

  [[nodiscard]] SimulationAdapter& actor() { return actor_; }
  [[nodiscard]] SimulationAdapter& verifier() { return verifier_; }

 private:
  SimulationAdapter actor_{AdapterId::parse("adapter-a").value(),
                           SimulationBehaviour::full_success};
  SimulationAdapter verifier_{AdapterId::parse("verifier-b").value(),
                              SimulationBehaviour::full_success};
};

Result<AuthorizationDecision> actuate(Fixture& fixture, std::string_view seed,
                                      ActuationAdapter& adapter, ActuationOutcome& outcome) {
  return fixture.plane().actuate(
      fixture.lease(), fixture.intent("open-a", ActionKind::open_breaker, "bus-a").value(),
      fixture.request(seed).value(), adapter, outcome);
}

const AttemptRecord* record_of(const FacilitySnapshot& snapshot, AttemptId attempt) {
  return snapshot.state().find_attempt(attempt);
}

Interlock advisory(const Fixture& fixture, std::string_view id) {
  Interlock interlock;
  interlock.id = InterlockId::parse(id).value();
  interlock.source = EvidenceSourceId::parse("safety-system").value();
  interlock.severity = InterlockSeverity::advisory;
  interlock.state = InterlockState::engaged;
  interlock.explanation = "contract";
  interlock.declared_generation = fixture.snapshot().value().generation();
  return interlock;
}

// Runs once when the publication of one revision is complete.
class AfterRevision final : public CommitObserver {
 public:
  void on_commit_stage(CommitStage stage, const CommitReport& report) override {
    if (action && stage == CommitStage::residue_retired && report.revision == revision) {
      const auto once = std::move(action);
      action = nullptr;
      once();
    }
  }
  StateRevision revision;
  std::function<void()> action;
};

}  // namespace

PCP_TEST(a_verification_the_state_refused_is_not_reported_as_verified) {
  auto fixture = Fixture::create("contract-attempts-self-verified");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  // One adapter acknowledges and verifies: that is not an independent verification.
  SimulationAdapter adapter(AdapterId::parse("adapter-a").value(),
                            SimulationBehaviour::full_success);
  ActuationOutcome outcome;
  const auto decision = actuate(use, "attempts/self", adapter, outcome);
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
  const FacilitySnapshot after = use.snapshot().value();
  const AttemptRecord* record = record_of(after, outcome.attempt);
  PCP_CHECK(record != nullptr);
  PCP_CHECK_EQ(record->state, AttemptState::effect_observed);
  PCP_CHECK(!outcome.verified);
  PCP_CHECK(outcome.effect_observed);
  PCP_CHECK_EQ(outcome.final_state, record->state);
}

PCP_TEST(an_independent_verifier_completes_the_attempt_and_a_replay_says_so) {
  auto fixture = Fixture::create("contract-attempts-verified");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  Hands hands;
  ActuationOutcome first;
  PCP_CHECK_EQ(actuate(use, "attempts/verified", hands, first).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK(first.verified);
  PCP_CHECK_EQ(record_of(use.snapshot().value(), first.attempt)->state, AttemptState::verified);

  ActuationOutcome again;
  PCP_CHECK_EQ(actuate(use, "attempts/verified", hands, again).value().outcome,
               DecisionOutcome::replayed);
  PCP_CHECK_EQ(hands.issued, 1);
  PCP_CHECK(again.attempt == first.attempt);
  PCP_CHECK_EQ(again.final_state, AttemptState::verified);
  PCP_CHECK(again.command_issued);
  PCP_CHECK(again.acknowledged);
  PCP_CHECK(again.effect_observed);
  PCP_CHECK(again.verified);
}

PCP_TEST(a_command_the_adapter_refused_is_recorded_as_failed) {
  auto fixture = Fixture::create("contract-attempts-refused");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  // The reason of an adapter can have any length and is cut between two characters.
  std::string reason(use.limits().max_text_field_bytes - 1, 'x');
  for (int index = 0; index < 2000; ++index) {
    reason += "\xC3\xA9";
  }
  int round = 0;
  for (const std::string& message : {std::string("no path to the breaker"), reason}) {
    Hands hands;
    hands.on_issue = [&message](const IssuedCommand&) -> Result<Acknowledgement> {
      return Error(ErrorCode::indeterminate, message);
    };
    ActuationOutcome outcome;
    const auto decision =
        actuate(use, "attempts/refused/" + std::to_string(round++), hands, outcome);
    PCP_CHECK(decision.has_value());
    PCP_CHECK_EQ(outcome.final_state, AttemptState::effect_failed);
    PCP_CHECK(!outcome.command_issued);
    PCP_CHECK_EQ(hands.observed, 0);
    const FacilitySnapshot after = use.snapshot().value();
    const AttemptRecord* record = record_of(after, outcome.attempt);
    PCP_CHECK(record != nullptr);
    PCP_CHECK_EQ(record->state, AttemptState::effect_failed);
    PCP_CHECK(record->effect.has_value());
    const std::string& detail = record->effect->detail;
    PCP_CHECK(!detail.empty() && message.compare(0, detail.size(), detail) == 0);
    PCP_CHECK((static_cast<unsigned char>(detail.back()) & 0xC0u) != 0xC0u);
  }
  PCP_CHECK_EQ(use.plane().status().value().open_attempt_count, std::size_t{0});
}

PCP_TEST(a_command_is_recorded_as_issued_before_it_leaves) {
  auto fixture = Fixture::create("contract-attempts-issued-first");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  Hands hands;
  AttemptState seen = AttemptState::authorized;
  hands.on_issue = [&](const IssuedCommand& command) {
    seen = record_of(use.snapshot().value(), command.attempt)->state;
    return hands.actor().issue(command);
  };
  ActuationOutcome outcome;
  PCP_CHECK_EQ(actuate(use, "attempts/issued-first", hands, outcome).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(seen, AttemptState::issued);
  PCP_CHECK(outcome.verified);
}

PCP_TEST(a_command_that_cannot_be_recorded_never_reaches_the_adapter) {
  AfterRevision observer;
  EngineOptions options;
  options.commit_observer = &observer;
  auto fixture = Fixture::create("contract-attempts-unrecorded", options);
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  // Once the authorization is published, something that is not a file takes the place of
  // the generation behind it.
  observer.revision = StateRevision(use.snapshot().value().revision().value() + 1);
  const std::filesystem::path obstacle =
      from_utf8(use.root()) /
      state_file_name(StateRevision(observer.revision.value() + 1));
  observer.action = [&obstacle]() { std::filesystem::create_directory(obstacle); };
  Hands hands;
  ActuationOutcome outcome;
  static_cast<void>(actuate(use, "attempts/unrecorded", hands, outcome));
  std::filesystem::remove(obstacle);
  PCP_CHECK(!outcome.attempt.is_zero());
  PCP_CHECK_EQ(record_of(use.snapshot().value(), outcome.attempt)->state,
               AttemptState::authorized);
  PCP_CHECK_EQ(hands.issued, 0);
  PCP_CHECK(!outcome.command_issued);
}

PCP_TEST(an_adapter_that_throws_is_a_failed_call_and_not_an_exception) {
  auto fixture = Fixture::create("contract-attempts-throwing");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 8).value().outcome,
               DecisionOutcome::accepted);
  const AttemptState reached[] = {AttemptState::issued, AttemptState::acknowledged,
                                  AttemptState::effect_observed};
  for (int stage = 0; stage < 3; ++stage) {
    Hands hands;
    if (stage == 0) {
      hands.on_issue = [](const IssuedCommand&) -> Result<Acknowledgement> {
        throw std::runtime_error("the link broke");
      };
    } else if (stage == 1) {
      hands.on_observe = [](const IssuedCommand&) -> Result<ObservedEffect> {
        throw std::runtime_error("the link broke");
      };
    } else {
      hands.on_verify = [](const IssuedCommand&,
                           const ObservedEffect&) -> Result<VerificationReport> { throw 7; };
    }
    ActuationOutcome outcome;
    const auto decision =
        actuate(use, "attempts/throwing/" + std::to_string(stage), hands, outcome);
    PCP_CHECK(decision.has_value());
    PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
    const FacilitySnapshot after = use.snapshot().value();
    const AttemptRecord* record = record_of(after, outcome.attempt);
    PCP_CHECK(record != nullptr);
    PCP_CHECK_EQ(record->state, reached[stage]);
    PCP_CHECK_EQ(outcome.final_state, record->state);
    PCP_CHECK(!outcome.verified);
    PCP_CHECK(!outcome.detail.empty());
  }
}

PCP_TEST(an_acknowledgement_of_another_command_is_not_this_one) {
  auto fixture = Fixture::create("contract-attempts-other-command");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  Hands hands;
  hands.on_issue = [&hands](const IssuedCommand& command) {
    IssuedCommand earlier = command;
    earlier.revision = StateRevision(1);
    earlier.command_digest = command_digest(earlier);
    return hands.actor().issue(earlier);
  };
  ActuationOutcome outcome;
  PCP_CHECK(actuate(use, "attempts/other-command", hands, outcome).has_value());
  const FacilitySnapshot after = use.snapshot().value();
  const AttemptRecord* record = record_of(after, outcome.attempt);
  PCP_CHECK(record != nullptr);
  PCP_CHECK(!record->acknowledgement.has_value());
  PCP_CHECK_EQ(record->state, AttemptState::issued);
  PCP_CHECK(outcome.command_issued);
  PCP_CHECK(!outcome.acknowledged);
  PCP_CHECK(!outcome.verified);
}

PCP_TEST(an_adapter_can_use_the_control_plane_while_it_works) {
  auto fixture = Fixture::create("contract-attempts-calls-back");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  Hands hands;
  int noted = 0;
  const auto note = [&](const std::string& name) {
    const auto recorded = use.plane().record_interlock(
        use.lease(), advisory(use, name), use.request("attempts/note/" + name).value());
    noted += recorded.has_value() && recorded.value().outcome == DecisionOutcome::accepted;
  };
  hands.on_issue = [&](const IssuedCommand& command) {
    note("issuing");
    return hands.actor().issue(command);
  };
  hands.on_observe = [&](const IssuedCommand& command) {
    note("observing");
    return hands.actor().observe(command);
  };
  hands.on_verify = [&](const IssuedCommand& command, const ObservedEffect& effect) {
    note("verifying");
    return hands.verifier().verify(command, effect);
  };
  ActuationOutcome outcome;
  PCP_CHECK(actuate(use, "attempts/calls-back", hands, outcome).has_value());
  PCP_CHECK_EQ(noted, 3);
  PCP_CHECK(outcome.verified);
  PCP_CHECK_EQ(use.snapshot().value().interlocks().size(), std::size_t{3});
}

PCP_TEST(a_fact_that_comes_too_late_is_not_reported_as_recorded) {
  auto fixture = Fixture::create("contract-attempts-late");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  // The attempt is cancelled while the command is on its way.
  Hands hands;
  hands.on_issue = [&](const IssuedCommand& command) {
    static_cast<void>(use.plane().cancel_attempt(
        use.lease(), command.attempt, use.request("attempts/late/cancel").value()));
    return hands.actor().issue(command);
  };
  ActuationOutcome outcome;
  PCP_CHECK(actuate(use, "attempts/late", hands, outcome).has_value());
  PCP_CHECK_EQ(record_of(use.snapshot().value(), outcome.attempt)->state,
               AttemptState::cancelled);
  PCP_CHECK_EQ(outcome.final_state, AttemptState::cancelled);
  PCP_CHECK(!outcome.acknowledged);
  PCP_CHECK(!outcome.verified);
  PCP_CHECK_EQ(hands.observed, 0);

  // The writer authority is gone when the acknowledgement arrives.
  Hands orphan;
  orphan.on_issue = [&](const IssuedCommand& command) {
    static_cast<void>(use.plane().release_writer(use.lease()));
    return orphan.actor().issue(command);
  };
  ActuationOutcome lost;
  PCP_CHECK(actuate(use, "attempts/orphan", orphan, lost).has_value());
  PCP_CHECK_EQ(record_of(use.snapshot().value(), lost.attempt)->state, AttemptState::issued);
  PCP_CHECK_EQ(lost.final_state, AttemptState::issued);
  PCP_CHECK(lost.command_issued);
  PCP_CHECK(!lost.acknowledged);
}

PCP_TEST(a_retry_behind_the_replay_window_records_an_attempt_of_its_own) {
  EngineOptions options;
  options.limits.max_replay_records = 5;
  auto fixture = Fixture::create("contract-attempts-window", options);
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 4).value().outcome,
               DecisionOutcome::accepted);
  // The first actuation leaves five records and the adapter publishes a sixth one. The
  // authorization is the oldest and is retired, the records of its steps are still there.
  Hands hands;
  hands.on_issue = [&](const IssuedCommand& command) {
    if (hands.issued == 1) {
      static_cast<void>(use.plane().record_interlock(
          use.lease(), advisory(use, "note"), use.request("attempts/window/note").value()));
    }
    return hands.actor().issue(command);
  };
  ActuationOutcome first;
  PCP_CHECK_EQ(actuate(use, "attempts/window", hands, first).value().outcome,
               DecisionOutcome::accepted);
  ActuationOutcome second;
  PCP_CHECK_EQ(actuate(use, "attempts/window", hands, second).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK(second.attempt != first.attempt);
  PCP_CHECK_EQ(hands.issued, 2);
  PCP_CHECK(second.verified);
  PCP_CHECK_EQ(record_of(use.snapshot().value(), second.attempt)->state,
               AttemptState::verified);
}

PCP_TEST_MAIN("test_contract_attempts")
