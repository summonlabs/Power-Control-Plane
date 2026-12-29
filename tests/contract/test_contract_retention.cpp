// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// Bounded retention: attempts, committed operations, history and log under limits of
// zero, one and a few, and what deterministic replay makes of them.

#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "contract/transition_kit.hpp"
#include "fixture.hpp"
#include "src/detail/state_editor.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace power_control_plane::detail;
using namespace pcp_kit;
using namespace pcp_test;

namespace {

// Deterministic replay of one published transition. True for libraries without it.
template <class State>
bool replays(const State& before, const TransitionRecord& record, const State& published,
             const Limits& limits) {
  State replayed = before;
  if constexpr (requires { replay_transition(replayed, record, published, limits); }) {
    return replay_transition(replayed, record, published, limits).ok() &&
           replayed.encode(Limits::defaults()) == published.encode(Limits::defaults());
  } else {
    return true;
  }
}

TransitionRecord last_record(const FacilityState& state) {
  const TransitionLogEntry& entry = state.transition_log().back();
  TransitionRecord record;
  record.kind = entry.kind;
  record.key = entry.key;
  record.payload = entry.payload;
  return record;
}

}  // namespace

PCP_TEST(a_history_bound_of_zero_refuses_a_mode_transition) {
  Model model;
  model.limits.max_mode_history = 0;
  PCP_CHECK(model.bootstrap().ok());
  const Status moved = model.move(OperatingMode::degraded);
  PCP_CHECK(!moved.ok());
  PCP_CHECK_EQ(moved.error().code(), ErrorCode::limit_exceeded);
  PCP_CHECK_EQ(model.state.mode(), OperatingMode::normal);
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_event_bound_of_zero_refuses_an_attempt) {
  Model model;
  model.limits.max_attempt_events = 0;
  PCP_CHECK(model.bootstrap().ok());
  const Status authorized = model.authorize("attempt");
  PCP_CHECK(!authorized.ok());
  PCP_CHECK_EQ(authorized.error().code(), ErrorCode::limit_exceeded);
  PCP_CHECK(model.state.attempts().empty());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(the_largest_attempt_bound_admits_attempts) {
  Model model;
  model.limits.max_attempts = std::numeric_limits<std::size_t>::max();
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.authorize("attempt-1").ok());
  PCP_CHECK(model.authorize("attempt-2").ok());
  PCP_CHECK_EQ(model.state.attempts().size(), std::size_t{2});
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(raised_limits_do_not_make_retained_publications_look_different) {
  EngineOptions options;
  options.limits.max_attempts = 2;
  options.limits.max_replay_records = 3;
  options.limits.max_transition_log_entries = 4;
  options.limits.max_mode_history = 1;
  options.limits.max_permissions = 2;
  auto fixture = Fixture::create("retention-raised", options);
  PCP_CHECK(fixture.has_value());
  PCP_CHECK(fixture.value().transition_to(OperatingMode::degraded).has_value());
  for (int index = 0; index < 3; ++index) {
    auto granted = fixture.value().grant({ActionKind::open_breaker, ActionKind::restore_normal},
                                         {}, 8);
    PCP_CHECK_EQ(granted.value().outcome, DecisionOutcome::accepted);
  }
  for (int index = 0; index < 2; ++index) {
    auto intent = fixture.value().intent("open-" + std::to_string(index),
                                         ActionKind::open_breaker, "bus-a");
    auto decision =
        fixture.value().authorize(intent.value(), "retention/" + std::to_string(index));
    PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
  }
  PCP_CHECK_EQ(fixture.value().transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::accepted);
  auto intent = fixture.value().intent("open-last", ActionKind::open_breaker, "bus-a");
  PCP_CHECK_EQ(fixture.value().authorize(intent.value(), "retention/last").value().outcome,
               DecisionOutcome::accepted);
  auto with_old_limits = fixture.value().plane().verify_replay();
  PCP_CHECK(with_old_limits.has_value());
  PCP_CHECK_MSG(with_old_limits.value().ok, with_old_limits.value().detail);
  const std::string root = fixture.value().root();
  fixture.value().close();

  // README: an operator who needs a longer replay window must raise the limits.
  auto raised = ControlPlane::open(root, StoreOpenMode::read_only, EngineOptions{});
  PCP_CHECK(raised.has_value());
  auto replay = raised.value().verify_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
  PCP_CHECK(replay.value().steps_checked >= 6);
}

PCP_TEST(a_publication_of_an_earlier_release_still_replays) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.record(obligation_of("life-safety")).ok());
  const FacilityState before = model.state;

  // The first release accepted this one; apply_transition now refuses it.
  CanonicalWriter writer;
  PCP_CHECK(encode_obligation(writer, obligation_of("life-safety", false), model.limits).ok());
  TransitionRecord record;
  record.kind = TransitionKind::obligation_recorded;
  record.payload = writer.take();

  // What the first release published, put together by hand.
  FacilityState published = before;
  StateEditor editor(published);
  editor.mutable_obligation(named<ObligationId>("life-safety"))->continuity_required = false;
  editor.tick() = LogicalTick(before.tick().value() + 1);
  editor.revision() = StateRevision(before.revision().value() + 1);
  TransitionLogEntry entry;
  entry.generation = before.generation();
  entry.revision = editor.revision();
  entry.kind = record.kind;
  entry.previous_state_digest = before.canonical_digest();
  entry.tick = editor.tick();
  entry.payload = record.payload;
  editor.transition_log().push_back(entry);
  PCP_CHECK(replays(before, record, published, model.limits));
}

PCP_TEST(an_attempt_and_its_operation_agree_about_replay_under_small_limits) {
  for (std::size_t attempts = 1; attempts <= 4; ++attempts) {
    for (std::size_t operations = 0; operations <= 4; ++operations) {
      Model model;
      model.limits.max_attempts = attempts;
      model.limits.max_replay_records = operations;
      model.limits.max_transition_log_entries = 1 + (attempts + operations) % 3;
      model.limits.max_mode_history = 1 + operations % 2;
      PCP_CHECK(model.bootstrap().ok());
      SeededRandom random(100 * attempts + operations + 1);
      std::uint64_t committed = 0;
      std::uint64_t authorized = 0;
      for (int step = 0; step < 40; ++step) {
        const FacilityState before = model.state;
        const std::string name = "step-" + std::to_string(step);
        const std::uint64_t choice = random.below(5);
        Status applied = Status::success();
        if (choice == 0) {
          applied = model.record(commitment_of("commitment", 5), key_of(name));
        } else if (choice == 1) {
          applied = model.move(model.state.mode() == OperatingMode::degraded
                                   ? OperatingMode::normal
                                   : OperatingMode::degraded,
                               {}, key_of(name));
        } else if (choice == 2 && !model.state.attempts().empty()) {
          applied = model.progress(
              TransitionKind::attempt_cancelled,
              event_of(model.state.attempts().front().id, AttemptEventKind::cancelled,
                       AttemptState::cancelled),
              key_of(name));
        } else {
          applied = model.authorize(name);
          PCP_CHECK(applied.ok());
          // The newest attempt is never the one that makes room.
          PCP_CHECK_EQ(model.state.attempts().back().id.value(), ++authorized);
        }
        if (!applied.ok()) {
          continue;
        }
        ++committed;
        const FacilityState& state = model.state;
        PCP_CHECK(state.attempts().size() <= attempts);
        PCP_CHECK(state.operation_count() <= operations);
        PCP_CHECK_EQ(state.pruned_attempts() + state.attempts().size(), authorized);
        PCP_CHECK_EQ(state.pruned_replay_records() + state.operation_count(), committed);
        PCP_CHECK(!state.transition_log().empty());
        for (const AttemptRecord& attempt : state.attempts()) {
          const CommittedOperation* operation = state.find_operation(attempt.key);
          PCP_CHECK_EQ(attempt.replay_retained, operation != nullptr);
          PCP_CHECK(operation == nullptr || operation->attempt == attempt.id);
        }
        // The largest limits read the same history back as the ones in force.
        PCP_CHECK(replays(before, last_record(state), state, Limits::defaults()));
      }
      PCP_CHECK_MSG(model.violation.empty(), model.violation);
    }
  }
}

PCP_TEST(a_history_of_one_entry_still_tells_when_the_mode_was_entered) {
  Model model;
  model.limits.max_mode_history = 1;
  PCP_CHECK(model.bootstrap().ok());
  for (const OperatingMode target : {OperatingMode::degraded, OperatingMode::emergency,
                                     OperatingMode::isolated, OperatingMode::emergency}) {
    PCP_CHECK(model.move(target).ok());
    PCP_CHECK_EQ(model.state.mode_history().size(), std::size_t{1});
    PCP_CHECK(model.state.last_entry_revision(target) == model.state.revision());
    PCP_CHECK(model.state.last_entry_generation(target) == model.state.generation());
  }
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST_MAIN("test_contract_retention")
