// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// apply_transition: what every kind refuses, that a refusal changes nothing, that a
// payload says the same to its encoder and its decoder, and that the logged payload
// reproduces the publication.

#include <cstdint>
#include <string>
#include <vector>

#include "contract/transition_kit.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_kit;
using namespace pcp_test;

namespace {

#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
constexpr int kSequences = 3;
#else
constexpr int kSequences = 12;
#endif

// Brings a fresh attempt into the given state. Empty when it worked.
std::string bring_attempt_to(Model& model, AttemptId attempt, AttemptState target) {
  std::vector<AttemptEventKind> path;
  switch (target) {
    case AttemptState::authorized:
      break;
    case AttemptState::issued:
      path = {AttemptEventKind::issued};
      break;
    case AttemptState::acknowledged:
      path = {AttemptEventKind::issued, AttemptEventKind::acknowledged};
      break;
    case AttemptState::effect_observed:
      path = {AttemptEventKind::issued, AttemptEventKind::acknowledged,
              AttemptEventKind::effect_observed};
      break;
    case AttemptState::verified:
      path = {AttemptEventKind::issued, AttemptEventKind::acknowledged,
              AttemptEventKind::effect_observed, AttemptEventKind::verification_passed};
      break;
    case AttemptState::cancelled:
      path = {AttemptEventKind::cancelled};
      break;
    case AttemptState::superseded:
      path = {AttemptEventKind::superseded};
      break;
    case AttemptState::effect_failed:
      path = {AttemptEventKind::issued, AttemptEventKind::effect_failed};
      break;
    case AttemptState::verification_failed:
      path = {AttemptEventKind::issued, AttemptEventKind::acknowledged,
              AttemptEventKind::verification_failed};
      break;
    case AttemptState::refused:
      return "no transition leads to refused";
  }
  for (const AttemptEventKind event : path) {
    const AttemptStep& step = attempt_step(event);
    const Status applied = model.progress(step.kind, event_of(attempt, event, step.result));
    if (!applied.ok()) {
      return applied.describe();
    }
  }
  return std::string();
}

// The attempt life cycle of attempt.hpp, written down independently.
bool event_is_legal(AttemptState from, AttemptEventKind event) {
  switch (from) {
    case AttemptState::authorized:
      return event == AttemptEventKind::issued || event == AttemptEventKind::cancelled ||
             event == AttemptEventKind::superseded;
    case AttemptState::issued:
      return event == AttemptEventKind::acknowledged ||
             event == AttemptEventKind::effect_failed ||
             event == AttemptEventKind::cancelled || event == AttemptEventKind::superseded;
    case AttemptState::acknowledged:
      return event == AttemptEventKind::effect_observed ||
             event == AttemptEventKind::effect_failed ||
             event == AttemptEventKind::verification_failed ||
             event == AttemptEventKind::cancelled || event == AttemptEventKind::superseded;
    case AttemptState::effect_observed:
      return event == AttemptEventKind::verification_passed ||
             event == AttemptEventKind::verification_failed ||
             event == AttemptEventKind::cancelled || event == AttemptEventKind::superseded;
    default:
      return false;
  }
}

const std::vector<AttemptState>& reachable_states() {
  static const std::vector<AttemptState> states = {
      AttemptState::authorized, AttemptState::issued,        AttemptState::acknowledged,
      AttemptState::effect_observed, AttemptState::verified, AttemptState::cancelled,
      AttemptState::superseded, AttemptState::effect_failed, AttemptState::verification_failed};
  return states;
}

}  // namespace

PCP_TEST(a_transition_kind_outside_the_vocabulary_is_refused) {
  for (const int ordinal : {0, 22, 99, 255}) {
    Model model;
    PCP_CHECK(model.bootstrap().ok());
    const StateRevision revision = model.state.revision();
    const Status applied =
        model.apply(static_cast<TransitionKind>(ordinal), Bytes{}, key_of("unknown"));
    PCP_CHECK_MSG(!applied.ok(), "kind " + std::to_string(ordinal) + " was published");
    PCP_CHECK(model.state.revision() == revision);
    PCP_CHECK_MSG(model.violation.empty(), model.violation);
  }
}

PCP_TEST(a_committed_key_is_never_committed_again) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  const IdempotencyKey key = key_of("one-operation");
  PCP_CHECK(model.record(interlock_of("first"), key).ok());
  const CommittedOperation first = *model.state.find_operation(key);

  PCP_CHECK(!model.record(commitment_of("second", 10), key).ok());
  PCP_CHECK(!model.move(OperatingMode::degraded, {}, key).ok());
  PCP_CHECK(!model.authorize("one-operation").ok());
  PCP_CHECK(model.state.commitments().empty());
  PCP_CHECK_EQ(model.state.mode(), OperatingMode::normal);
  const CommittedOperation* kept = model.state.find_operation(key);
  PCP_CHECK(kept != nullptr);
  PCP_CHECK(kept->revision == first.revision);
  PCP_CHECK_EQ(kept->kind, TransitionKind::interlock_recorded);
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_attempt_transition_records_the_event_its_kind_names) {
  for (const AttemptState from : reachable_states()) {
    for (const AttemptStep& named_step : attempt_steps()) {
      for (const AttemptStep& recorded : attempt_steps()) {
        if (named_step.kind == recorded.kind) {
          continue;
        }
        Model model;
        PCP_CHECK(model.bootstrap().ok());
        PCP_CHECK(model.authorize("attempt").ok());
        const std::string failure = bring_attempt_to(model, AttemptId(1), from);
        PCP_CHECK_MSG(failure.empty(), failure);
        const Status applied = model.progress(
            named_step.kind, event_of(AttemptId(1), recorded.event, recorded.result));
        PCP_CHECK_MSG(!applied.ok(), std::string(to_string(named_step.kind)) + " recorded " +
                                         std::string(to_string(recorded.event)));
        PCP_CHECK_EQ(model.state.find_attempt(AttemptId(1))->state, from);
        PCP_CHECK_MSG(model.violation.empty(), model.violation);
      }
    }
  }
}

PCP_TEST(an_attempt_moves_only_along_its_life_cycle) {
  for (const AttemptState from : reachable_states()) {
    for (const AttemptStep& step : attempt_steps()) {
      Model model;
      PCP_CHECK(model.bootstrap().ok());
      PCP_CHECK(model.authorize("attempt").ok());
      const std::string failure = bring_attempt_to(model, AttemptId(1), from);
      PCP_CHECK_MSG(failure.empty(), failure);
      const std::size_t events = model.state.find_attempt(AttemptId(1))->events.size();
      const Status applied =
          model.progress(step.kind, event_of(AttemptId(1), step.event, step.result));
      const bool legal = event_is_legal(from, step.event);
      PCP_CHECK_MSG(applied.ok() == legal, std::string(to_string(from)) + " with " +
                                               std::string(to_string(step.event)));
      const AttemptRecord* attempt = model.state.find_attempt(AttemptId(1));
      PCP_CHECK_EQ(attempt->state, legal ? step.result : from);
      PCP_CHECK_EQ(attempt->events.size(), events + (legal ? 1 : 0));
      PCP_CHECK_MSG(model.violation.empty(), model.violation);
    }
  }
}

PCP_TEST(a_verification_report_cannot_contradict_the_recorded_event) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.authorize("attempt").ok());
  PCP_CHECK(bring_attempt_to(model, AttemptId(1), AttemptState::effect_observed).empty());

  AttemptTransitionPayload passed =
      event_of(AttemptId(1), AttemptEventKind::verification_passed, AttemptState::verified);
  passed.verification->matches_intent = false;
  PCP_CHECK(!model.progress(TransitionKind::attempt_verified, passed).ok());

  AttemptTransitionPayload failed =
      event_of(AttemptId(1), AttemptEventKind::verification_failed,
               AttemptState::verification_failed);
  failed.verification->matches_intent = true;
  PCP_CHECK(!model.progress(TransitionKind::attempt_verification_failed, failed).ok());

  PCP_CHECK_EQ(model.state.find_attempt(AttemptId(1))->state, AttemptState::effect_observed);
  passed.verification->matches_intent = true;
  PCP_CHECK(model.progress(TransitionKind::attempt_verified, passed).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_acknowledgement_refers_to_the_command_that_was_issued) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.authorize("attempt").ok());
  PCP_CHECK(bring_attempt_to(model, AttemptId(1), AttemptState::issued).empty());

  AttemptTransitionPayload payload =
      event_of(AttemptId(1), AttemptEventKind::acknowledged, AttemptState::acknowledged);
  payload.acknowledgement->command_digest = digest_of("another command");
  payload.payload_digest = payload.acknowledgement->command_digest;
  PCP_CHECK(!model.progress(TransitionKind::attempt_acknowledged, payload).ok());
  PCP_CHECK_EQ(model.state.find_attempt(AttemptId(1))->state, AttemptState::issued);
  PCP_CHECK(!model.state.find_attempt(AttemptId(1))->acknowledgement.has_value());

  payload.acknowledgement->command_digest = digest_of("command");
  PCP_CHECK(model.progress(TransitionKind::attempt_acknowledged, payload).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_attempt_is_authorized_without_evidence_of_an_execution) {
  for (int field = 0; field < 3; ++field) {
    Model model;
    PCP_CHECK(model.bootstrap().ok());
    AttemptAuthorizedPayload payload = model.attempt_of("attempt");
    if (field == 0) {
      payload.attempt.acknowledgement =
          event_of(AttemptId(1), AttemptEventKind::acknowledged, AttemptState::acknowledged)
              .acknowledgement;
    } else if (field == 1) {
      payload.attempt.effect =
          event_of(AttemptId(1), AttemptEventKind::effect_observed,
                   AttemptState::effect_observed)
              .effect;
    } else {
      payload.attempt.verification =
          event_of(AttemptId(1), AttemptEventKind::verification_passed, AttemptState::verified)
              .verification;
    }
    PCP_CHECK_MSG(!model.authorize(payload, payload.attempt.key).ok(),
                  "field " + std::to_string(field));
    PCP_CHECK(model.state.attempts().empty());
    PCP_CHECK_MSG(model.violation.empty(), model.violation);
  }
}

PCP_TEST(an_attempt_is_committed_under_its_own_key) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  const AttemptAuthorizedPayload payload = model.attempt_of("attempt");
  // Without the key no retry could be answered although the attempt says it can.
  PCP_CHECK(!model.authorize(payload, IdempotencyKey{}).ok());
  PCP_CHECK(!model.authorize(payload, key_of("another")).ok());
  PCP_CHECK(model.state.attempts().empty());
  PCP_CHECK(model.authorize(payload, payload.attempt.key).ok());
  PCP_CHECK(model.state.find_attempt_by_key(payload.attempt.key) != nullptr);
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(every_policy_the_limits_allow_can_be_put_in_force) {
  auto fixture = Fixture::create("transitions-full-policy");
  PCP_CHECK(fixture.has_value());
  const PowerPolicy policy =
      policy_of(2, fixture.value().limits().max_policy_rules, std::string(200, 'x'));
  auto request = fixture.value().request("transitions/full-policy");
  PCP_CHECK(request.has_value());
  auto bound =
      fixture.value().plane().rebind_policy(fixture.value().lease(), policy, request.value());
  PCP_CHECK(bound.has_value());
  PCP_CHECK_EQ(bound.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(fixture.value().snapshot().value().policy().rules().size(),
               fixture.value().limits().max_policy_rules);
  const std::string root = fixture.value().root();
  fixture.value().close();
  auto reopened = ControlPlane::open(root, StoreOpenMode::read_only, EngineOptions{});
  PCP_CHECK(reopened.has_value());
  PCP_CHECK(reopened.value().snapshot().value().policy().digest() == policy.digest());
  auto replay = reopened.value().verify_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
}

PCP_TEST(every_record_the_limits_allow_fits_a_transition) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  const std::string longest(64, 'n');
  std::vector<ActionTargetId> targets;
  for (std::size_t index = 0; index < model.limits.max_scope_targets; ++index) {
    std::string name = longest;
    const std::string number = std::to_string(index);
    name.replace(0, number.size(), number);
    targets.push_back(named<ActionTargetId>(name));
  }
  const std::string text(model.limits.max_text_field_bytes, 't');

  std::vector<EvidenceRef> references;
  for (std::size_t index = 0; index < model.limits.max_evidence_bindings; ++index) {
    EvidenceRef reference;
    reference.source = named<EvidenceSourceId>(targets[index].view());
    references.push_back(reference);
  }
  const EvidenceBinding evidence =
      EvidenceBinding::create(std::move(references), model.limits).value();
  PCP_CHECK_MSG(model.bind(evidence).ok(), "evidence");

  Interlock interlock = interlock_of(longest);
  interlock.scope_targets = targets;
  interlock.explanation = text;
  PCP_CHECK_MSG(model.record(interlock).ok(), "interlock");

  ProtectedObligation obligation = obligation_of(longest);
  obligation.scope_targets = targets;
  obligation.description = text;
  obligation.state = ObligationState::suspended;
  obligation.suspension = suspension_of(longest).record;
  obligation.suspension->reason = text;
  PCP_CHECK_MSG(model.record(obligation).ok(), "obligation");

  CapacityCommitment commitment = commitment_of(longest, 1);
  commitment.targets = targets;
  PCP_CHECK_MSG(model.record(commitment).ok(), "commitment");

  PermissionGrant grant = model.grant_of({ActionKind::open_breaker}, {}, 1);
  grant.targets.assign(targets.begin(),
                       targets.begin() + static_cast<std::ptrdiff_t>(
                                             model.limits.max_permission_scope_targets));
  PCP_CHECK_MSG(model.grant(grant).ok(), "permission");

  PCP_CHECK_MSG(model.rebind(policy_of(1, model.limits.max_policy_rules, text)).ok(), "policy");
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(large_payloads_do_not_let_the_log_outgrow_its_old_size) {
  Model model;
  model.limits.max_transition_log_entries = 8;
  PCP_CHECK(model.bootstrap().ok());
  const std::size_t bound =
      model.limits.max_transition_log_entries * model.limits.max_text_field_bytes * 16;
  for (std::uint64_t revision = 1; revision <= 20; ++revision) {
    const std::size_t rules = revision % 3 == 0 ? 256 : 40;
    PCP_CHECK(model.rebind(policy_of(revision, rules, std::string(100, 'x'))).ok());
    PCP_CHECK_MSG(model.violation.empty(), model.violation);
    const std::vector<TransitionLogEntry>& log = model.state.transition_log();
    PCP_CHECK(!log.empty());
    // Replay needs the newest entry, whatever its size.
    PCP_CHECK(log.back().revision == model.state.revision());
    std::size_t bytes = 0;
    for (const TransitionLogEntry& entry : log) {
      bytes += entry.payload.size();
    }
    PCP_CHECK(log.size() == 1 || bytes <= bound);
  }
  // Ordinary entries are held by their number alone.
  for (int index = 0; index < 10; ++index) {
    PCP_CHECK(model.record(interlock_of("interlock-" + std::to_string(index))).ok());
  }
  PCP_CHECK_EQ(model.state.transition_log().size(), std::size_t{8});
}

// Random sequences of every kind, valid and invalid. A refusal changes nothing (the kit
// checks it), counters advance as documented, and the logged payload reproduces every
// publication from the one before it.
PCP_TEST(random_transitions_advance_once_and_replay_from_their_log) {
  for (int sequence = 0; sequence < kSequences; ++sequence) {
    SeededRandom random(9000 + static_cast<std::uint64_t>(sequence));
    Model model;
    model.limits.max_attempts = 1 + random.below(5);
    model.limits.max_replay_records = random.below(6);
    model.limits.max_transition_log_entries = 1 + random.below(6);
    model.limits.max_mode_history = 1 + random.below(3);
    model.limits.max_permissions = 1 + random.below(4);
    PCP_CHECK(model.bootstrap().ok());
    std::uint64_t accepted = 0;
    for (int step = 0; step < 250; ++step) {
      const FacilityState before = model.state;
      const IdempotencyKey key =
          random.below(3) == 0
              ? IdempotencyKey{}
              : key_of("key-" + std::to_string(random.below(3) == 0
                                                   ? random.below(50)
                                                   : 1000 + static_cast<std::uint64_t>(step)));
      const std::string id = "item-" + std::to_string(random.below(4));
      Status applied = Status::success();
      switch (random.below(12)) {
        case 0: {
          const auto target = static_cast<OperatingMode>(1 + random.below(6));
          std::vector<ObligationSuspension> suspensions;
          for (std::uint64_t index = 0; index < random.below(4); ++index) {
            suspensions.push_back(suspension_of("item-" + std::to_string(random.below(4))));
          }
          applied = model.move(target, std::move(suspensions), key);
          break;
        }
        case 1:
          applied = model.bind(evidence_of(random.below(3), random.below(3)), key);
          break;
        case 2:
          applied = model.record(interlock_of(id), key);
          break;
        case 3:
          applied = model.remove(TransitionKind::interlock_removed, id, key);
          break;
        case 4:
          applied = model.record(obligation_of(id, random.below(2) == 0), key);
          break;
        case 5:
          applied = model.remove(TransitionKind::obligation_removed, id, key);
          break;
        case 6:
          applied = random.below(2) == 0
                        ? model.record(commitment_of(id, random.below(100)), key)
                        : model.remove(TransitionKind::commitment_removed, id, key);
          break;
        case 7: {
          PermissionGrant grant = model.grant_of(
              {static_cast<ActionKind>(1 + random.below(3))},
              {"bus-" + std::to_string(random.below(3))},
              static_cast<std::uint32_t>(random.below(3)));
          if (random.below(5) == 0) {
            grant.id = PermissionId(1);
          }
          applied = model.grant(grant, key);
          break;
        }
        case 8:
          applied = model.retire(
              PermissionId(random.below(model.state.next_permission_id().value() + 1)),
              static_cast<PermissionState>(1 + random.below(4)), key);
          break;
        case 9:
          applied = model.rebind(
              policy_of(model.state.policy_revision().value() + random.below(2)), key);
          break;
        case 10: {
          const PermissionId permission(
              random.below(2) == 0 ? 0 : random.below(model.state.next_permission_id().value()));
          const std::string name = "attempt-" + std::to_string(step);
          applied = model.authorize(name, permission);
          break;
        }
        default: {
          const AttemptStep& event = attempt_steps()[random.below(attempt_steps().size())];
          applied = model.progress(
              event.kind,
              event_of(AttemptId(random.below(model.state.next_attempt_id().value() + 1)),
                       event.event, event.result),
              key);
          break;
        }
      }
      const std::string where =
          "sequence " + std::to_string(sequence) + " step " + std::to_string(step);
      PCP_CHECK_MSG(model.violation.empty(), where + ": " + model.violation);
      if (!applied.ok()) {
        continue;
      }
      ++accepted;
      const FacilityState& after = model.state;
      const TransitionLogEntry& entry = after.transition_log().back();
      PCP_CHECK_MSG(after.revision().value() == before.revision().value() + 1, where);
      PCP_CHECK_MSG(after.tick().value() == before.tick().value() + 1, where);
      PCP_CHECK_MSG(after.generation().value() ==
                        before.generation().value() +
                            (entry.kind == TransitionKind::mode_transition ? 1 : 0),
                    where);
      PCP_CHECK_MSG(entry.previous_state_digest == before.canonical_digest(), where);
      PCP_CHECK_MSG(after.next_attempt_id() >= before.next_attempt_id(), where);
      PCP_CHECK_MSG(after.next_permission_id() >= before.next_permission_id(), where);
      if (!entry.key.is_zero() && model.limits.max_replay_records > 0) {
        const CommittedOperation* operation = after.find_operation(entry.key);
        PCP_CHECK_MSG(operation != nullptr, where);
        PCP_CHECK_MSG(operation->kind == entry.kind && operation->revision == entry.revision &&
                          operation->generation == entry.generation &&
                          operation->tick == entry.tick,
                      where);
      }
      TransitionRecord record;
      record.kind = entry.kind;
      record.key = entry.key;
      record.payload = entry.payload;
      FacilityState replayed = before;
      PCP_CHECK_MSG(apply_transition(replayed, record, model.limits).ok(), where);
      PCP_CHECK_MSG(replayed.encode(model.limits) == after.encode(model.limits), where);
    }
    PCP_CHECK(accepted > 40);
  }
}

PCP_TEST_MAIN("test_contract_transitions")
