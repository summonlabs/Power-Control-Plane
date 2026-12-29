// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

#ifndef POWER_CONTROL_PLANE_TESTS_CONTRACT_STATE_SAMPLES_HPP
#define POWER_CONTROL_PLANE_TESTS_CONTRACT_STATE_SAMPLES_HPP

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "detail/state_editor.hpp"
#include "power_control_plane/state.hpp"

namespace pcp_test {

template <class Id>
[[nodiscard]] Id id_of(std::string_view text) {
  return Id::parse(text).value();
}

[[nodiscard]] inline power_control_plane::Digest digest_of(std::string_view text) {
  return power_control_plane::sha256(text);
}

[[nodiscard]] inline power_control_plane::IdempotencyKey key_of(std::string_view text) {
  return power_control_plane::IdempotencyKey::derive(text).value();
}

[[nodiscard]] inline power_control_plane::EvidenceRef reference_of(std::string_view source,
                                                                   std::uint64_t generation) {
  using namespace power_control_plane;
  EvidenceRef ref;
  ref.source = id_of<EvidenceSourceId>(source);
  ref.kind = EvidenceKind::ups_device;
  ref.generation = EvidenceGeneration(generation);
  ref.revision = EvidenceRevision(3);
  ref.epoch = ControllerEpoch(4);
  ref.incarnation = ControllerIncarnation::from_parts(5, 6);
  ref.content_digest = digest_of(source);
  return ref;
}

[[nodiscard]] inline power_control_plane::PolicyRule rule_of(std::string_view id,
                                                             std::uint32_t order) {
  using namespace power_control_plane;
  PolicyRule rule;
  rule.id = id_of<RuleId>(id);
  rule.order = order;
  rule.condition.kind = PolicyConditionKind::always;
  rule.effect = PolicyEffect::allow;
  rule.explanation = std::string("rule ") + std::string(id);
  return rule;
}

[[nodiscard]] inline power_control_plane::Interlock interlock_of(std::string_view id,
                                                                 std::string explanation) {
  using namespace power_control_plane;
  Interlock interlock;
  interlock.id = id_of<InterlockId>(id);
  interlock.source = id_of<EvidenceSourceId>("safety-system");
  interlock.severity = InterlockSeverity::advisory;
  interlock.state = InterlockState::cleared;
  interlock.explanation = std::move(explanation);
  return interlock;
}

[[nodiscard]] inline power_control_plane::ProtectedObligation obligation_of(std::string_view id) {
  using namespace power_control_plane;
  ProtectedObligation obligation;
  obligation.id = id_of<ObligationId>(id);
  obligation.authority_source = id_of<EvidenceSourceId>("facility-capacity");
  obligation.authority_reference = id_of<AuthorityReference>("charter-1");
  obligation.description = std::string("obligation ") + std::string(id);
  return obligation;
}

[[nodiscard]] inline power_control_plane::CapacityCommitment commitment_of(std::string_view id) {
  using namespace power_control_plane;
  CapacityCommitment commitment;
  commitment.id = id_of<CapacityCommitmentId>(id);
  commitment.source = id_of<EvidenceSourceId>("facility-capacity");
  commitment.authority_reference = id_of<AuthorityReference>("charter-2");
  commitment.committed_kw = 1200;
  commitment.evidence = reference_of("facility-capacity", 9);
  return commitment;
}

[[nodiscard]] inline power_control_plane::PermissionGrant permission_of(std::uint64_t id) {
  using namespace power_control_plane;
  PermissionGrant grant;
  grant.id = PermissionId(id);
  grant.kinds = {ActionKind::open_breaker};
  grant.issued_generation = ControlGeneration(1);
  grant.expiry_generation = ControlGeneration(9);
  grant.issued_revision = StateRevision(1);
  grant.expiry_revision = StateRevision(90);
  grant.granted_by = id_of<AuthorityReference>("supervisor");
  return grant;
}

// The low three bits of `reports` say which of the three reports the attempt carries.
[[nodiscard]] inline power_control_plane::AttemptRecord attempt_of(std::uint64_t id,
                                                                   unsigned reports) {
  using namespace power_control_plane;
  AttemptRecord attempt;
  attempt.id = AttemptId(id);
  attempt.key = key_of("attempt-" + std::to_string(id));
  attempt.intent.id = id_of<ActionId>("action-" + std::to_string(id));
  attempt.intent.kind = ActionKind::restore_normal;
  attempt.intent.target = id_of<ActionTargetId>("bus-a");
  attempt.intent.planned.generation = ControlGeneration(2);
  attempt.intent.planned.revision = StateRevision(3);
  attempt.intent.planned.policy_revision = PolicyRevision(1);
  attempt.intent.planned.evidence_digest = digest_of("binding");
  attempt.intent.requested_load_kw = 77;
  attempt.state = AttemptState::authorized;
  attempt.authorized_generation = ControlGeneration(2);
  attempt.authorized_revision = StateRevision(4);
  attempt.updated_generation = ControlGeneration(2);
  attempt.updated_revision = StateRevision(5);
  AttemptEvent event;
  event.kind = AttemptEventKind::authorized;
  event.generation = ControlGeneration(2);
  event.revision = StateRevision(4);
  event.tick = LogicalTick(4);
  event.payload_digest = digest_of("event");
  event.detail = "authorized";
  attempt.events.push_back(event);
  if ((reports & 1u) != 0) {
    Acknowledgement acknowledgement;
    acknowledgement.adapter = id_of<AdapterId>("adapter");
    acknowledgement.command_digest = digest_of("command");
    acknowledgement.detail = "acknowledged";
    attempt.acknowledgement = acknowledgement;
  }
  if ((reports & 2u) != 0) {
    ObservedEffect effect;
    effect.adapter = id_of<AdapterId>("adapter");
    effect.observation_digest = digest_of("observation");
    effect.detail = "observed";
    attempt.effect = effect;
  }
  if ((reports & 4u) != 0) {
    VerificationReport report;
    report.verifier = id_of<AdapterId>("verifier");
    report.matches_intent = true;
    report.evidence_digest = digest_of("verification");
    report.detail = "verified";
    attempt.verification = report;
  }
  return attempt;
}

// A state with something in every collection and a value other than the default in every field.
[[nodiscard]] inline power_control_plane::FacilityState full_state() {
  using namespace power_control_plane;
  FacilityState state =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(11, 22));
  power_control_plane::detail::StateEditor editor(state);
  editor.generation() = ControlGeneration(7);
  editor.revision() = StateRevision(40);
  editor.policy_revision() = PolicyRevision(3);
  editor.tick() = LogicalTick(41);
  editor.mode() = OperatingMode::degraded;

  PolicyRule targeted = rule_of("targeted", 20);
  targeted.condition.kind = PolicyConditionKind::target_is;
  targeted.condition.target = id_of<ActionTargetId>("bus-a");
  targeted.condition.evidence_source = id_of<EvidenceSourceId>("power-topology");
  targeted.condition.threshold_kw = 55;
  editor.policy() = PowerPolicy::create(PolicyRevision(3),
                                        {rule_of("last", 30), targeted, rule_of("first", 10)},
                                        Limits::defaults())
                        .value();
  editor.evidence() =
      EvidenceBinding::create({reference_of("ups-b", 2), reference_of("ups-a", 1),
                               reference_of("ups-c", 3)},
                              Limits::defaults())
          .value();

  Interlock scoped = interlock_of("interlock-b", "scoped");
  scoped.severity = InterlockSeverity::critical;
  scoped.state = InterlockState::engaged;
  scoped.declared_generation = ControlGeneration(5);
  scoped.updated_generation = ControlGeneration(6);
  scoped.scope_kinds = {ActionKind::open_breaker, ActionKind::restore_normal};
  scoped.scope_targets = {id_of<ActionTargetId>("bus-a"), id_of<ActionTargetId>("bus-b")};
  editor.interlocks() = {interlock_of("interlock-a", "plain"), scoped};

  SuspensionRecord suspension;
  suspension.authority = id_of<AuthorityReference>("release-1");
  suspension.generation = ControlGeneration(6);
  suspension.tick = LogicalTick(30);
  suspension.reason = "released";
  ProtectedObligation suspended = obligation_of("obligation-b");
  suspended.scope_kinds = {ActionKind::shed_load_group};
  suspended.scope_targets = {id_of<ActionTargetId>("group-1")};
  suspended.state = ObligationState::suspended;
  suspended.continuity_required = false;
  suspended.suspension = suspension;
  ProtectedObligation resumed = obligation_of("obligation-c");
  resumed.suspension = suspension;
  ProtectedObligation without_record = obligation_of("obligation-d");
  without_record.state = ObligationState::suspended;
  editor.obligations() = {obligation_of("obligation-a"), suspended, resumed, without_record};

  CapacityCommitment retired = commitment_of("commitment-b");
  retired.active = false;
  retired.targets = {id_of<ActionTargetId>("group-1")};
  editor.commitments() = {commitment_of("commitment-a"), retired};

  PermissionGrant used = permission_of(2);
  used.targets = {id_of<ActionTargetId>("bus-a")};
  used.policy_revision = PolicyRevision(3);
  used.evidence = editor.evidence();
  used.state = PermissionState::exhausted;
  used.max_uses = 4;
  used.uses = 4;
  used.updated_revision = StateRevision(39);
  editor.permissions() = {permission_of(1), used, permission_of(5)};

  for (unsigned reports = 0; reports < 8; ++reports) {
    editor.attempts().push_back(attempt_of(reports + 1, reports));
  }
  editor.attempts().back().state = AttemptState::verified;
  editor.attempts().back().replay_retained = false;

  for (std::uint64_t number = 0; number < 4; ++number) {
    CommittedOperation operation;
    operation.key = key_of("operation-" + std::to_string(number));
    operation.kind = TransitionKind::attempt_authorized;
    operation.generation = ControlGeneration(6);
    operation.revision = StateRevision(30 + number);
    operation.outcome = DecisionOutcome::accepted;
    operation.attempt = AttemptId(number);
    operation.attempt_state = AttemptState::issued;
    operation.tick = LogicalTick(30 + number);
    editor.operation_index().emplace(operation.key, operation);
  }

  ModeHistoryEntry entry;
  entry.generation = ControlGeneration(2);
  entry.revision = StateRevision(12);
  entry.from = OperatingMode::normal;
  entry.to = OperatingMode::maintenance;
  entry.tick = LogicalTick(12);
  entry.authority = id_of<AuthorityReference>("supervisor");
  editor.mode_history().push_back(entry);
  entry.generation = ControlGeneration(7);
  entry.revision = StateRevision(33);
  entry.from = OperatingMode::maintenance;
  entry.to = OperatingMode::degraded;
  entry.tick = LogicalTick(33);
  editor.mode_history().push_back(entry);

  for (std::uint64_t revision = 38; revision <= 40; ++revision) {
    TransitionLogEntry logged;
    logged.generation = ControlGeneration(7);
    logged.revision = StateRevision(revision);
    logged.kind = TransitionKind::interlock_recorded;
    logged.key = key_of("logged-" + std::to_string(revision));
    logged.previous_state_digest = digest_of("state-" + std::to_string(revision));
    logged.tick = LogicalTick(revision + 1);
    logged.payload = {1, 2, 3, static_cast<std::uint8_t>(revision)};
    editor.transition_log().push_back(logged);
  }
  editor.next_attempt_id() = AttemptId(9);
  editor.next_permission_id() = PermissionId(6);
  editor.pruned_attempts() = 13;
  editor.pruned_replay_records() = 14;
  return state;
}

// The bootstrap of an empty facility, as a transition.
[[nodiscard]] inline power_control_plane::TransitionRecord bootstrap_record(
    const power_control_plane::FacilityState& vacant,
    const power_control_plane::EvidenceBinding& evidence,
    const power_control_plane::Limits& limits) {
  using namespace power_control_plane;
  BootstrapPayload payload;
  payload.facility = vacant.facility();
  payload.incarnation = vacant.incarnation();
  payload.mode = OperatingMode::normal;
  payload.evidence = evidence;
  CanonicalWriter writer;
  TransitionRecord record;
  record.kind = TransitionKind::facility_bootstrap;
  if (encode_bootstrap_payload(writer, payload, limits).ok()) {
    record.payload = writer.take();
  }
  return record;
}

[[nodiscard]] inline power_control_plane::TransitionRecord interlock_record(
    const power_control_plane::Interlock& interlock, const power_control_plane::Limits& limits) {
  using namespace power_control_plane;
  CanonicalWriter writer;
  TransitionRecord record;
  record.kind = TransitionKind::interlock_recorded;
  if (encode_interlock(writer, interlock, limits).ok()) {
    record.payload = writer.take();
  }
  return record;
}

}  // namespace pcp_test

#endif  // POWER_CONTROL_PLANE_TESTS_CONTRACT_STATE_SAMPLES_HPP
