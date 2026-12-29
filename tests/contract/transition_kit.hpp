// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

#ifndef POWER_CONTROL_PLANE_TESTS_CONTRACT_TRANSITION_KIT_HPP
#define POWER_CONTROL_PLANE_TESTS_CONTRACT_TRANSITION_KIT_HPP

// A facility state driven by apply_transition alone, for the suites about transitions.
//
// Model::apply also proves the promise every suite relies on: a refused transition
// leaves the state byte-identical, and an accepted one can be read back with the same
// limits. A violation is kept in Model::violation.

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "power_control_plane/state.hpp"
#include "power_control_plane/transition.hpp"

namespace pcp_kit {

using namespace power_control_plane;

template <class Id>
Id named(std::string_view text) {
  return Id::parse(text).value();
}

inline IdempotencyKey key_of(std::string_view text) {
  return IdempotencyKey::derive(text).value();
}

inline EvidenceBinding evidence_of(std::uint64_t generation, std::size_t sources = 1) {
  std::vector<EvidenceRef> references;
  for (std::size_t index = 0; index < sources; ++index) {
    EvidenceRef reference;
    reference.source = named<EvidenceSourceId>("source-" + std::to_string(index));
    reference.generation = EvidenceGeneration(generation);
    reference.content_digest = sha256_domain("pcp/kit/v1", std::to_string(generation));
    references.push_back(reference);
  }
  return EvidenceBinding::create(std::move(references), Limits::defaults()).value();
}

inline PowerPolicy policy_of(std::uint64_t revision, std::size_t rules = 1,
                             const std::string& explanation = "allowed") {
  std::vector<PolicyRule> list;
  for (std::size_t index = 0; index < rules; ++index) {
    PolicyRule rule;
    rule.id = named<RuleId>("rule-" + std::to_string(index));
    rule.order = static_cast<std::uint32_t>(index);
    rule.effect = PolicyEffect::allow;
    rule.explanation = explanation;
    list.push_back(std::move(rule));
  }
  return PowerPolicy::create(PolicyRevision(revision), std::move(list), Limits::defaults())
      .value();
}

inline Interlock interlock_of(std::string_view id) {
  Interlock interlock;
  interlock.id = named<InterlockId>(id);
  interlock.source = named<EvidenceSourceId>("safety-system");
  interlock.state = InterlockState::engaged;
  return interlock;
}

inline ProtectedObligation obligation_of(std::string_view id, bool continuity = true) {
  ProtectedObligation obligation;
  obligation.id = named<ObligationId>(id);
  obligation.authority_source = named<EvidenceSourceId>("facility-capacity");
  obligation.authority_reference = named<AuthorityReference>("charter");
  obligation.continuity_required = continuity;
  return obligation;
}

inline ObligationSuspension suspension_of(std::string_view id) {
  ObligationSuspension suspension;
  suspension.obligation = named<ObligationId>(id);
  suspension.record.authority = named<AuthorityReference>("incident-commander");
  suspension.record.reason = "released";
  return suspension;
}

inline CapacityCommitment commitment_of(std::string_view id, std::uint64_t kilowatts) {
  CapacityCommitment commitment;
  commitment.id = named<CapacityCommitmentId>(id);
  commitment.source = named<EvidenceSourceId>("power-capacity");
  commitment.authority_reference = named<AuthorityReference>("capacity-grant");
  commitment.committed_kw = kilowatts;
  commitment.evidence.source = commitment.source;
  return commitment;
}

inline Digest digest_of(std::string_view text) { return sha256_domain("pcp/kit/v1", text); }

// The payload of an attempt event with exactly the evidence the event requires.
inline AttemptTransitionPayload event_of(AttemptId attempt, AttemptEventKind event,
                                         AttemptState result) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = event;
  payload.resulting_state = result;
  payload.payload_digest = digest_of("command");
  payload.detail = "kit";
  if (event == AttemptEventKind::acknowledged) {
    Acknowledgement acknowledgement;
    acknowledgement.adapter = named<AdapterId>("adapter-a");
    acknowledgement.command_digest = digest_of("command");
    payload.acknowledgement = acknowledgement;
  }
  if (event == AttemptEventKind::effect_observed || event == AttemptEventKind::effect_failed) {
    ObservedEffect effect;
    effect.adapter = named<AdapterId>("adapter-a");
    effect.observation_digest = digest_of("effect");
    payload.effect = effect;
  }
  if (event == AttemptEventKind::verification_passed ||
      event == AttemptEventKind::verification_failed) {
    VerificationReport report;
    report.verifier = named<AdapterId>("verifier-b");
    report.matches_intent = event == AttemptEventKind::verification_passed;
    report.evidence_digest = digest_of("verification");
    payload.verification = report;
  }
  return payload;
}

struct Model {
  Limits limits;
  FacilityState state = FacilityState::vacant(named<FacilityId>("dc-kit"),
                                              StoreIncarnation::from_parts(7, 9));
  std::string violation;

  Status apply(TransitionKind kind, Bytes payload, IdempotencyKey key = {}) {
    TransitionRecord record;
    record.kind = kind;
    record.key = key;
    record.payload = std::move(payload);
    const Bytes before = state.encode(limits);
    const Status applied = apply_transition(state, record, limits);
    const Bytes after = state.encode(limits);
    if (!applied.ok()) {
      if (!(before == after)) {
        violation = "a refused " + std::string(to_string(kind)) + " changed the state";
      }
      return applied;
    }
    auto decoded = FacilityState::decode(after, limits);
    if (!decoded.has_value()) {
      violation = "an accepted " + std::string(to_string(kind)) +
                  " cannot be read back: " + decoded.error().describe();
    } else if (!(decoded.value().encode(limits) == after)) {
      violation = "an accepted " + std::string(to_string(kind)) + " reads back differently";
    }
    return applied;
  }

  template <class Encode>
  Status encode_and_apply(TransitionKind kind, Encode&& encode, IdempotencyKey key = {}) {
    CanonicalWriter writer;
    const Status encoded = encode(writer);
    if (!encoded.ok()) {
      return encoded;
    }
    return apply(kind, writer.take(), key);
  }

  Status bootstrap(OperatingMode mode = OperatingMode::normal) {
    BootstrapPayload payload;
    payload.facility = state.facility();
    payload.incarnation = state.incarnation();
    payload.mode = mode;
    payload.evidence = evidence_of(1);
    return encode_and_apply(TransitionKind::facility_bootstrap, [&](CanonicalWriter& writer) {
      return encode_bootstrap_payload(writer, payload, limits);
    });
  }

  Status bind(const EvidenceBinding& evidence, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::evidence_rebound, [&](CanonicalWriter& writer) {
      return evidence.encode(writer, limits);
    }, key);
  }

  Status rebind(const PowerPolicy& policy, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::policy_rebound, [&](CanonicalWriter& writer) {
      return policy.encode(writer, limits);
    }, key);
  }

  Status record(const Interlock& value, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::interlock_recorded, [&](CanonicalWriter& writer) {
      return encode_interlock(writer, value, limits);
    }, key);
  }

  Status record(const ProtectedObligation& value, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::obligation_recorded, [&](CanonicalWriter& writer) {
      return encode_obligation(writer, value, limits);
    }, key);
  }

  Status record(const CapacityCommitment& value, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::commitment_recorded, [&](CanonicalWriter& writer) {
      return encode_commitment(writer, value, limits);
    }, key);
  }

  Status remove(TransitionKind kind, std::string_view id, IdempotencyKey key = {}) {
    return encode_and_apply(kind, [&](CanonicalWriter& writer) {
      return encode_identity_payload(writer, id, 64);
    }, key);
  }

  Status move(OperatingMode target, std::vector<ObligationSuspension> suspensions = {},
              IdempotencyKey key = {}) {
    ModeTransitionPayload payload;
    payload.from = state.mode();
    payload.to = target;
    payload.authority = named<AuthorityReference>("operator");
    payload.suspensions = std::move(suspensions);
    return encode_and_apply(TransitionKind::mode_transition, [&](CanonicalWriter& writer) {
      return encode_mode_transition_payload(writer, payload, limits);
    }, key);
  }

  // A grant for the state as it is now, usable for a long time.
  [[nodiscard]] PermissionGrant grant_of(std::vector<ActionKind> kinds,
                                         const std::vector<std::string>& targets,
                                         std::uint32_t uses) const {
    PermissionGrant grant;
    grant.id = state.next_permission_id();
    grant.kinds = std::move(kinds);
    for (const std::string& target : targets) {
      grant.targets.push_back(named<ActionTargetId>(target));
    }
    grant.issued_generation = state.generation();
    grant.expiry_generation = ControlGeneration(state.generation().value() + 1000);
    grant.issued_revision = state.revision();
    grant.expiry_revision = StateRevision(state.revision().value() + 100000);
    grant.policy_revision = state.policy_revision();
    grant.evidence = state.evidence();
    grant.granted_by = named<AuthorityReference>("supervisor");
    grant.max_uses = uses;
    return grant;
  }

  Status grant(const PermissionGrant& value, IdempotencyKey key = {}) {
    return encode_and_apply(TransitionKind::permission_granted, [&](CanonicalWriter& writer) {
      return encode_permission(writer, value, limits);
    }, key);
  }

  Status retire(PermissionId id, PermissionState result, IdempotencyKey key = {}) {
    PermissionRetirePayload payload;
    payload.id = id;
    payload.state = result;
    return encode_and_apply(TransitionKind::permission_retired, [&](CanonicalWriter& writer) {
      return encode_permission_retire_payload(writer, payload, limits);
    }, key);
  }

  [[nodiscard]] AttemptAuthorizedPayload attempt_of(std::string_view key,
                                                    PermissionId permission = {}) const {
    AttemptAuthorizedPayload payload;
    payload.attempt.id = state.next_attempt_id();
    payload.attempt.key = key_of(key);
    payload.attempt.intent.id = named<ActionId>("open");
    payload.attempt.intent.target = named<ActionTargetId>("bus-a");
    payload.permission = permission;
    return payload;
  }

  Status authorize(const AttemptAuthorizedPayload& payload, IdempotencyKey key) {
    return encode_and_apply(TransitionKind::attempt_authorized, [&](CanonicalWriter& writer) {
      return encode_attempt_authorized_payload(writer, payload, limits);
    }, key);
  }

  Status authorize(std::string_view key, PermissionId permission = {}) {
    return authorize(attempt_of(key, permission), key_of(key));
  }

  Status progress(TransitionKind kind, const AttemptTransitionPayload& payload,
                  IdempotencyKey key = {}) {
    return encode_and_apply(kind, [&](CanonicalWriter& writer) {
      return encode_attempt_transition_payload(writer, payload, limits);
    }, key);
  }
};

struct AttemptStep {
  TransitionKind kind;
  AttemptEventKind event;
  AttemptState result;
};

// Every attempt transition with the event it records and the state that event leads to.
inline const std::vector<AttemptStep>& attempt_steps() {
  static const std::vector<AttemptStep> steps = {
      {TransitionKind::attempt_issued, AttemptEventKind::issued, AttemptState::issued},
      {TransitionKind::attempt_acknowledged, AttemptEventKind::acknowledged,
       AttemptState::acknowledged},
      {TransitionKind::attempt_effect_observed, AttemptEventKind::effect_observed,
       AttemptState::effect_observed},
      {TransitionKind::attempt_effect_failed, AttemptEventKind::effect_failed,
       AttemptState::effect_failed},
      {TransitionKind::attempt_verified, AttemptEventKind::verification_passed,
       AttemptState::verified},
      {TransitionKind::attempt_verification_failed, AttemptEventKind::verification_failed,
       AttemptState::verification_failed},
      {TransitionKind::attempt_cancelled, AttemptEventKind::cancelled, AttemptState::cancelled},
      {TransitionKind::attempt_superseded, AttemptEventKind::superseded,
       AttemptState::superseded}};
  return steps;
}

inline const AttemptStep& attempt_step(AttemptEventKind event) {
  for (const AttemptStep& step : attempt_steps()) {
    if (step.event == event) {
      return step;
    }
  }
  return attempt_steps().front();
}

}  // namespace pcp_kit

#endif  // POWER_CONTROL_PLANE_TESTS_CONTRACT_TRANSITION_KIT_HPP
