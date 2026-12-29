// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

#ifndef POWER_CONTROL_PLANE_TESTS_CONTRACT_FACILITY_UNDER_TEST_HPP
#define POWER_CONTROL_PLANE_TESTS_CONTRACT_FACILITY_UNDER_TEST_HPP

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "power_control_plane/engine.hpp"
#include "support/fixture.hpp"

namespace pcp_test {

// An open, bootstrapped and revalidated facility with short verbs for the facts the rules are
// about. A verb that is meant to succeed throws when it does not, so a case never goes on from
// a state it did not reach.
class Facility {
 public:
  explicit Facility(std::string_view name, power_control_plane::EngineOptions options = {})
      : fixture_(must(Fixture::create(name, options))) {}

  template <class T>
  static T must(power_control_plane::Result<T> result) {
    if (!result.has_value()) {
      throw std::runtime_error("setup failed: " + result.error().describe());
    }
    return std::move(result).value();
  }

  static power_control_plane::AuthorizationDecision committed(
      power_control_plane::Result<power_control_plane::AuthorizationDecision> result) {
    auto decision = must(std::move(result));
    if (decision.outcome != power_control_plane::DecisionOutcome::accepted) {
      throw std::runtime_error(
          "setup refused: " +
          power_control_plane::describe_decision(decision,
                                                 power_control_plane::Limits::defaults()));
    }
    return decision;
  }

  [[nodiscard]] Fixture& fixture() { return fixture_; }
  [[nodiscard]] power_control_plane::ControlPlane& plane() { return fixture_.plane(); }
  [[nodiscard]] power_control_plane::FacilitySnapshot snapshot() const {
    return must(fixture_.snapshot());
  }

  // The authority of this moment under a key nobody used yet.
  [[nodiscard]] power_control_plane::MutationRequest request() {
    return must(fixture_.request("contract/" + std::to_string(++number_)));
  }

  static power_control_plane::Interlock make_interlock(
      std::string_view id, power_control_plane::InterlockSeverity severity,
      power_control_plane::InterlockState state,
      std::vector<power_control_plane::ActionKind> kinds = {},
      const std::vector<std::string>& targets = {}) {
    power_control_plane::Interlock interlock;
    interlock.id = must(power_control_plane::InterlockId::parse(id));
    interlock.source = must(power_control_plane::EvidenceSourceId::parse("safety-system"));
    interlock.severity = severity;
    interlock.state = state;
    interlock.declared_generation = power_control_plane::ControlGeneration(1);
    interlock.scope_kinds = std::move(kinds);
    interlock.scope_targets = parse_targets(targets);
    interlock.explanation = "interlock " + std::string(id);
    return interlock;
  }

  void interlock(std::string_view id, power_control_plane::InterlockSeverity severity,
                 power_control_plane::InterlockState state,
                 std::vector<power_control_plane::ActionKind> kinds = {},
                 const std::vector<std::string>& targets = {}) {
    committed(plane().record_interlock(
        fixture_.lease(), make_interlock(id, severity, state, std::move(kinds), targets),
        request()));
  }

  static power_control_plane::ProtectedObligation make_obligation(std::string_view id,
                                                                 bool continuity_required) {
    power_control_plane::ProtectedObligation obligation;
    obligation.id = must(power_control_plane::ObligationId::parse(id));
    obligation.authority_source =
        must(power_control_plane::EvidenceSourceId::parse("facility-capacity"));
    obligation.authority_reference =
        must(power_control_plane::AuthorityReference::parse("charter-1"));
    obligation.continuity_required = continuity_required;
    obligation.description = "obligation " + std::string(id);
    return obligation;
  }

  void obligation(std::string_view id, bool continuity_required) {
    committed(plane().record_obligation(fixture_.lease(),
                                        make_obligation(id, continuity_required), request()));
  }

  static power_control_plane::CapacityCommitment make_commitment(
      std::string_view id, std::uint64_t kilowatts, bool active,
      const std::vector<std::string>& targets) {
    power_control_plane::CapacityCommitment commitment;
    commitment.id = must(power_control_plane::CapacityCommitmentId::parse(id));
    commitment.source = must(power_control_plane::EvidenceSourceId::parse("power-capacity"));
    commitment.authority_reference =
        must(power_control_plane::AuthorityReference::parse("capacity-grant-1"));
    commitment.committed_kw = kilowatts;
    commitment.active = active;
    commitment.targets = parse_targets(targets);
    commitment.evidence.source = commitment.source;
    commitment.evidence.kind = power_control_plane::EvidenceKind::power_capacity;
    commitment.evidence.content_digest =
        power_control_plane::sha256_domain("pcp/contract-commitment/v1", std::string(id));
    return commitment;
  }

  void commitment(std::string_view id, std::uint64_t kilowatts, bool active,
                  const std::vector<std::string>& targets) {
    committed(plane().record_commitment(
        fixture_.lease(), make_commitment(id, kilowatts, active, targets), request()));
  }

  power_control_plane::PermissionId grant(
      const std::vector<power_control_plane::ActionKind>& kinds,
      const std::vector<std::string>& targets, std::uint32_t uses = 1) {
    committed(fixture_.grant(kinds, targets, uses));
    return snapshot().permissions().back().id;
  }

  static power_control_plane::PolicyRule rule(
      std::string_view id, std::uint32_t order, power_control_plane::PolicyEffect effect,
      power_control_plane::PolicyConditionKind condition =
          power_control_plane::PolicyConditionKind::always) {
    power_control_plane::PolicyRule built;
    built.id = must(power_control_plane::RuleId::parse(id));
    built.order = order;
    built.effect = effect;
    built.condition.kind = condition;
    built.explanation = "rule " + std::string(id);
    return built;
  }

  void policy(std::vector<power_control_plane::PolicyRule> rules) {
    const auto revision =
        power_control_plane::PolicyRevision(snapshot().policy_revision().value() + 1);
    const auto built = must(power_control_plane::PowerPolicy::create(revision, std::move(rules),
                                                                     fixture_.limits()));
    committed(plane().rebind_policy(fixture_.lease(), built, request()));
  }

  [[nodiscard]] power_control_plane::ActionIntent intent(
      power_control_plane::ActionKind kind, std::string_view target = "bus-a",
      std::uint64_t load = 0) const {
    return must(fixture_.intent("act-1", kind, target, load));
  }

  [[nodiscard]] power_control_plane::AuthorizationDecision evaluate(
      power_control_plane::ActionKind kind, std::string_view target = "bus-a",
      std::uint64_t load = 0) {
    return must(plane().evaluate_action(intent(kind, target, load)));
  }

  static power_control_plane::ObligationSuspension suspension(
      std::string_view obligation, std::string_view authority,
      power_control_plane::ControlGeneration generation =
          power_control_plane::ControlGeneration(1)) {
    power_control_plane::ObligationSuspension built;
    built.obligation = must(power_control_plane::ObligationId::parse(obligation));
    if (!authority.empty()) {
      built.record.authority = must(power_control_plane::AuthorityReference::parse(authority));
    }
    built.record.generation = generation;
    built.record.reason = "released for the contract";
    return built;
  }

  [[nodiscard]] power_control_plane::ModeTransitionRequest mode_request(
      power_control_plane::OperatingMode target,
      std::vector<power_control_plane::ObligationSuspension> suspensions = {}) {
    const auto base = request();
    power_control_plane::ModeTransitionRequest built;
    built.planned = base.planned;
    built.key = base.key;
    built.target = target;
    built.authority = must(power_control_plane::AuthorityReference::parse("shift-lead"));
    built.suspensions = std::move(suspensions);
    return built;
  }

  [[nodiscard]] power_control_plane::AuthorizationDecision transition(
      const power_control_plane::ModeTransitionRequest& wanted) {
    return must(plane().request_mode_transition(fixture_.lease(), wanted));
  }

  static std::vector<power_control_plane::ActionTargetId> parse_targets(
      const std::vector<std::string>& texts) {
    std::vector<power_control_plane::ActionTargetId> targets;
    for (const std::string& text : texts) {
      targets.push_back(must(power_control_plane::ActionTargetId::parse(text)));
    }
    return targets;
  }

 private:
  Fixture fixture_;
  std::uint64_t number_ = 0;
};

// The reason of a decision as one text: outcome, first code, kind and identity of the subject.
[[nodiscard]] inline std::string reason(const power_control_plane::AuthorizationDecision& decision) {
  std::string text(power_control_plane::to_string(decision.outcome));
  if (decision.steps.empty()) {
    return text + " (no step)";
  }
  const auto& first = decision.steps.front();
  return text + " " + std::string(power_control_plane::to_string(first.code)) + " " +
         std::to_string(static_cast<int>(first.subject.kind)) + ":" + first.subject.id;
}

[[nodiscard]] inline bool names(const power_control_plane::AuthorizationDecision& decision,
                                power_control_plane::ExplanationCode code, std::string_view id) {
  for (const auto& step : decision.steps) {
    if (step.code == code && step.subject.id == id) {
      return true;
    }
  }
  return false;
}

}  // namespace pcp_test

#endif  // POWER_CONTROL_PLANE_TESTS_CONTRACT_FACILITY_UNDER_TEST_HPP
