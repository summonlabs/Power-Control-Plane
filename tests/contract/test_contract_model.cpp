// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// A second reading of the rules, written from README and the headers: random facilities,
// actions, policies and mode requests, answered twice and compared by outcome, first
// explanation code and subject.

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "facility_under_test.hpp"
#include "support/test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
constexpr int kPublications = 20;
constexpr int kActions = 60;
#else
constexpr int kPublications = 45;
constexpr int kActions = 250;
#endif

// What this process knows about the evidence. The test keeps it itself.
struct Known {
  bool fresh = false;
  Digest digest;
  StateRevision revision;
};

struct Verdict {
  DecisionOutcome outcome = DecisionOutcome::accepted;
  ExplanationCode code = ExplanationCode::accepted;
  SubjectKind kind = SubjectKind::none;
  std::string id;
};

std::string text_of(const Verdict& verdict) {
  return std::string(to_string(verdict.outcome)) + " " + std::string(to_string(verdict.code)) +
         " " + std::to_string(static_cast<int>(verdict.kind)) + ":" + verdict.id;
}

using Refusal = std::optional<Verdict>;

template <class T>
bool within(const std::vector<T>& scope, const T& value) {
  return scope.empty() || std::count(scope.begin(), scope.end(), value) != 0;
}

// Step 4: generation, then revision, then policy revision.
Refusal plan_step(const FacilityState& state, const PlannedAgainst& planned) {
  if (planned.generation.value() != state.generation().value()) {
    return Verdict{DecisionOutcome::stale_generation, ExplanationCode::generation_mismatch,
                   SubjectKind::mode, ""};
  }
  if (planned.revision.value() != state.revision().value()) {
    return Verdict{DecisionOutcome::stale_generation, ExplanationCode::revision_mismatch,
                   SubjectKind::mode, ""};
  }
  if (planned.policy_revision.value() != state.policy_revision().value()) {
    return Verdict{DecisionOutcome::stale_generation, ExplanationCode::policy_revision_mismatch,
                   SubjectKind::rule, ""};
  }
  return std::nullopt;
}

// Step 5: a binding, the same binding, a binding revalidated in this process.
Refusal evidence_step(const FacilityState& state, const Digest& planned, const Known& known) {
  if (state.evidence().refs().empty()) {
    return Verdict{DecisionOutcome::indeterminate, ExplanationCode::evidence_missing,
                   SubjectKind::evidence_source, ""};
  }
  if (!(planned == state.evidence().digest())) {
    return Verdict{DecisionOutcome::stale_evidence, ExplanationCode::evidence_digest_mismatch,
                   SubjectKind::evidence_source, ""};
  }
  if (!known.fresh || !(known.digest == state.evidence().digest())) {
    return Verdict{DecisionOutcome::stale_evidence, ExplanationCode::evidence_not_revalidated,
                   SubjectKind::evidence_source, ""};
  }
  return std::nullopt;
}

// Step 6: engaged or unknown, blocking or critical, in scope.
Refusal interlock_step(const FacilityState& state, ActionKind kind, const ActionTargetId& target) {
  for (const Interlock& interlock : state.interlocks()) {
    const bool stops = interlock.severity != InterlockSeverity::advisory &&
                       interlock.state != InterlockState::cleared &&
                       within(interlock.scope_kinds, kind) &&
                       within(interlock.scope_targets, target);
    if (stops) {
      return Verdict{DecisionOutcome::blocked_by_interlock,
                     interlock.state == InterlockState::unknown
                         ? ExplanationCode::interlock_unknown
                         : ExplanationCode::interlock_engaged,
                     SubjectKind::interlock, interlock.id.value()};
    }
  }
  return std::nullopt;
}

bool harms_continuity(ActionKind kind) {
  constexpr ActionKind harmful[] = {ActionKind::open_breaker,      ActionKind::transfer_source,
                                    ActionKind::set_load_limit,    ActionKind::isolate_bus,
                                    ActionKind::shed_load_group,   ActionKind::declare_emergency};
  return std::find(std::begin(harmful), std::end(harmful), kind) != std::end(harmful);
}

// Step 7: an active obligation that needs continuity, in scope of an action that harms it.
Refusal obligation_step(const FacilityState& state, ActionKind kind,
                        const ActionTargetId& target) {
  for (const ProtectedObligation& obligation : state.obligations()) {
    if (obligation.state == ObligationState::active && obligation.continuity_required &&
        harms_continuity(kind) && within(obligation.scope_kinds, kind) &&
        within(obligation.scope_targets, target)) {
      return Verdict{DecisionOutcome::blocked_by_obligation, ExplanationCode::obligation_unserved,
                     SubjectKind::obligation, obligation.id.value()};
    }
  }
  return std::nullopt;
}

bool takes_load(ActionKind kind) {
  constexpr ActionKind taking[] = {
      ActionKind::close_breaker,   ActionKind::transfer_source, ActionKind::set_load_limit,
      ActionKind::restore_bus,     ActionKind::restore_load_group,
      ActionKind::restore_normal,  ActionKind::exit_maintenance, ActionKind::clear_emergency};
  return std::find(std::begin(taking), std::end(taking), kind) != std::end(taking);
}

// Step 8: a declared demand against the sum of the active commitments that cover the target.
Refusal capacity_step(const FacilityState& state, const ActionIntent& intent) {
  if (intent.requested_load_kw == 0 || !takes_load(intent.kind)) {
    return std::nullopt;
  }
  std::vector<const CapacityCommitment*> active;
  std::vector<const CapacityCommitment*> retired;
  for (const CapacityCommitment& commitment : state.commitments()) {
    if (within(commitment.targets, intent.target)) {
      (commitment.active ? active : retired).push_back(&commitment);
    }
  }
  if (active.empty()) {
    if (retired.empty()) {
      return Verdict{DecisionOutcome::indeterminate, ExplanationCode::capacity_commitment_unknown,
                     SubjectKind::commitment, ""};
    }
    return Verdict{DecisionOutcome::indeterminate, ExplanationCode::capacity_commitment_retired,
                   SubjectKind::commitment, retired.front()->id.value()};
  }
  std::uint64_t left = UINT64_MAX;
  std::uint64_t sum = 0;
  for (const CapacityCommitment* commitment : active) {
    if (commitment->committed_kw > left) {
      return Verdict{DecisionOutcome::invalid_request, ExplanationCode::arithmetic_overflow,
                     SubjectKind::commitment, commitment->id.value()};
    }
    left -= commitment->committed_kw;
    sum += commitment->committed_kw;
  }
  if (intent.requested_load_kw > sum) {
    return Verdict{DecisionOutcome::blocked_by_capacity,
                   ExplanationCode::capacity_commitment_exceeded, SubjectKind::commitment,
                   active.front()->id.value()};
  }
  return std::nullopt;
}

// The reason one grant cannot be used, in the order permission.hpp fixes, or nothing.
std::optional<ExplanationCode> grant_defect(const FacilityState& state,
                                            const PermissionGrant& grant) {
  switch (grant.state) {
    case PermissionState::revoked:
      return ExplanationCode::permission_revoked;
    case PermissionState::superseded:
      return ExplanationCode::permission_superseded;
    case PermissionState::exhausted:
      return ExplanationCode::permission_exhausted;
    case PermissionState::active:
      break;
  }
  if (grant.uses >= grant.max_uses) {
    return ExplanationCode::permission_exhausted;
  }
  if (grant.issued_generation > state.generation() || grant.issued_revision > state.revision()) {
    return ExplanationCode::permission_not_yet_issued;
  }
  if (!(state.generation() < grant.expiry_generation) ||
      !(state.revision() < grant.expiry_revision)) {
    return ExplanationCode::permission_expired;
  }
  if (!grant.evidence.matches(state.evidence())) {
    return ExplanationCode::permission_evidence_mismatch;
  }
  if (grant.policy_revision.value() != state.policy_revision().value()) {
    return ExplanationCode::permission_policy_mismatch;
  }
  return std::nullopt;
}

// Step 9: one usable grant is enough; without one the newest that covers the action explains.
Refusal permission_step(const FacilityState& state, ActionKind kind,
                        const ActionTargetId& target) {
  Verdict verdict{DecisionOutcome::unauthorized, ExplanationCode::permission_missing,
                  SubjectKind::permission, ""};
  for (const PermissionGrant& grant : state.permissions()) {
    // A grant names its kinds; only the list of targets may be empty for all.
    if (std::count(grant.kinds.begin(), grant.kinds.end(), kind) == 0 ||
        !within(grant.targets, target)) {
      continue;
    }
    const auto defect = grant_defect(state, grant);
    if (!defect.has_value()) {
      return std::nullopt;
    }
    verdict.code = *defect;
    verdict.id = std::to_string(grant.id.value());
  }
  return verdict;
}

bool rule_matches(const FacilityState& state, const ActionIntent& intent,
                  const PolicyCondition& condition) {
  switch (condition.kind) {
    case PolicyConditionKind::always:
      return true;
    case PolicyConditionKind::mode_is:
      return condition.mode == state.mode();
    case PolicyConditionKind::action_kind_is:
      return condition.action_kind == intent.kind;
    case PolicyConditionKind::target_is:
      return condition.target.view() == intent.target.view();
    case PolicyConditionKind::interlock_state_is:
      return std::any_of(state.interlocks().begin(), state.interlocks().end(),
                         [&](const Interlock& item) {
                           return item.state == condition.interlock_state;
                         });
    case PolicyConditionKind::obligation_state_is:
      return std::any_of(state.obligations().begin(), state.obligations().end(),
                         [&](const ProtectedObligation& item) {
                           return item.state == condition.obligation_state;
                         });
    case PolicyConditionKind::evidence_source_present:
      return std::any_of(
          state.evidence().refs().begin(), state.evidence().refs().end(),
          [&](const EvidenceRef& item) { return item.source == condition.evidence_source; });
    case PolicyConditionKind::requested_load_at_least:
      return !(intent.requested_load_kw < condition.threshold_kw);
  }
  return false;
}

// The rules that match, by (order, identity).
std::vector<const PolicyRule*> matching_rules(const FacilityState& state,
                                              const ActionIntent& intent) {
  std::vector<const PolicyRule*> matching;
  for (const PolicyRule& rule : state.policy().rules()) {
    if (rule_matches(state, intent, rule.condition)) {
      matching.push_back(&rule);
    }
  }
  std::sort(matching.begin(), matching.end(), [](const PolicyRule* a, const PolicyRule* b) {
    return std::pair(a->order, a->id.value()) < std::pair(b->order, b->id.value());
  });
  return matching;
}

// Step 10: deny, else requirements, else allow, else refusal.
Refusal policy_step(const FacilityState& state, const ActionIntent& intent, bool permitted) {
  const auto matching = matching_rules(state, intent);
  for (const PolicyRule* rule : matching) {
    if (rule->effect == PolicyEffect::deny) {
      return Verdict{DecisionOutcome::denied, ExplanationCode::policy_denied, SubjectKind::rule,
                     rule->id.value()};
    }
  }
  if (matching.empty()) {
    return Verdict{DecisionOutcome::denied, ExplanationCode::policy_no_match, SubjectKind::rule,
                   ""};
  }
  if (!permitted) {
    for (const PolicyRule* rule : matching) {
      if (rule->effect == PolicyEffect::require_permission) {
        return Verdict{DecisionOutcome::denied, ExplanationCode::policy_requires_permission,
                       SubjectKind::rule, rule->id.value()};
      }
    }
  }
  return std::nullopt;
}

Verdict judge_action(const FacilityState& state, const ActionIntent& intent, const Known& known) {
  const int kind = static_cast<int>(intent.kind);
  if (kind < 1 || kind > 14 || intent.requested_load_kw > 1'000'000'000 ||
      (intent.kind == ActionKind::revalidate_evidence && intent.requested_load_kw != 0)) {
    return Verdict{DecisionOutcome::invalid_request, ExplanationCode::invalid_request,
                   SubjectKind::action, intent.id.value()};
  }
  for (const Refusal& refusal :
       {plan_step(state, intent.planned),
        evidence_step(state, intent.planned.evidence_digest, known),
        interlock_step(state, intent.kind, intent.target),
        obligation_step(state, intent.kind, intent.target), capacity_step(state, intent),
        permission_step(state, intent.kind, intent.target), policy_step(state, intent, true)}) {
    if (refusal.has_value()) {
      return *refusal;
    }
  }
  return Verdict{DecisionOutcome::accepted, ExplanationCode::accepted, SubjectKind::action,
                 intent.id.value()};
}

Refusal obligation_plan_step(const FacilityState& state, const ModeTransitionRequest& request) {
  const auto unserved = [](const ObligationId& id) {
    return Verdict{DecisionOutcome::blocked_by_obligation, ExplanationCode::obligation_unserved,
                   SubjectKind::obligation, id.value()};
  };
  if (request.target == OperatingMode::emergency || request.target == OperatingMode::isolated) {
    for (const ProtectedObligation& obligation : state.obligations()) {
      if (obligation.state == ObligationState::active && obligation.continuity_required &&
          std::none_of(request.suspensions.begin(), request.suspensions.end(),
                       [&](const ObligationSuspension& item) {
                         return item.obligation == obligation.id;
                       })) {
        return unserved(obligation.id);
      }
    }
  }
  for (const ObligationSuspension& suspension : request.suspensions) {
    const ProtectedObligation* obligation = state.find_obligation(suspension.obligation);
    if (obligation == nullptr || obligation->state != ObligationState::active) {
      return unserved(suspension.obligation);
    }
  }
  return std::nullopt;
}

Verdict judge_mode(const FacilityState& state, const ModeTransitionRequest& request,
                   const Known& known) {
  const std::string wanted(to_string(request.target));
  if (request.authority.empty()) {
    return Verdict{DecisionOutcome::invalid_request, ExplanationCode::invalid_request,
                   SubjectKind::mode, wanted};
  }
  if (const Refusal refusal = plan_step(state, request.planned)) {
    return *refusal;
  }
  const ModeTransitionRule* rule = find_mode_transition(state.mode(), request.target);
  if (rule == nullptr) {
    return Verdict{DecisionOutcome::conflict, ExplanationCode::mode_transition_refused,
                   SubjectKind::mode, wanted};
  }
  const Verdict accepted{DecisionOutcome::accepted, ExplanationCode::accepted, SubjectKind::mode,
                         wanted};
  if (rule->description.find("deterioration record") != std::string_view::npos) {
    const Refusal refusal = obligation_plan_step(state, request);
    return refusal.has_value() ? *refusal : accepted;
  }
  if (const Refusal refusal = evidence_step(state, request.planned.evidence_digest, known)) {
    return *refusal;
  }
  if (rule->requires_post_event_revalidation) {
    // The event is the entry into the mode the facility is in.
    StateRevision entered;
    for (const ModeHistoryEntry& entry : state.mode_history()) {
      entered = entry.revision;
    }
    if (!(known.revision > entered)) {
      return Verdict{DecisionOutcome::stale_evidence, ExplanationCode::evidence_not_revalidated,
                     SubjectKind::mode, std::string(to_string(state.mode()))};
    }
  }
  ActionIntent intent;
  intent.kind = rule->requires_permission ? static_cast<ActionKind>(rule->required_kind)
                                          : ActionKind::set_load_limit;
  intent.target = ActionTargetId::parse("facility").value();
  const Refusal permission = permission_step(state, intent.kind, intent.target);
  for (const Refusal& refusal :
       {interlock_step(state, intent.kind, intent.target), obligation_plan_step(state, request),
        rule->requires_permission ? permission : Refusal{},
        policy_step(state, intent, !permission.has_value())}) {
    if (refusal.has_value()) {
      return *refusal;
    }
  }
  return accepted;
}

// ---------------------------------------------------------------------------
// Random facilities
// ---------------------------------------------------------------------------

class World {
 public:
  World(std::string_view name, std::uint64_t seed) : facility_(name), random_(seed) {
    known_ = Known{true, facility_.snapshot().evidence().digest(), facility_.snapshot().revision()};
  }

  // One publication, or none when the change was refused.
  void change() {
    switch (random_.below(12)) {
      case 0:
      case 1:
        keep(plane().record_interlock(
            lease(),
            Facility::make_interlock("il-" + std::to_string(random_.below(5)),
                                     static_cast<InterlockSeverity>(1 + random_.below(3)),
                                     random_.below(3) == 0
                                         ? static_cast<InterlockState>(2 + random_.below(2))
                                         : InterlockState::cleared,
                                     kinds(true), targets()),
            facility_.request()));
        break;
      case 2:
      case 3: {
        auto obligation = Facility::make_obligation("ob-" + std::to_string(random_.below(3)),
                                                    random_.below(2) == 0);
        obligation.scope_kinds = kinds(true);
        obligation.scope_targets = Facility::parse_targets(targets());
        if (random_.below(2) == 0) {
          obligation.state = ObligationState::suspended;
          obligation.suspension = Facility::suspension("ob-0", "commander").record;
        }
        keep(plane().record_obligation(lease(), obligation, facility_.request()));
        break;
      }
      case 4:
      case 5: {
        const std::uint64_t kilowatts[] = {0, 100, 300, 900, UINT64_MAX - 200};
        keep(plane().record_commitment(
            lease(),
            Facility::make_commitment("cc-" + std::to_string(random_.below(4)),
                                      kilowatts[random_.below(5)], random_.below(4) != 0,
                                      targets()),
            facility_.request()));
        break;
      }
      case 6:
      case 7:
      case 8:
        keep(facility_.fixture().grant(kinds(false), targets(),
                                       static_cast<std::uint32_t>(1 + random_.below(2)),
                                       1 + random_.below(4), 2 + random_.below(20)));
        break;
      case 9:
        if (!facility_.snapshot().permissions().empty()) {
          keep(plane().retire_permission(lease(), facility_.snapshot().permissions().back().id,
                                         static_cast<PermissionState>(2 + random_.below(3)),
                                         facility_.request()));
        }
        break;
      case 10:
        bind_policy();
        break;
      default:
        bind_evidence();
        break;
    }
  }

  void bind_policy() {
    std::vector<PolicyRule> rules;
    const std::uint64_t count = 1 + random_.below(6);
    for (std::uint64_t number = 0; number < count; ++number) {
      const PolicyEffect effects[] = {PolicyEffect::allow, PolicyEffect::allow,
                                      PolicyEffect::deny, PolicyEffect::require_permission,
                                      PolicyEffect::require_revalidation};
      auto rule = Facility::rule(
          "rule-" + std::to_string(number), static_cast<std::uint32_t>(random_.below(4)),
          effects[random_.below(5)], static_cast<PolicyConditionKind>(1 + random_.below(8)));
      rule.condition.mode = static_cast<OperatingMode>(1 + random_.below(6));
      rule.condition.action_kind = static_cast<ActionKind>(1 + random_.below(14));
      rule.condition.target = Facility::parse_targets({target()}).front();
      rule.condition.interlock_state = static_cast<InterlockState>(1 + random_.below(3));
      rule.condition.obligation_state = static_cast<ObligationState>(1 + random_.below(2));
      rule.condition.evidence_source =
          EvidenceSourceId::parse(random_.below(2) == 0 ? "power-topology" : "ups-fleet").value();
      rule.condition.threshold_kw = 100 * random_.below(4);
      rules.push_back(std::move(rule));
    }
    facility_.policy(std::move(rules));
  }

  void bind_evidence() {
    // Always a binding nobody had before, bound only or revalidated as well.
    const auto evidence = Facility::must(fixture_evidence(100 + ++evidence_number_));
    if (random_.below(3) == 0) {
      keep(plane().bind_evidence(lease(), evidence, facility_.request()));
      return;
    }
    const auto decision =
        Facility::must(plane().revalidate(lease(), evidence, facility_.request()));
    if (decision.outcome == DecisionOutcome::accepted) {
      known_ = Known{true, evidence.digest(), decision.authoritative_revision};
    }
  }

  [[nodiscard]] ActionIntent action() {
    ActionIntent intent;
    intent.id = ActionId::parse("act-" + std::to_string(random_.below(1000))).value();
    intent.kind = static_cast<ActionKind>(random_.below(40) == 0 ? 99 : 1 + random_.below(14));
    intent.target = Facility::parse_targets({target()}).front();
    const std::uint64_t loads[] = {0, 0, 0, 1, 100, 101, 300, 400, 1'000'000'000, 1'000'000'001};
    intent.requested_load_kw = loads[random_.below(10)];
    intent.planned = planned();
    return intent;
  }

  [[nodiscard]] ModeTransitionRequest mode_request() {
    std::vector<ObligationSuspension> suspensions;
    for (const char* id : {"ob-0", "ob-1", "ob-2", "ob-unknown"}) {
      const bool known = std::string_view(id) != "ob-unknown";
      const auto snapshot = facility_.snapshot();
      const auto* obligation =
          snapshot.state().find_obligation(ObligationId::parse(id).value());
      // Mostly the plan that is needed, sometimes one more or one less.
      const bool needed = known && obligation != nullptr &&
                          obligation->state == ObligationState::active;
      if (needed ? random_.below(5) != 0 : random_.below(20) == 0) {
        suspensions.push_back(Facility::suspension(id, "commander"));
      }
    }
    auto request = facility_.mode_request(static_cast<OperatingMode>(1 + random_.below(6)),
                                          std::move(suspensions));
    request.planned = planned();
    if (random_.below(20) == 0) {
      request.authority = AuthorityReference{};
    }
    return request;
  }

  [[nodiscard]] Facility& facility() { return facility_; }
  [[nodiscard]] ControlPlane& plane() { return facility_.plane(); }
  [[nodiscard]] WriterLease& lease() { return facility_.fixture().lease(); }
  [[nodiscard]] const Known& known() const { return known_; }

 private:
  static void keep(const Result<AuthorizationDecision>& decision) {
    if (!decision.has_value()) {
      throw std::runtime_error("a verb failed: " + decision.error().describe());
    }
  }

  [[nodiscard]] std::string target() {
    const char* buses[] = {"bus-a", "bus-b", "facility"};
    return buses[random_.below(3)];
  }

  [[nodiscard]] std::vector<std::string> targets() {
    std::vector<std::string> chosen;
    for (const char* name : {"bus-a", "bus-b", "facility"}) {
      if (random_.below(3) == 0) {
        chosen.emplace_back(name);
      }
    }
    return chosen;
  }

  [[nodiscard]] std::vector<ActionKind> kinds(bool may_be_empty) {
    std::vector<ActionKind> chosen;
    if (may_be_empty && random_.below(3) == 0) {
      return chosen;
    }
    for (int kind = 1; kind <= 14; ++kind) {
      if (random_.below(may_be_empty ? 4 : 2) == 0) {
        chosen.push_back(static_cast<ActionKind>(kind));
      }
    }
    if (chosen.empty()) {
      chosen.push_back(ActionKind::close_breaker);
    }
    return chosen;
  }

  [[nodiscard]] PlannedAgainst planned() {
    const auto snapshot = facility_.snapshot();
    PlannedAgainst planned;
    planned.generation = snapshot.generation();
    planned.revision = snapshot.revision();
    planned.policy_revision = snapshot.policy_revision();
    planned.evidence_digest = snapshot.evidence().digest();
    switch (random_.below(30)) {
      case 0:
        planned.generation = ControlGeneration(planned.generation.value() + 1);
        break;
      case 1:
        planned.revision = StateRevision(planned.revision.value() - 1);
        break;
      case 2:
        planned.policy_revision = PolicyRevision(planned.policy_revision.value() + 1);
        break;
      case 3:
        planned.evidence_digest = Digest::zero();
        break;
      default:
        break;
    }
    return planned;
  }

  Facility facility_;
  SeededRandom random_;
  Known known_;
  std::uint64_t evidence_number_ = 0;
};

// The first code of a refusal, or the last step of an accepted trace.
Verdict given(const AuthorizationDecision& decision) {
  Verdict verdict;
  verdict.outcome = decision.outcome;
  if (!decision.steps.empty()) {
    const ExplanationStep& step = decision.outcome == DecisionOutcome::accepted
                                      ? decision.steps.back()
                                      : decision.steps.front();
    verdict.code = step.code;
    verdict.kind = step.subject.kind;
    verdict.id = step.subject.id;
  }
  return verdict;
}

// Empty when both readings agree everywhere.
std::string compare(World& world, std::uint64_t seed, std::vector<int>& seen) {
  for (int round = 0; round < kPublications; ++round) {
    world.change();
    const auto snapshot = world.facility().snapshot();
    const FacilityState& state = snapshot.state();
    const std::string where =
        "seed " + std::to_string(seed) + " round " + std::to_string(round) + ": ";
    for (int number = 0; number < kActions; ++number) {
      const ActionIntent intent = world.action();
      const Verdict expected = judge_action(state, intent, world.known());
      const auto decision = Facility::must(world.plane().evaluate_action(intent));
      if (text_of(given(decision)) != text_of(expected)) {
        return where + std::string(to_string(intent.kind)) + " at " + intent.target.value() +
               " expected " + text_of(expected) + ", got\n" +
               describe_decision(decision, Limits::defaults());
      }
      if (decision.authoritative_generation != state.generation() ||
          decision.authoritative_revision != state.revision() ||
          decision.policy_revision != state.policy_revision() ||
          !(decision.evidence_digest == state.evidence().digest()) ||
          decision.planned_generation != intent.planned.generation ||
          decision.attempt.has_value()) {
        return where + "the decision names another authority than the state";
      }
      // Every advisory interlock in scope is shown when the interlocks were asked.
      if (expected.outcome == DecisionOutcome::unauthorized ||
          expected.outcome == DecisionOutcome::accepted) {
        for (const Interlock& interlock : state.interlocks()) {
          const bool shown = interlock.severity == InterlockSeverity::advisory &&
                             interlock.state != InterlockState::cleared &&
                             within(interlock.scope_kinds, intent.kind) &&
                             within(interlock.scope_targets, intent.target);
          if (shown !=
              names(decision, ExplanationCode::interlock_advisory, interlock.id.view())) {
            return where + "advisory " + interlock.id.value() + " is not shown as it should be";
          }
        }
      }
      // The trace of the policy names every rule in order, with the same matches.
      const auto evaluation = Facility::must(world.plane().evaluate_policy(intent));
      const auto matching = matching_rules(state, intent);
      std::vector<std::string> expected_matches;
      for (const PolicyRule* rule : matching) {
        expected_matches.push_back(rule->id.value());
      }
      std::vector<std::string> given_matches;
      for (const PolicyRuleTrace& trace : evaluation.trace) {
        if (trace.matched) {
          given_matches.push_back(trace.rule.value());
        }
      }
      const auto has = [&](PolicyEffect effect) {
        return std::any_of(matching.begin(), matching.end(),
                           [effect](const PolicyRule* rule) { return rule->effect == effect; });
      };
      const bool requires_something = evaluation.outcome == PolicyOutcome::require_permission ||
                                      evaluation.outcome == PolicyOutcome::require_revalidation;
      const bool right_outcome =
          has(PolicyEffect::deny) ? evaluation.outcome == PolicyOutcome::deny
          : has(PolicyEffect::require_permission) || has(PolicyEffect::require_revalidation)
              ? requires_something
          : has(PolicyEffect::allow) ? evaluation.outcome == PolicyOutcome::allow
                                     : evaluation.outcome == PolicyOutcome::no_match;
      if (evaluation.trace.size() != state.policy().rules().size() ||
          given_matches != expected_matches || !right_outcome) {
        return where + "the policy trace differs";
      }
      ++seen[static_cast<std::size_t>(expected.outcome)];
    }
    for (int number = 0; number < 12; ++number) {
      const ModeTransitionRequest request = world.mode_request();
      const Verdict expected = judge_mode(state, request, world.known());
      const auto decision = world.facility().transition(request);
      const bool accepted = expected.outcome == DecisionOutcome::accepted;
      Verdict answer = given(decision);
      if (expected.outcome == DecisionOutcome::invalid_request) {
        answer.id = expected.id;  // a malformed request may be refused without a name
      }
      if (accepted ? decision.outcome != DecisionOutcome::accepted
                   : text_of(answer) != text_of(expected)) {
        return where + std::string(to_string(state.mode())) + " to " +
               std::string(to_string(request.target)) + " expected " + text_of(expected) +
               ", got\n" + describe_decision(decision, Limits::defaults());
      }
      ++seen[static_cast<std::size_t>(expected.outcome)];
      if (accepted) {
        break;  // the facility moved on
      }
    }
  }
  return std::string();
}

}  // namespace

PCP_TEST(random_facilities_answer_as_the_documents_say) {
  std::vector<int> seen(16, 0);
  for (const std::uint64_t seed : {std::uint64_t{231}, std::uint64_t{4117}, std::uint64_t{90210}}) {
    World world("contract-e-model-" + std::to_string(seed), seed);
    const std::string difference = compare(world, seed, seen);
    PCP_CHECK_MSG(difference.empty(), difference);
  }
#if !defined(__SANITIZE_ADDRESS__) && defined(NDEBUG)
  // Every outcome the stages can give was asked for.
  for (const DecisionOutcome outcome :
       {DecisionOutcome::accepted, DecisionOutcome::denied, DecisionOutcome::unauthorized,
        DecisionOutcome::blocked_by_interlock, DecisionOutcome::blocked_by_obligation,
        DecisionOutcome::blocked_by_capacity, DecisionOutcome::stale_evidence,
        DecisionOutcome::stale_generation, DecisionOutcome::indeterminate,
        DecisionOutcome::invalid_request, DecisionOutcome::conflict}) {
    PCP_CHECK_MSG(seen[static_cast<std::size_t>(outcome)] > 0, std::string(to_string(outcome)));
  }
#endif
}

PCP_TEST_MAIN("test_contract_model")
