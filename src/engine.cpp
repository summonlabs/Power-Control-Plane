#include "power_control_plane/engine.hpp"

#include <algorithm>
#include <atomic>
#include <exception>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "power_control_plane/version.hpp"

// The control plane engine.
//
// Deterministic validation precedence, evaluated in this exact order so that the
// same invalid request always produces the same primary outcome:
//
//   1. structural validation of the request
//   2. idempotent replay of an already committed operation
//   3. controller authority (epoch and incarnation) for mutations
//   4. planned-against generation, revision, and policy revision
//   5. evidence binding and runtime freshness
//   6. safety interlocks
//   7. protected obligations
//   8. capacity commitments
//   9. permission grants
//  10. ordered power policy
//
// Steps 2 and 3 are ordered so that a retry of an accepted operation returns the
// committed result before a now-stale generation check could reject it. Step 6
// precedes step 10 so that no policy rule can outrank a safety interlock.

namespace power_control_plane {
namespace {

// The target identity used by facility-wide permissions and by mode transitions,
// which are not directed at one piece of equipment.
constexpr std::string_view kFacilityTargetId = "facility";

bool mode_preserves_continuity(OperatingMode mode) noexcept {
  return mode != OperatingMode::emergency && mode != OperatingMode::isolated;
}

class StepSink {
 public:
  StepSink(const Limits* limits_in, std::vector<ExplanationStep>* steps_in) noexcept
      : limits(limits_in), steps(steps_in) {}

  void add(ExplanationCode code, SubjectKind kind, std::string_view id,
           std::string detail) const {
    if (steps == nullptr || limits == nullptr || steps->size() >= bound()) {
      return;
    }
    steps->push_back(make(code, kind, id, std::move(detail)));
  }

  // The step that decides a refusal. It stands first, whatever was only noted before it, so
  // that the first code of a trace is always the reason of the outcome, and the bound never
  // leaves it out.
  void refuse(ExplanationCode code, SubjectKind kind, std::string_view id,
              std::string detail) const {
    if (steps == nullptr || limits == nullptr) {
      return;
    }
    if (steps->size() >= bound()) {
      steps->pop_back();
    }
    steps->insert(steps->begin(), make(code, kind, id, std::move(detail)));
  }

  // The last step of an accepted trace. The bound never leaves it out either.
  void accept(SubjectKind kind, std::string_view id, std::string detail) const {
    if (steps == nullptr || limits == nullptr) {
      return;
    }
    if (steps->size() >= bound()) {
      steps->pop_back();
    }
    steps->push_back(make(ExplanationCode::accepted, kind, id, std::move(detail)));
  }

 private:
  // A trace has at least one step.
  [[nodiscard]] std::size_t bound() const {
    return std::max<std::size_t>(limits->max_explanation_steps, 1);
  }

  [[nodiscard]] ExplanationStep make(ExplanationCode code, SubjectKind kind, std::string_view id,
                                     std::string detail) const {
    ExplanationStep step;
    step.code = code;
    step.subject.kind = kind;
    // An identity is bounded by its own type. It is never cut: a cut one names another subject.
    step.subject.id.assign(id);
    if (detail.size() > limits->max_explanation_detail_bytes) {
      detail.resize(limits->max_explanation_detail_bytes);
    }
    step.detail = std::move(detail);
    return step;
  }

  const Limits* limits;
  std::vector<ExplanationStep>* steps;
};

DecisionOutcome outcome_for_error(ErrorCode code) {
  switch (code) {
    case ErrorCode::blocked_by_interlock:
      return DecisionOutcome::blocked_by_interlock;
    case ErrorCode::blocked_by_obligation:
      return DecisionOutcome::blocked_by_obligation;
    case ErrorCode::blocked_by_capacity:
      return DecisionOutcome::blocked_by_capacity;
    case ErrorCode::stale_evidence:
      return DecisionOutcome::stale_evidence;
    case ErrorCode::stale_generation:
    case ErrorCode::stale_revision:
      return DecisionOutcome::stale_generation;
    case ErrorCode::stale_epoch:
    case ErrorCode::stale_incarnation:
    case ErrorCode::not_authoritative:
      return DecisionOutcome::stale_authority;
    case ErrorCode::unauthorized:
      return DecisionOutcome::unauthorized;
    case ErrorCode::denied_by_policy:
      return DecisionOutcome::denied;
    case ErrorCode::indeterminate:
    case ErrorCode::capacity_exhausted:
      return DecisionOutcome::indeterminate;
    case ErrorCode::unsupported:
      return DecisionOutcome::unsupported;
    case ErrorCode::duplicate_identity:
    case ErrorCode::conflict:
    case ErrorCode::invalid_transition:
    case ErrorCode::not_found:
      return DecisionOutcome::conflict;
    default:
      return DecisionOutcome::invalid_request;
  }
}

ExplanationCode explanation_for_error(ErrorCode code) {
  switch (code) {
    case ErrorCode::limit_exceeded:
      return ExplanationCode::limit_exceeded;
    case ErrorCode::arithmetic_overflow:
      return ExplanationCode::arithmetic_overflow;
    case ErrorCode::stale_generation:
      return ExplanationCode::generation_mismatch;
    case ErrorCode::stale_revision:
      return ExplanationCode::revision_mismatch;
    case ErrorCode::stale_evidence:
      return ExplanationCode::evidence_not_revalidated;
    case ErrorCode::stale_epoch:
    case ErrorCode::not_authoritative:
      return ExplanationCode::epoch_mismatch;
    case ErrorCode::stale_incarnation:
      return ExplanationCode::incarnation_mismatch;
    case ErrorCode::not_found:
      return ExplanationCode::attempt_not_found;
    case ErrorCode::invalid_transition:
    case ErrorCode::conflict:
    case ErrorCode::duplicate_identity:
      return ExplanationCode::mode_transition_refused;
    case ErrorCode::blocked_by_interlock:
      return ExplanationCode::interlock_engaged;
    case ErrorCode::blocked_by_obligation:
      return ExplanationCode::obligation_unserved;
    case ErrorCode::blocked_by_capacity:
      return ExplanationCode::capacity_commitment_exceeded;
    case ErrorCode::unauthorized:
      return ExplanationCode::permission_missing;
    case ErrorCode::denied_by_policy:
      return ExplanationCode::policy_denied;
    case ErrorCode::unsupported:
      return ExplanationCode::unsupported_action;
    default:
      return ExplanationCode::invalid_request;
  }
}

bool is_destructive_action(ActionKind kind) noexcept {
  switch (kind) {
    case ActionKind::open_breaker:
    case ActionKind::transfer_source:
    case ActionKind::set_load_limit:
    // The emergency mode does not preserve continuity.
    case ActionKind::declare_emergency:
    case ActionKind::isolate_bus:
    case ActionKind::shed_load_group:
      return true;
    default:
      return false;
  }
}

bool action_declares_demand(ActionKind kind) noexcept {
  switch (kind) {
    case ActionKind::close_breaker:
    case ActionKind::transfer_source:
    case ActionKind::set_load_limit:
    case ActionKind::restore_bus:
    case ActionKind::restore_load_group:
    // These return load to normal supply.
    case ActionKind::exit_maintenance:
    case ActionKind::clear_emergency:
    case ActionKind::restore_normal:
      return true;
    default:
      return false;
  }
}

ExplanationCode permission_rejection_code(PermissionRejection rejection) {
  switch (rejection) {
    case PermissionRejection::revoked:
      return ExplanationCode::permission_revoked;
    case PermissionRejection::superseded:
      return ExplanationCode::permission_superseded;
    case PermissionRejection::exhausted:
      return ExplanationCode::permission_exhausted;
    case PermissionRejection::not_yet_issued:
      return ExplanationCode::permission_not_yet_issued;
    case PermissionRejection::expired:
      return ExplanationCode::permission_expired;
    case PermissionRejection::scope_mismatch:
      return ExplanationCode::permission_scope_mismatch;
  }
  return ExplanationCode::permission_missing;
}

struct StageOutcome {
  bool blocked = false;
  DecisionOutcome outcome = DecisionOutcome::indeterminate;
};

StageOutcome stage_planned_against(const FacilityState& state, const PlannedAgainst& planned,
                                   const StepSink& sink) {
  StageOutcome result;
  if (planned.generation != state.generation()) {
    sink.refuse(ExplanationCode::generation_mismatch, SubjectKind::mode, "",
             "the request was planned against a different authoritative control generation");
    result.blocked = true;
    result.outcome = DecisionOutcome::stale_generation;
    return result;
  }
  if (planned.revision != state.revision()) {
    sink.refuse(ExplanationCode::revision_mismatch, SubjectKind::mode, "",
             "the request was planned against a different authoritative publication revision");
    result.blocked = true;
    result.outcome = DecisionOutcome::stale_generation;
    return result;
  }
  if (planned.policy_revision != state.policy_revision()) {
    sink.refuse(ExplanationCode::policy_revision_mismatch, SubjectKind::rule, "",
             "the request was planned against a different power policy revision");
    result.blocked = true;
    result.outcome = DecisionOutcome::stale_generation;
    return result;
  }
  return result;
}

StageOutcome stage_evidence(const FacilityState& state, const Digest& planned_digest,
                            const EvidenceFreshness& freshness, bool require_fresh,
                            const StepSink& sink) {
  StageOutcome result;
  const Digest current = state.evidence().digest();
  if (state.evidence().empty()) {
    sink.refuse(ExplanationCode::evidence_missing, SubjectKind::evidence_source, "",
             "no external evidence is bound to this facility control generation");
    result.blocked = true;
    result.outcome = DecisionOutcome::indeterminate;
    return result;
  }
  if (!(planned_digest == current)) {
    sink.refuse(ExplanationCode::evidence_digest_mismatch, SubjectKind::evidence_source, "",
             "the request names an evidence binding that is not the currently bound one");
    result.blocked = true;
    result.outcome = DecisionOutcome::stale_evidence;
    return result;
  }
  if (require_fresh && (!freshness.fresh || !(freshness.digest == current))) {
    sink.refuse(ExplanationCode::evidence_not_revalidated, SubjectKind::evidence_source, "",
             "the bound evidence has not been revalidated in this process incarnation");
    result.blocked = true;
    result.outcome = DecisionOutcome::stale_evidence;
    return result;
  }
  return result;
}

// True when an interlock of any severity covers the kind and the target. Empty lists cover
// everything.
bool interlock_in_scope(const Interlock& interlock, ActionKind kind,
                        const ActionTargetId& target) {
  return (interlock.scope_kinds.empty() ||
          std::find(interlock.scope_kinds.begin(), interlock.scope_kinds.end(), kind) !=
              interlock.scope_kinds.end()) &&
         (interlock.scope_targets.empty() ||
          std::find(interlock.scope_targets.begin(), interlock.scope_targets.end(), target) !=
              interlock.scope_targets.end());
}

StageOutcome stage_interlocks(const FacilityState& state, ActionKind kind,
                              const ActionTargetId& target, const StepSink& sink) {
  StageOutcome result;
  const Interlock* blocking = nullptr;
  for (const Interlock& interlock : state.interlocks()) {
    if (interlock.severity == InterlockSeverity::advisory) {
      if (interlock.state != InterlockState::cleared &&
          interlock_in_scope(interlock, kind, target)) {
        sink.add(ExplanationCode::interlock_advisory, SubjectKind::interlock,
                 interlock.id.view(), interlock.explanation);
      }
      continue;
    }
    if (blocking == nullptr && interlock_blocks(interlock, kind, target)) {
      blocking = &interlock;
    }
  }
  if (blocking != nullptr) {
    sink.refuse(blocking->state == InterlockState::unknown ? ExplanationCode::interlock_unknown
                                                           : ExplanationCode::interlock_engaged,
                SubjectKind::interlock, blocking->id.view(), blocking->explanation);
    result.blocked = true;
    result.outcome = DecisionOutcome::blocked_by_interlock;
  }
  return result;
}

StageOutcome stage_obligations(const FacilityState& state, ActionKind kind,
                               const ActionTargetId& target, const StepSink& sink) {
  StageOutcome result;
  for (const ProtectedObligation& obligation : state.obligations()) {
    if (!obligation_in_scope(obligation, kind, target)) {
      continue;
    }
    if (obligation.state == ObligationState::suspended) {
      if (!obligation.suspension.has_value() || obligation.suspension->authority.empty()) {
        sink.refuse(ExplanationCode::obligation_suspended_without_authority,
                 SubjectKind::obligation, obligation.id.view(),
                 "the obligation is recorded as suspended without a named external authority");
        result.blocked = true;
        result.outcome = DecisionOutcome::indeterminate;
        return result;
      }
      continue;
    }
    if (!obligation.continuity_required || !is_destructive_action(kind)) {
      continue;
    }
    sink.refuse(ExplanationCode::obligation_unserved, SubjectKind::obligation,
             obligation.id.view(), obligation.description);
    result.blocked = true;
    result.outcome = DecisionOutcome::blocked_by_obligation;
    return result;
  }
  return result;
}

StageOutcome stage_capacity(const FacilityState& state, const ActionIntent& intent,
                            const StepSink& sink) {
  StageOutcome result;
  if (intent.requested_load_kw == 0 || !action_declares_demand(intent.kind)) {
    return result;
  }
  std::uint64_t committed = 0;
  const CapacityCommitment* covering = nullptr;
  const CapacityCommitment* retired = nullptr;
  for (const CapacityCommitment& commitment : state.commitments()) {
    const bool in_scope = commitment.targets.empty() ||
                          std::find(commitment.targets.begin(), commitment.targets.end(),
                                    intent.target) != commitment.targets.end();
    if (!in_scope) {
      continue;
    }
    if (!commitment.active) {
      if (retired == nullptr) {
        retired = &commitment;
      }
      continue;
    }
    if (covering == nullptr) {
      covering = &commitment;
    }
    auto total = checked_accumulate(committed, commitment.committed_kw);
    if (!total.has_value()) {
      sink.refuse(ExplanationCode::arithmetic_overflow, SubjectKind::commitment,
               commitment.id.view(),
               "the committed capacity covering this target overflows 64-bit arithmetic");
      result.blocked = true;
      result.outcome = DecisionOutcome::invalid_request;
      return result;
    }
    committed = total.value();
  }
  if (covering == nullptr) {
    if (retired != nullptr) {
      sink.refuse(ExplanationCode::capacity_commitment_retired, SubjectKind::commitment,
                  retired->id.view(),
                  "every capacity commitment covering this target has been retired; the "
                  "absence of a commitment is not evidence of zero demand");
    } else {
      sink.refuse(ExplanationCode::capacity_commitment_unknown, SubjectKind::commitment, "",
                  "no capacity commitment covers this target; the absence of a commitment "
                  "is not evidence of zero demand");
    }
    result.blocked = true;
    result.outcome = DecisionOutcome::indeterminate;
    return result;
  }
  if (intent.requested_load_kw > committed) {
    sink.refuse(ExplanationCode::capacity_commitment_exceeded, SubjectKind::commitment,
                covering->id.view(),
                "the declared demand exceeds the committed capacity available for target " +
                    intent.target.value());
    result.blocked = true;
    result.outcome = DecisionOutcome::blocked_by_capacity;
    return result;
  }
  return result;
}

struct PermissionStage {
  StageOutcome result;
  const PermissionGrant* grant = nullptr;
};

PermissionStage stage_permission(const FacilityState& state, ActionKind kind,
                                 const ActionTargetId& target, const StepSink& sink) {
  PermissionStage stage;
  // A new grant supersedes every active one it overlaps, so the newest covering grant is the
  // one that counts when none is usable. An older one only says that it was replaced.
  const PermissionGrant* newest = nullptr;
  ExplanationCode reason = ExplanationCode::permission_missing;
  std::string_view detail;
  for (const PermissionGrant& grant : state.permissions()) {
    if (!permission_covers(grant, kind, target)) {
      continue;
    }
    const auto rejection =
        permission_rejection(grant, kind, target, state.generation(), state.revision());
    newest = &grant;
    if (rejection.has_value()) {
      reason = permission_rejection_code(rejection.value());
      detail = "the newest permission covering this action is not usable";
    } else if (!(grant.evidence.digest() == state.evidence().digest())) {
      reason = ExplanationCode::permission_evidence_mismatch;
      detail = "the grant was issued against a different evidence binding than the one "
               "currently bound";
    } else if (grant.policy_revision != state.policy_revision()) {
      reason = ExplanationCode::permission_policy_mismatch;
      detail = "the grant was issued under a different power policy revision";
    } else {
      stage.grant = &grant;
      return stage;
    }
  }
  if (newest == nullptr) {
    sink.refuse(ExplanationCode::permission_missing, SubjectKind::permission, "",
                "no permission covers this action kind and target");
  } else {
    sink.refuse(reason, SubjectKind::permission, std::to_string(newest->id.value()),
                std::string(detail));
  }
  stage.result.blocked = true;
  stage.result.outcome = DecisionOutcome::unauthorized;
  return stage;
}

bool condition_matches(const FacilityState& state, const ActionIntent& intent,
                       const PolicyCondition& condition) {
  switch (condition.kind) {
    case PolicyConditionKind::always:
      return true;
    case PolicyConditionKind::mode_is:
      return state.mode() == condition.mode;
    case PolicyConditionKind::action_kind_is:
      return intent.kind == condition.action_kind;
    case PolicyConditionKind::target_is:
      return intent.target == condition.target;
    case PolicyConditionKind::interlock_state_is:
      for (const Interlock& interlock : state.interlocks()) {
        if (interlock.state == condition.interlock_state) {
          return true;
        }
      }
      return false;
    case PolicyConditionKind::obligation_state_is:
      for (const ProtectedObligation& obligation : state.obligations()) {
        if (obligation.state == condition.obligation_state) {
          return true;
        }
      }
      return false;
    case PolicyConditionKind::evidence_source_present:
      return state.evidence().contains(condition.evidence_source);
    case PolicyConditionKind::requested_load_at_least:
      return intent.requested_load_kw >= condition.threshold_kw;
  }
  return false;
}

PolicyEvaluation evaluate_policy_rules(const FacilityState& state, const ActionIntent& intent) {
  PolicyEvaluation evaluation;
  evaluation.revision = state.policy().revision();
  bool denied = false;
  bool has_requirement = false;
  bool has_allow = false;
  PolicyOutcome requirement = PolicyOutcome::no_match;
  for (const PolicyRule& rule : state.policy().rules()) {
    PolicyRuleTrace trace;
    trace.rule = rule.id;
    trace.order = rule.order;
    trace.effect = rule.effect;
    trace.matched = condition_matches(state, intent, rule.condition);
    trace.explanation = rule.explanation;
    if (trace.matched) {
      switch (rule.effect) {
        case PolicyEffect::deny:
          denied = true;
          break;
        case PolicyEffect::allow:
          has_allow = true;
          break;
        case PolicyEffect::require_permission:
          has_requirement = true;
          requirement = PolicyOutcome::require_permission;
          break;
        case PolicyEffect::require_revalidation:
          has_requirement = true;
          requirement = PolicyOutcome::require_revalidation;
          break;
      }
    }
    evaluation.trace.push_back(std::move(trace));
  }
  if (denied) {
    evaluation.outcome = PolicyOutcome::deny;
  } else if (has_requirement) {
    evaluation.outcome = requirement;
  } else if (has_allow) {
    evaluation.outcome = PolicyOutcome::allow;
  } else {
    evaluation.outcome = PolicyOutcome::no_match;
  }
  return evaluation;
}

// What a requirement of the policy is held against: is the bound evidence revalidated in this
// process, and does a usable permission cover the request.
struct PolicyFacts {
  bool evidence_fresh = false;
  bool permission_held = false;
};

ExplanationCode policy_effect_code(PolicyEffect effect) noexcept {
  switch (effect) {
    case PolicyEffect::allow:
      return ExplanationCode::policy_allowed;
    case PolicyEffect::deny:
      return ExplanationCode::policy_denied;
    case PolicyEffect::require_permission:
      return ExplanationCode::policy_requires_permission;
    case PolicyEffect::require_revalidation:
      return ExplanationCode::policy_requires_revalidation;
  }
  return ExplanationCode::policy_denied;
}

StageOutcome stage_policy(const FacilityState& state, const ActionIntent& intent,
                          const PolicyFacts& facts, const StepSink& sink) {
  StageOutcome result;
  const PolicyEvaluation evaluation = evaluate_policy_rules(state, intent);
  // The rule that refuses: the first matching deny, or else the first matching requirement
  // that is not met.
  const PolicyRuleTrace* refusing = nullptr;
  for (const PolicyRuleTrace& trace : evaluation.trace) {
    if (!trace.matched || trace.effect == PolicyEffect::allow) {
      continue;
    }
    if (trace.effect == PolicyEffect::require_permission ||
        trace.effect == PolicyEffect::require_revalidation) {
      const bool met = trace.effect == PolicyEffect::require_permission ? facts.permission_held
                                                                        : facts.evidence_fresh;
      if (!met && refusing == nullptr) {
        refusing = &trace;
      }
      continue;
    }
    refusing = &trace;
    break;
  }
  for (const PolicyRuleTrace& trace : evaluation.trace) {
    if (trace.matched && &trace != refusing) {
      sink.add(policy_effect_code(trace.effect), SubjectKind::rule, trace.rule.view(),
               trace.explanation);
    }
  }
  if (refusing != nullptr) {
    sink.refuse(policy_effect_code(refusing->effect), SubjectKind::rule, refusing->rule.view(),
                refusing->explanation);
  } else if (evaluation.outcome == PolicyOutcome::no_match) {
    sink.refuse(ExplanationCode::policy_no_match, SubjectKind::rule, "",
                "no policy rule authorizes this action; the default is refusal");
  } else {
    return result;
  }
  result.blocked = true;
  result.outcome = DecisionOutcome::denied;
  return result;
}

DecisionOutcome evaluate_action_pipeline(const FacilityState& state, const ActionIntent& intent,
                                         const EvidenceFreshness& freshness, const Limits& limits,
                                         std::vector<ExplanationStep>& steps,
                                         PermissionId* consumed_permission) {
  const StepSink sink{&limits, &steps};
  StageOutcome stage = stage_planned_against(state, intent.planned, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  stage = stage_evidence(state, intent.planned.evidence_digest, freshness, true, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  stage = stage_interlocks(state, intent.kind, intent.target, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  stage = stage_obligations(state, intent.kind, intent.target, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  stage = stage_capacity(state, intent, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  const PermissionStage permission = stage_permission(state, intent.kind, intent.target, sink);
  if (permission.result.blocked) {
    return permission.result.outcome;
  }
  if (consumed_permission != nullptr) {
    *consumed_permission = permission.grant->id;
  }
  // Fresh evidence and a usable permission were established by the stages above.
  stage = stage_policy(state, intent, PolicyFacts{true, true}, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  sink.accept(SubjectKind::action, intent.id.view(),
              "the action is authorized against the current generation, evidence binding, "
              "interlocks, obligations, capacity commitments, permission, and policy");
  return DecisionOutcome::accepted;
}

ActionKind mode_action_kind(const ModeTransitionRule& rule) noexcept {
  if (rule.requires_permission && rule.required_kind != 0) {
    return static_cast<ActionKind>(rule.required_kind);
  }
  switch (rule.to) {
    case OperatingMode::maintenance:
      return ActionKind::enter_maintenance;
    case OperatingMode::degraded:
      return ActionKind::set_load_limit;
    case OperatingMode::failover:
      return ActionKind::transfer_source;
    case OperatingMode::emergency:
      return ActionKind::declare_emergency;
    case OperatingMode::isolated:
      return ActionKind::isolate_bus;
    case OperatingMode::normal:
      return ActionKind::restore_normal;
  }
  return ActionKind::restore_normal;
}

// Step 1 for a mode transition: what is wrong with the request whatever the state is.
Status validate_mode_request_structure(const ModeTransitionRequest& request,
                                       const Limits& limits) {
  switch (request.target) {
    case OperatingMode::normal:
    case OperatingMode::maintenance:
    case OperatingMode::degraded:
    case OperatingMode::failover:
    case OperatingMode::emergency:
    case OperatingMode::isolated:
      break;
    default:
      return Status::failure(ErrorCode::invalid_argument,
                             "the requested operating mode is not one of the defined modes");
  }
  if (request.authority.empty()) {
    return Status::failure(ErrorCode::invalid_argument,
                           "a mode transition must name the external authority that requested "
                           "it");
  }
  for (const ObligationSuspension& suspension : request.suspensions) {
    if (suspension.obligation.empty()) {
      return Status::failure(ErrorCode::invalid_argument,
                             "a suspension must name the obligation it suspends");
    }
    if (suspension.record.reason.size() > limits.max_text_field_bytes) {
      return Status::failure(ErrorCode::limit_exceeded,
                             "the reason of a suspension exceeds the configured bound");
    }
  }
  return Status::success();
}

// Step 7 for a mode transition. It holds for deterioration records as well: no transition
// drops an obligation, and the refusal names it.
StageOutcome stage_obligation_plan(const FacilityState& state,
                                   const ModeTransitionRequest& request, const StepSink& sink) {
  StageOutcome result;
  const auto refuse = [&](ExplanationCode code, const ObligationId& obligation,
                          DecisionOutcome outcome, std::string detail) {
    sink.refuse(code, SubjectKind::obligation, obligation.view(), std::move(detail));
    result.blocked = true;
    result.outcome = outcome;
    return result;
  };
  if (!mode_preserves_continuity(request.target)) {
    for (const ProtectedObligation& obligation : state.obligations()) {
      if (!obligation.continuity_required || obligation.state != ObligationState::active) {
        continue;
      }
      const bool covered = std::any_of(
          request.suspensions.begin(), request.suspensions.end(),
          [&obligation](const ObligationSuspension& suspension) {
            return suspension.obligation == obligation.id && !suspension.record.authority.empty();
          });
      if (!covered) {
        return refuse(ExplanationCode::obligation_unserved, obligation.id,
                      DecisionOutcome::blocked_by_obligation,
                      "the target operating mode does not preserve continuity and this "
                      "continuity-required obligation has no authority-bound suspension");
      }
    }
  }
  for (auto suspension = request.suspensions.begin(); suspension != request.suspensions.end();
       ++suspension) {
    const ProtectedObligation* obligation = state.find_obligation(suspension->obligation);
    if (obligation == nullptr) {
      return refuse(ExplanationCode::obligation_unserved, suspension->obligation,
                    DecisionOutcome::blocked_by_obligation,
                    "the suspension names an obligation this facility does not have");
    }
    if (obligation->state != ObligationState::active) {
      return refuse(ExplanationCode::obligation_unserved, suspension->obligation,
                    DecisionOutcome::blocked_by_obligation,
                    "the suspension names an obligation that is not active");
    }
    if (suspension->record.authority.empty()) {
      return refuse(ExplanationCode::obligation_suspended_without_authority,
                    suspension->obligation, DecisionOutcome::blocked_by_obligation,
                    "a suspension must name the external authority that permitted it");
    }
    // The transition itself creates the next generation; none after it exists yet.
    if (suspension->record.generation > state.generation() &&
        suspension->record.generation.value() - state.generation().value() > 1) {
      return refuse(ExplanationCode::invalid_request, suspension->obligation,
                    DecisionOutcome::invalid_request,
                    "the suspension names a generation that does not exist yet");
    }
    if (std::any_of(request.suspensions.begin(), suspension,
                    [&suspension](const ObligationSuspension& earlier) {
                      return earlier.obligation == suspension->obligation;
                    })) {
      return refuse(ExplanationCode::mode_transition_refused, suspension->obligation,
                    DecisionOutcome::conflict,
                    "the same obligation is suspended twice in one transition");
    }
  }
  return result;
}

DecisionOutcome evaluate_mode_transition_pipeline(const FacilityState& state,
                                                  const ModeTransitionRequest& request,
                                                  const EvidenceFreshness& freshness,
                                                  const Limits& limits,
                                                  std::vector<ExplanationStep>& steps) {
  const StepSink sink{&limits, &steps};
  const Status structure = validate_mode_request_structure(request, limits);
  if (!structure.ok()) {
    sink.refuse(explanation_for_error(structure.error().code()), SubjectKind::mode,
                to_string(request.target), structure.error().message());
    return DecisionOutcome::invalid_request;
  }
  StageOutcome stage = stage_planned_against(state, request.planned, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  if (state.mode() == request.target) {
    sink.refuse(ExplanationCode::mode_transition_refused, SubjectKind::mode,
             to_string(request.target),
             "the facility is already in that operating mode");
    return DecisionOutcome::conflict;
  }
  const ModeTransitionRule* rule = find_mode_transition(state.mode(), request.target);
  if (rule == nullptr) {
    sink.refuse(ExplanationCode::mode_transition_refused, SubjectKind::mode,
             to_string(request.target),
             "the requested operating mode transition is not permitted by the mode "
             "transition table");
    return DecisionOutcome::conflict;
  }
  const bool planned_transition =
      rule->requires_fresh_evidence || rule->requires_permission ||
      rule->requires_obligation_plan || rule->requires_post_event_revalidation;
  if (!planned_transition) {
    // No transition drops an obligation, a deterioration record neither.
    stage = stage_obligation_plan(state, request, sink);
    if (stage.blocked) {
      return stage.outcome;
    }
    sink.accept(SubjectKind::mode, to_string(request.target),
                "a deterioration record is never blocked by missing evidence or a missing "
                "permission; it only tightens the requirements that later actions must meet");
    return DecisionOutcome::accepted;
  }
  stage = stage_evidence(state, request.planned.evidence_digest, freshness,
                         rule->requires_fresh_evidence, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  if (rule->requires_post_event_revalidation) {
    // Generations do not advance for metadata-only publications, so the ordering is
    // expressed in publication revisions: the revalidation must have happened in a
    // later publication than the one that recorded the event, which is the entry into
    // the failover, emergency or isolation the facility is leaving now.
    const StateRevision last_event = state.last_entry_revision(state.mode());
    if (!freshness.fresh || !(freshness.revalidated_revision > last_event)) {
      sink.refuse(ExplanationCode::evidence_not_revalidated, SubjectKind::mode,
                  to_string(state.mode()),
                  "leaving failover, emergency or isolation requires an evidence revalidation "
                  "performed after the facility entered it");
      return DecisionOutcome::stale_evidence;
    }
  }
  const auto facility_target = ActionTargetId::parse(kFacilityTargetId);
  if (!facility_target.has_value()) {
    return DecisionOutcome::unsupported;
  }
  const ActionKind kind = mode_action_kind(*rule);
  stage = stage_interlocks(state, kind, facility_target.value(), sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  stage = stage_obligation_plan(state, request, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  PolicyFacts facts;
  facts.evidence_fresh = freshness.fresh && freshness.digest == state.evidence().digest();
  if (rule->requires_permission) {
    const PermissionStage permission =
        stage_permission(state, kind, facility_target.value(), sink);
    if (permission.result.blocked) {
      return permission.result.outcome;
    }
    facts.permission_held = true;
  } else {
    // Only a policy rule can ask for one. Nothing is noted here.
    facts.permission_held = stage_permission(state, kind, facility_target.value(),
                                             StepSink{&limits, nullptr})
                                .grant != nullptr;
  }
  ActionIntent intent;
  const auto intent_id = ActionId::parse(std::string("mode-") + std::string(to_string(request.target)));
  if (!intent_id.has_value()) {
    return DecisionOutcome::unsupported;
  }
  intent.id = intent_id.value();
  intent.kind = kind;
  intent.target = facility_target.value();
  intent.planned = request.planned;
  stage = stage_policy(state, intent, facts, sink);
  if (stage.blocked) {
    return stage.outcome;
  }
  sink.accept(SubjectKind::mode, to_string(request.target),
              "the operating mode transition is authorized against the current generation, "
              "evidence binding, interlocks, obligations, permission, and policy");
  return DecisionOutcome::accepted;
}

}  // namespace

ControlPlane::~ControlPlane() = default;
ControlPlane::ControlPlane(ControlPlane&&) noexcept = default;
ControlPlane& ControlPlane::operator=(ControlPlane&&) noexcept = default;

namespace {

// Holds the mutation lock for one verb. A thread that already holds it is inside a
// publication (a commit observer called back), and waiting would be waiting for
// itself: held() is false then and the verb is refused.
class MutationGuard {
 public:
  MutationGuard(std::mutex& mutex, std::atomic<std::thread::id>& owner)
      : mutex_(mutex), owner_(owner) {
    if (owner_.load() == std::this_thread::get_id()) {
      return;
    }
    mutex_.lock();
    owner_.store(std::this_thread::get_id());
    held_ = true;
  }
  ~MutationGuard() {
    if (held_) {
      owner_.store(std::thread::id{});
      mutex_.unlock();
    }
  }
  MutationGuard(const MutationGuard&) = delete;
  MutationGuard& operator=(const MutationGuard&) = delete;

  [[nodiscard]] bool held() const noexcept { return held_; }

 private:
  std::mutex& mutex_;
  std::atomic<std::thread::id>& owner_;
  bool held_ = false;
};

constexpr std::string_view kNotOpen = "the control plane is not open";
constexpr std::string_view kReentrant =
    "a commit observer cannot call a mutation verb while its publication is in progress";

// Step 1 for every mutation: the payload built from the request is one this store can
// read back within its bounds, before anything else about the request is judged.
Status record_structure(const TransitionRecord& record, const Limits& limits) {
  if (record.payload.size() > transition_payload_bound(limits)) {
    return Status::failure(ErrorCode::limit_exceeded,
                           "the request exceeds the configured transition payload bound");
  }
  CanonicalReader reader(record.payload);
  const auto complete = [&reader](const auto& decoded) -> Status {
    if (!decoded.has_value()) {
      return Status(decoded.error());
    }
    return reader.expect_end();
  };
  const auto identity = [&reader, &complete](const auto& parse, std::size_t max_bytes) -> Status {
    const auto text = decode_identity_payload(reader, max_bytes);
    if (!text.has_value()) {
      return Status(text.error());
    }
    return complete(parse(text.value()));
  };
  switch (record.kind) {
    case TransitionKind::facility_bootstrap:
      return complete(decode_bootstrap_payload(reader, limits));
    case TransitionKind::mode_transition:
      return complete(decode_mode_transition_payload(reader, limits));
    case TransitionKind::evidence_rebound:
      return complete(EvidenceBinding::decode(reader, limits));
    case TransitionKind::interlock_recorded:
      return complete(decode_interlock(reader, limits));
    case TransitionKind::interlock_removed:
      return identity([](const std::string& text) { return InterlockId::parse(text); },
                      InterlockId::kMaxLength);
    case TransitionKind::obligation_recorded:
      return complete(decode_obligation(reader, limits));
    case TransitionKind::obligation_removed:
      return identity([](const std::string& text) { return ObligationId::parse(text); },
                      ObligationId::kMaxLength);
    case TransitionKind::commitment_recorded:
      return complete(decode_commitment(reader, limits));
    case TransitionKind::commitment_removed:
      return identity([](const std::string& text) { return CapacityCommitmentId::parse(text); },
                      CapacityCommitmentId::kMaxLength);
    case TransitionKind::permission_granted:
      return complete(decode_permission(reader, limits));
    case TransitionKind::permission_retired:
      return complete(decode_permission_retire_payload(reader, limits));
    case TransitionKind::policy_rebound:
      return complete(PowerPolicy::decode(reader, limits));
    case TransitionKind::attempt_authorized:
      return complete(decode_attempt_authorized_payload(reader, limits));
    case TransitionKind::attempt_issued:
    case TransitionKind::attempt_acknowledged:
    case TransitionKind::attempt_effect_observed:
    case TransitionKind::attempt_effect_failed:
    case TransitionKind::attempt_verified:
    case TransitionKind::attempt_verification_failed:
    case TransitionKind::attempt_cancelled:
    case TransitionKind::attempt_superseded:
      return complete(decode_attempt_transition_payload(reader, limits));
  }
  return Status::failure(ErrorCode::invalid_argument, "the transition kind is unknown");
}

template <class T>
bool same_members(std::vector<T> a, std::vector<T> b) {
  std::sort(a.begin(), a.end());
  std::sort(b.begin(), b.end());
  a.erase(std::unique(a.begin(), a.end()), a.end());
  b.erase(std::unique(b.begin(), b.end()), b.end());
  return a == b;
}

bool same_intent(const ActionIntent& a, const ActionIntent& b) {
  return a.id == b.id && a.kind == b.kind && a.target == b.target &&
         a.requested_load_kw == b.requested_load_kw;
}

// Compares the committed payload with the one of the request. A committed payload that
// the bounds of this store no longer read cannot be told apart and counts as the same.
template <class Decode, class Same>
bool same_payload(const Bytes& committed, const Bytes& requested, const Decode& decode,
                  const Same& same) {
  CanonicalReader committed_reader(committed);
  CanonicalReader requested_reader(requested);
  const auto a = decode(committed_reader);
  const auto b = decode(requested_reader);
  return !a.has_value() || !b.has_value() || same(a.value(), b.value());
}

// True when the request repeats the operation that was committed under its key. What a
// caller fills in from the state of the moment - the planned authority, the issue and
// expiry marks of a grant, declared generations, the next policy revision, ticks, the
// evidence behind a commitment - does not make a retry a different operation. The
// transition log is bounded: when the committed payload has been retired from it, the
// kind and the attempt record are what is left to compare.
bool repeats_operation(const FacilityState& state, const CommittedOperation& prior,
                       const TransitionRecord& record, const Limits& limits) {
  if (prior.kind != record.kind) {
    return false;
  }
  const auto& log = state.transition_log();
  const auto logged = std::find_if(log.begin(), log.end(), [&prior](const auto& entry) {
    return entry.revision == prior.revision;
  });
  if (logged == log.end()) {
    const AttemptRecord* attempt = record.kind == TransitionKind::attempt_authorized
                                       ? state.find_attempt(prior.attempt)
                                       : nullptr;
    if (attempt == nullptr) {
      return true;
    }
    CanonicalReader reader(record.payload);
    const auto requested = decode_attempt_authorized_payload(reader, limits);
    return !requested.has_value() ||
           same_intent(attempt->intent, requested.value().attempt.intent);
  }
  const Bytes& committed = logged->payload;
  const Bytes& requested = record.payload;
  switch (record.kind) {
    case TransitionKind::facility_bootstrap:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_bootstrap_payload(in, limits); },
          [](const BootstrapPayload& a, const BootstrapPayload& b) {
            return a.facility == b.facility && a.mode == b.mode &&
                   a.evidence.matches(b.evidence);
          });
    case TransitionKind::mode_transition:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_mode_transition_payload(in, limits); },
          [](const ModeTransitionPayload& a, const ModeTransitionPayload& b) {
            return a.to == b.to && a.authority == b.authority &&
                   std::equal(a.suspensions.begin(), a.suspensions.end(), b.suspensions.begin(),
                              b.suspensions.end(),
                              [](const ObligationSuspension& x, const ObligationSuspension& y) {
                                return x.obligation == y.obligation &&
                                       x.record.authority == y.record.authority;
                              });
          });
    case TransitionKind::evidence_rebound:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return EvidenceBinding::decode(in, limits); },
          [](const EvidenceBinding& a, const EvidenceBinding& b) { return a.matches(b); });
    case TransitionKind::interlock_recorded:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_interlock(in, limits); },
          [](const Interlock& a, const Interlock& b) {
            return a.id == b.id && a.source == b.source && a.severity == b.severity &&
                   a.state == b.state && same_members(a.scope_kinds, b.scope_kinds) &&
                   same_members(a.scope_targets, b.scope_targets) &&
                   a.explanation == b.explanation;
          });
    case TransitionKind::obligation_recorded:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_obligation(in, limits); },
          [](const ProtectedObligation& a, const ProtectedObligation& b) {
            return a.id == b.id && a.authority_source == b.authority_source &&
                   a.authority_reference == b.authority_reference &&
                   same_members(a.scope_kinds, b.scope_kinds) &&
                   same_members(a.scope_targets, b.scope_targets) && a.state == b.state &&
                   a.continuity_required == b.continuity_required &&
                   a.suspension.has_value() == b.suspension.has_value() &&
                   (!a.suspension.has_value() ||
                    a.suspension->authority == b.suspension->authority) &&
                   a.description == b.description;
          });
    case TransitionKind::commitment_recorded:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_commitment(in, limits); },
          [](const CapacityCommitment& a, const CapacityCommitment& b) {
            return a.id == b.id && a.source == b.source &&
                   a.authority_reference == b.authority_reference &&
                   a.committed_kw == b.committed_kw && a.active == b.active &&
                   same_members(a.targets, b.targets);
          });
    case TransitionKind::permission_granted:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) { return decode_permission(in, limits); },
          [](const PermissionGrant& a, const PermissionGrant& b) {
            return same_members(a.kinds, b.kinds) && same_members(a.targets, b.targets) &&
                   a.granted_by == b.granted_by && a.max_uses == b.max_uses;
          });
    case TransitionKind::policy_rebound:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) -> Result<Digest> {
            auto policy = PowerPolicy::decode(in, limits);
            if (!policy.has_value()) {
              return policy.error();
            }
            auto rules = PowerPolicy::create(PolicyRevision(1), policy.value().rules(), limits);
            if (!rules.has_value()) {
              return rules.error();
            }
            return rules.value().digest();
          },
          [](const Digest& a, const Digest& b) { return a == b; });
    case TransitionKind::attempt_authorized:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) {
            return decode_attempt_authorized_payload(in, limits);
          },
          [](const AttemptAuthorizedPayload& a, const AttemptAuthorizedPayload& b) {
            return same_intent(a.attempt.intent, b.attempt.intent);
          });
    case TransitionKind::attempt_issued:
    case TransitionKind::attempt_acknowledged:
    case TransitionKind::attempt_effect_observed:
    case TransitionKind::attempt_effect_failed:
    case TransitionKind::attempt_verified:
    case TransitionKind::attempt_verification_failed:
    case TransitionKind::attempt_cancelled:
    case TransitionKind::attempt_superseded:
      return same_payload(
          committed, requested,
          [&limits](CanonicalReader& in) {
            return decode_attempt_transition_payload(in, limits);
          },
          [](const AttemptTransitionPayload& a, const AttemptTransitionPayload& b) {
            const auto adapter = [](const AttemptTransitionPayload& step) {
              if (step.acknowledgement.has_value()) {
                return step.acknowledgement->adapter;
              }
              if (step.effect.has_value()) {
                return step.effect->adapter;
              }
              return step.verification.has_value() ? step.verification->verifier : AdapterId{};
            };
            return a.attempt == b.attempt && a.event == b.event &&
                   a.payload_digest == b.payload_digest && adapter(a) == adapter(b);
          });
    case TransitionKind::interlock_removed:
    case TransitionKind::obligation_removed:
    case TransitionKind::commitment_removed:
    case TransitionKind::permission_retired:
      break;
  }
  return committed == requested;
}

// Fills what the engine assigns to a grant: its identity, and for everything the caller
// left open the authority of the moment. The grant itself is published at the next
// revision, so the shortest lifetime that can be used at all ends one revision later.
Status complete_grant(PermissionGrant& grant, const FacilityState& state) {
  grant.id = state.next_permission_id();
  if (grant.issued_generation.is_zero()) {
    grant.issued_generation = state.generation();
  }
  if (grant.issued_revision.is_zero()) {
    grant.issued_revision = state.revision();
  }
  if (grant.expiry_generation.is_zero()) {
    auto next = checked_increment(
        std::max(grant.issued_generation.value(), state.generation().value()));
    if (!next.has_value()) {
      return Status(next.error());
    }
    grant.expiry_generation = ControlGeneration(next.value());
  }
  if (grant.expiry_revision.is_zero()) {
    auto published = checked_increment(state.revision().value());
    if (!published.has_value()) {
      return Status(published.error());
    }
    auto next = checked_increment(std::max(grant.issued_revision.value(), published.value()));
    if (!next.has_value()) {
      return Status(next.error());
    }
    grant.expiry_revision = StateRevision(next.value());
  }
  if (grant.max_uses == 0) {
    grant.max_uses = 1;
  }
  grant.updated_revision = state.revision();
  if (grant.evidence.empty()) {
    grant.evidence = state.evidence();
  }
  if (grant.policy_revision.is_zero()) {
    grant.policy_revision = state.policy_revision();
  }
  return Status::success();
}

// An accepted decision keeps the trace of the evaluation that allowed it in front of the
// publication step, so "why was this allowed" is answerable from the decision alone.
void keep_evaluation_trace(std::vector<ExplanationStep> evaluation,
                           AuthorizationDecision& decision, const Limits& limits) {
  if (decision.outcome != DecisionOutcome::accepted) {
    return;
  }
  for (ExplanationStep& step : decision.steps) {
    if (evaluation.size() < limits.max_explanation_steps) {
      evaluation.push_back(std::move(step));
    }
  }
  decision.steps = std::move(evaluation);
}

RevalidationReport describe_revalidation(const FacilityState* state,
                                         const EvidenceFreshness& freshness) {
  RevalidationReport report;
  if (state != nullptr) {
    report.bound_digest = state->evidence().digest();
    report.bound_sources = state->evidence().size();
  }
  report.fresh_digest = freshness.digest;
  report.evidence_fresh =
      freshness.fresh && state != nullptr && freshness.digest == report.bound_digest;
  report.revalidated_in_this_incarnation = freshness.fresh;
  report.revalidated_generation = freshness.revalidated_generation;
  report.revalidated_revision = freshness.revalidated_revision;
  if (state == nullptr) {
    report.detail = "the store holds no authoritative generation";
  } else if (report.evidence_fresh) {
    report.detail = "the bound evidence was revalidated in this process incarnation";
  } else if (freshness.fresh) {
    report.detail = "the revalidated evidence no longer matches the bound evidence";
  } else {
    report.detail =
        "the bound evidence has not been revalidated in this process incarnation; "
        "persisted evidence references are bindings, not freshness claims";
  }
  return report;
}

// How far the attempt got, told by its record alone. An adapter that refused the command
// leaves an attempt that failed without an acknowledgement: nothing was issued then.
void describe_progress(const AttemptRecord& record, ActuationOutcome& outcome) {
  const auto recorded = [&record](AttemptEventKind kind) {
    return std::any_of(record.events.begin(), record.events.end(),
                       [kind](const AttemptEvent& event) { return event.kind == kind; });
  };
  outcome.final_state = record.state;
  outcome.acknowledged = record.acknowledgement.has_value();
  outcome.command_issued =
      recorded(AttemptEventKind::issued) &&
      (outcome.acknowledged || record.state != AttemptState::effect_failed);
  outcome.effect_observed = recorded(AttemptEventKind::effect_observed);
  outcome.verified = record.state == AttemptState::verified;
}

// The payload of each step an attempt can take, shared by the public verbs and actuate().
AttemptTransitionPayload issued_step(AttemptId attempt, const Digest& command, std::string detail) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = AttemptEventKind::issued;
  payload.payload_digest = command;
  payload.detail = std::move(detail);
  payload.resulting_state = AttemptState::issued;
  return payload;
}

AttemptTransitionPayload acknowledged_step(AttemptId attempt,
                                           const Acknowledgement& acknowledgement) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = AttemptEventKind::acknowledged;
  payload.payload_digest = acknowledgement.command_digest;
  payload.detail = acknowledgement.detail;
  payload.resulting_state = AttemptState::acknowledged;
  payload.acknowledgement = acknowledgement;
  return payload;
}

AttemptTransitionPayload effect_step(AttemptId attempt, const ObservedEffect& effect,
                                     bool observed) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event =
      observed ? AttemptEventKind::effect_observed : AttemptEventKind::effect_failed;
  payload.payload_digest = effect.observation_digest;
  payload.detail = effect.detail;
  payload.resulting_state = observed ? AttemptState::effect_observed : AttemptState::effect_failed;
  payload.effect = effect;
  return payload;
}

AttemptTransitionPayload verification_step(AttemptId attempt,
                                           const VerificationReport& verification) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = verification.matches_intent ? AttemptEventKind::verification_passed
                                              : AttemptEventKind::verification_failed;
  payload.payload_digest = verification.evidence_digest;
  payload.detail = verification.detail;
  payload.resulting_state = verification.matches_intent ? AttemptState::verified
                                                        : AttemptState::verification_failed;
  payload.verification = verification;
  return payload;
}

// Calls into the adapter of the embedding process. What it throws is a failure of the
// call like any other and never leaves the engine as an exception.
template <class T, class Call>
Result<T> call_adapter(const Call& call, bool& threw) {
  threw = false;
  try {
    return call();
  } catch (const std::exception& error) {
    threw = true;
    return Error(ErrorCode::internal_failure,
                 std::string("the adapter threw an exception: ") + error.what());
  } catch (...) {
    threw = true;
    return Error(ErrorCode::internal_failure, "the adapter threw an exception");
  }
}

// The text of an adapter failure within the bound of a recorded detail, cut between two
// characters.
std::string bounded_detail(const std::string& text, std::size_t max_bytes) {
  if (text.size() <= max_bytes) {
    return text;
  }
  std::size_t end = max_bytes;
  while (end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0u) == 0x80u) {
    --end;
  }
  return text.substr(0, end);
}

std::string first_reason(const AuthorizationDecision& decision) {
  return decision.steps.empty() ? std::string(to_string(decision.outcome))
                                : decision.steps.front().detail;
}

}  // namespace

Result<ControlPlane> ControlPlane::open(const std::string& root, StoreOpenMode mode,
                                        EngineOptions options) {
  StoreOptions store_options;
  store_options.limits = options.limits;
  store_options.retained_publications = options.retained_publications;
  store_options.commit_observer = options.commit_observer;
  auto store = DurableStore::open(root, mode, store_options);
  if (!store.has_value()) {
    return store.error();
  }
  ControlPlane plane;
  plane.store_ = std::move(store).value();
  plane.runtime_ = std::make_unique<Runtime>();
  // Recovery never makes persisted evidence fresh. EvidenceFreshness is runtime state and
  // starts false in every process incarnation.
  plane.set_freshness(EvidenceFreshness{});
  return plane;
}

bool ControlPlane::is_open() const noexcept {
  return runtime_ != nullptr && !runtime_->closed.load();
}

const std::string& ControlPlane::root() const noexcept {
  static const std::string none;
  return runtime_ == nullptr ? none : store_.root();
}

StoreOpenMode ControlPlane::mode() const noexcept {
  return runtime_ == nullptr ? StoreOpenMode::read_only : store_.mode();
}

const Limits& ControlPlane::limits() const noexcept {
  return runtime_ == nullptr ? Limits::defaults() : store_.limits();
}

const DurableStore& ControlPlane::store() const noexcept { return store_; }

void ControlPlane::close() {
  if (runtime_ == nullptr) {
    return;
  }
  runtime_->closed.store(true);
  set_freshness(EvidenceFreshness{});
  store_.close();
}

EvidenceFreshness ControlPlane::read_freshness() const {
  if (!is_open()) {
    return EvidenceFreshness{};
  }
  std::lock_guard<std::mutex> guard(runtime_->mutex);
  return runtime_->value;
}

void ControlPlane::set_freshness(const EvidenceFreshness& freshness) {
  if (runtime_ == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> guard(runtime_->mutex);
  runtime_->value = freshness;
}

std::shared_ptr<const FacilityState> ControlPlane::authoritative_state() const {
  if (runtime_ == nullptr) {
    return nullptr;
  }
  return store_.state_pointer();
}

Result<FacilitySnapshot> ControlPlane::current_snapshot() const {
  auto pointer = authoritative_state();
  if (!pointer) {
    return Error(ErrorCode::not_found,
                 "this store holds no authoritative facility control generation");
  }
  return FacilitySnapshot(std::move(pointer));
}

Result<FacilitySnapshot> ControlPlane::snapshot() const { return current_snapshot(); }

RevalidationReport ControlPlane::revalidation_status() const {
  // Freshness first: a binding published after it was read is then reported as not
  // revalidated, never the other way round.
  const EvidenceFreshness freshness = read_freshness();
  const auto pointer = authoritative_state();
  return describe_revalidation(pointer.get(), freshness);
}

Result<ControlPlaneStatus> ControlPlane::status() const {
  ControlPlaneStatus status;
  if (runtime_ == nullptr) {
    status.revalidation = describe_revalidation(nullptr, EvidenceFreshness{});
    return status;
  }
  // Everything below describes one publication. The head marker is read next to the
  // state, and both are read again when a publication completed in between.
  EvidenceFreshness freshness = read_freshness();
  auto pointer = authoritative_state();
  status.head = store_.head();
  for (int again = 0;
       again < 8 &&
       (pointer ? status.head.revision != pointer->revision() : status.head.present);
       ++again) {
    freshness = read_freshness();
    pointer = authoritative_state();
    status.head = store_.head();
  }
  status.open_report = store_.open_report();
  status.writer = store_.writer_status();
  status.revalidation = describe_revalidation(pointer.get(), freshness);
  if (!pointer) {
    return status;
  }
  const FacilityState& state = *pointer;
  status.authoritative_generation_present = state.has_authoritative_generation();
  status.facility = state.facility();
  status.incarnation = state.incarnation();
  status.generation = state.generation();
  status.revision = state.revision();
  status.policy_revision = state.policy_revision();
  status.tick = state.tick();
  status.mode = state.mode();
  status.evidence_digest = state.evidence().digest();
  status.state_digest = state.canonical_digest();
  status.interlock_count = state.interlocks().size();
  for (const Interlock& interlock : state.interlocks()) {
    if (interlock.state != InterlockState::cleared &&
        interlock.severity != InterlockSeverity::advisory) {
      ++status.blocking_interlock_count;
    }
  }
  status.obligation_count = state.obligations().size();
  for (const ProtectedObligation& obligation : state.obligations()) {
    if (obligation.continuity_required && obligation.state == ObligationState::active) {
      ++status.unserved_obligation_count;
    }
  }
  status.commitment_count = state.commitments().size();
  for (const PermissionGrant& grant : state.permissions()) {
    if (grant.state == PermissionState::active) {
      ++status.active_permission_count;
    }
  }
  status.attempt_count = state.attempts().size();
  for (const AttemptRecord& attempt : state.attempts()) {
    if (!attempt_is_terminal(attempt.state)) {
      ++status.open_attempt_count;
    }
  }
  return status;
}

Result<PolicyEvaluation> ControlPlane::evaluate_policy(const ActionIntent& intent) const {
  auto pointer = authoritative_state();
  if (!pointer) {
    return Error(ErrorCode::not_found,
                 "this store holds no authoritative facility control generation");
  }
  return evaluate_policy_rules(*pointer, intent);
}

Result<AuthorizationDecision> ControlPlane::evaluate_action(const ActionIntent& intent) const {
  const Limits& scope = limits();
  AuthorizationDecision decision;
  auto pointer = authoritative_state();
  if (!pointer) {
    decision.outcome = DecisionOutcome::invalid_request;
    StepSink{&scope, &decision.steps}.add(ExplanationCode::invalid_request,
                                          SubjectKind::action, intent.id.view(),
                                          "no authoritative facility control generation exists");
    return decision;
  }
  const FacilityState& state = *pointer;
  decision.authoritative_generation = state.generation();
  decision.authoritative_revision = state.revision();
  decision.policy_revision = state.policy_revision();
  decision.evidence_digest = state.evidence().digest();
  decision.planned_generation = intent.planned.generation;

  const Status structure = validate_intent_structure(intent, scope);
  if (!structure.ok()) {
    decision.outcome = DecisionOutcome::invalid_request;
    StepSink{&scope, &decision.steps}.add(ExplanationCode::invalid_request,
                                          SubjectKind::action, intent.id.view(),
                                          structure.error().message());
    return decision;
  }
  const EvidenceFreshness freshness = read_freshness();
  decision.outcome = evaluate_action_pipeline(state, intent, freshness, scope, decision.steps,
                                              nullptr);
  return decision;
}

Result<StoreIntegrityReport> ControlPlane::verify_store() const {
  if (runtime_ == nullptr) {
    return Error(ErrorCode::not_authoritative, std::string(kNotOpen));
  }
  return store_.verify_integrity();
}

Result<ReplayReport> ControlPlane::verify_replay() const {
  if (runtime_ == nullptr) {
    return Error(ErrorCode::not_authoritative, std::string(kNotOpen));
  }
  return store_.verify_deterministic_replay();
}

Result<WriterLease> ControlPlane::acquire_writer() {
  if (!is_open()) {
    return Error(ErrorCode::not_authoritative, std::string(kNotOpen));
  }
  const MutationGuard guard(runtime_->commit_mutex, runtime_->mutating_thread);
  if (!guard.held()) {
    return Error(ErrorCode::conflict, std::string(kReentrant));
  }
  const StateRevision before = store_.head().revision;
  auto lease = store_.acquire_writer();
  if (lease.has_value() && store_.head().revision != before) {
    // Another writer published since this handle last read the store, and the state it
    // left behind is adopted with the authority. That is a recovery like any other: a
    // binding this process did not publish is not fresh, even when it names the
    // evidence that was revalidated here before.
    set_freshness(EvidenceFreshness{});
  }
  return lease;
}

Status ControlPlane::release_writer(const WriterLease& lease) {
  if (runtime_ == nullptr) {
    return Status::failure(ErrorCode::not_authoritative, std::string(kNotOpen));
  }
  return store_.release_writer(lease);
}

Status ControlPlane::ensure_writer(const WriterLease& lease) const {
  if (mode() != StoreOpenMode::read_write) {
    return Status::failure(ErrorCode::not_authoritative,
                           "the control plane was opened read-only and cannot mutate");
  }
  return store_.validate_writer(lease);
}

template <class Body>
Result<AuthorizationDecision> ControlPlane::serialized(const Body& body) {
  const auto refuse = [this](ErrorCode code, std::string_view message) {
    AuthorizationDecision decision;
    decision.outcome = outcome_for_error(code);
    StepSink{&limits(), &decision.steps}.add(ExplanationCode::request_failed_closed,
                                             SubjectKind::none, "", std::string(message));
    return decision;
  };
  if (runtime_ == nullptr) {
    return refuse(ErrorCode::not_authoritative, kNotOpen);
  }
  const MutationGuard guard(runtime_->commit_mutex, runtime_->mutating_thread);
  if (!guard.held()) {
    return refuse(ErrorCode::conflict, kReentrant);
  }
  return body();
}

bool ControlPlane::settle_request(const WriterLease& lease, const PlannedAgainst& planned,
                                  const IdempotencyKey& key, const TransitionRecord& record,
                                  const Status& structure, const FacilityState* state,
                                  AttemptId resulting_attempt,
                                  const ExplanationSubject& subject,
                                  AuthorizationDecision& decision) const {
  const Limits& scope = limits();
  const StepSink sink{&scope, &decision.steps};
  decision.planned_generation = planned.generation;
  decision.idempotency_key = key;
  if (state != nullptr) {
    decision.authoritative_generation = state->generation();
    decision.authoritative_revision = state->revision();
    decision.policy_revision = state->policy_revision();
    decision.evidence_digest = state->evidence().digest();
  }

  const Status structural = structure.ok() ? record_structure(record, scope) : structure;
  if (!structural.ok()) {
    decision.outcome = DecisionOutcome::invalid_request;
    sink.add(structural.error().code() == ErrorCode::limit_exceeded
                 ? ExplanationCode::limit_exceeded
                 : ExplanationCode::invalid_request,
             subject.kind, subject.id, structural.error().message());
    return true;
  }

  // Step 2 of the precedence chain: an already committed operation is returned
  // before the writer authority or any staleness check can reject it. A retry can
  // come from a successor of the writer that committed it.
  const CommittedOperation* prior =
      state == nullptr || key.is_zero() ? nullptr : state->find_operation(key);
  if (prior != nullptr) {
    if (!repeats_operation(*state, *prior, record, scope)) {
      decision.outcome = DecisionOutcome::conflict;
      sink.add(ExplanationCode::attempt_conflict, SubjectKind::attempt,
               std::to_string(prior->attempt.value()),
               "this idempotency key was already committed at revision " +
                   std::to_string(prior->revision.value()) + " for a different operation (" +
                   std::string(to_string(prior->kind)) + "); a new operation needs a new key");
      return true;
    }
    decision.outcome = DecisionOutcome::replayed;
    decision.authoritative_generation = prior->generation;
    decision.authoritative_revision = prior->revision;
    const AttemptId attempt = prior->attempt.is_zero() ? resulting_attempt : prior->attempt;
    if (!attempt.is_zero()) {
      decision.attempt = attempt;
    }
    if (record.kind == TransitionKind::attempt_authorized) {
      // An authorization is only accepted for exactly the authority it was planned
      // against, so the attempt still names the policy and the evidence it was
      // judged by.
      if (const AttemptRecord* authorized = state->find_attempt(attempt)) {
        decision.policy_revision = authorized->intent.planned.policy_revision;
        decision.evidence_digest = authorized->intent.planned.evidence_digest;
      }
    }
    sink.add(ExplanationCode::idempotent_replay, SubjectKind::attempt,
             std::to_string(attempt.value()),
             "this idempotency key was already committed at revision " +
                 std::to_string(prior->revision.value()) +
                 "; the recorded result is returned unchanged");
    return true;
  }

  const Status authority = ensure_writer(lease);
  if (!authority.ok()) {
    // A superseded controller epoch is a typed outcome with an explanation, not an
    // I/O error: the caller asked a well-formed question and the answer is that this
    // process is no longer the writer authority.
    decision.outcome = outcome_for_error(authority.error().code());
    sink.add(explanation_for_error(authority.error().code()), SubjectKind::mode, "",
             authority.error().message());
    return true;
  }

  const bool bootstrap = record.kind == TransitionKind::facility_bootstrap;
  if (state == nullptr && !bootstrap) {
    decision.outcome = DecisionOutcome::invalid_request;
    sink.add(ExplanationCode::invalid_request, subject.kind, subject.id,
             "no authoritative generation exists");
    return true;
  }
  if (state != nullptr && bootstrap) {
    decision.outcome = DecisionOutcome::conflict;
    sink.add(ExplanationCode::mode_transition_refused, subject.kind, subject.id,
             "this store already holds an authoritative generation");
    return true;
  }
  return false;
}

Result<AuthorizationDecision> ControlPlane::commit_record(
    const WriterLease& lease, const PlannedAgainst& planned, const IdempotencyKey& key,
    bool check_planned, bool require_fresh_evidence, TransitionRecord record,
    AttemptId resulting_attempt, const Status& structure) {
  return serialized([&]() {
    return commit_record_locked(lease, planned, key, check_planned, require_fresh_evidence,
                                std::move(record), resulting_attempt, structure);
  });
}

Result<AuthorizationDecision> ControlPlane::commit_record_locked(
    const WriterLease& lease, const PlannedAgainst& planned, const IdempotencyKey& key,
    bool check_planned, bool require_fresh_evidence, TransitionRecord record,
    AttemptId resulting_attempt, const Status& structure) {
  const Limits& scope = limits();
  AuthorizationDecision decision;
  const auto pointer = authoritative_state();
  if (settle_request(lease, planned, key, record, structure, pointer.get(), resulting_attempt,
                     ExplanationSubject{SubjectKind::mode, ""}, decision)) {
    return decision;
  }
  const StepSink sink{&scope, &decision.steps};

  // A store that has never been bootstrapped has no authoritative state to read,
  // so the bootstrap transition starts from a vacant state carrying the store's own
  // facility identity and incarnation. Every other verb requires an authoritative
  // generation to exist.
  FacilityState vacant;
  if (!pointer) {
    CanonicalReader bootstrap_reader(record.payload);
    auto bootstrap = decode_bootstrap_payload(bootstrap_reader, scope);
    if (!bootstrap.has_value()) {
      return bootstrap.error();
    }
    vacant = FacilityState::vacant(bootstrap.value().facility, bootstrap.value().incarnation);
  }
  const FacilityState& state = pointer ? *pointer : vacant;

  if (check_planned) {
    const StageOutcome planned_stage = stage_planned_against(state, planned, sink);
    if (planned_stage.blocked) {
      decision.outcome = planned_stage.outcome;
      return decision;
    }
    if (require_fresh_evidence) {
      const EvidenceFreshness freshness = read_freshness();
      const StageOutcome evidence_stage =
          stage_evidence(state, planned.evidence_digest, freshness, true, sink);
      if (evidence_stage.blocked) {
        decision.outcome = evidence_stage.outcome;
        return decision;
      }
    }
  }

  record.key = key;
  FacilityState candidate = state;
  const Status applied = apply_transition(candidate, record, scope);
  if (!applied.ok()) {
    decision.outcome = outcome_for_error(applied.error().code());
    sink.add(explanation_for_error(applied.error().code()), SubjectKind::mode, "",
             applied.error().message());
    return decision;
  }

  auto committed = store_.commit(lease, candidate, record);
  if (!committed.has_value()) {
    if (is_refusal(committed.error().code())) {
      // A refusal raised by the store is still a refusal with an explanation, not an
      // I/O failure: for example two mutations that raced to the same revision.
      decision.outcome = outcome_for_error(committed.error().code());
      sink.add(explanation_for_error(committed.error().code()), SubjectKind::mode, "",
               committed.error().message());
      return decision;
    }
    return committed.error();
  }

  decision.outcome = DecisionOutcome::accepted;
  decision.authoritative_generation = candidate.generation();
  decision.authoritative_revision = candidate.revision();
  decision.policy_revision = candidate.policy_revision();
  decision.evidence_digest = candidate.evidence().digest();
  if (!resulting_attempt.is_zero()) {
    decision.attempt = resulting_attempt;
  }
  sink.add(ExplanationCode::accepted, SubjectKind::mode, "",
           "transition " + std::string(to_string(record.kind)) + " published at revision " +
               std::to_string(candidate.revision().value()) + " generation " +
               std::to_string(candidate.generation().value()));
  return decision;
}

Result<AuthorizationDecision> ControlPlane::bootstrap(const WriterLease& lease,
                                                      const FacilityId& facility,
                                                      OperatingMode initial_mode,
                                                      const EvidenceBinding& evidence,
                                                      const IdempotencyKey& key) {
  BootstrapPayload payload;
  payload.facility = facility;
  payload.incarnation = runtime_ == nullptr ? StoreIncarnation{} : store_.incarnation();
  payload.mode = initial_mode;
  payload.evidence = evidence;

  CanonicalWriter writer;
  const Status structure = encode_bootstrap_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::facility_bootstrap;
  record.payload = writer.take();
  return commit_record(lease, PlannedAgainst{}, key, false, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::publish_evidence(const WriterLease& lease,
                                                             const EvidenceBinding& evidence,
                                                             const MutationRequest& request,
                                                             bool revalidated) {
  CanonicalWriter writer;
  const Status structure = evidence.encode(writer, limits());
  TransitionRecord record;
  record.kind = TransitionKind::evidence_rebound;
  record.payload = writer.take();
  return serialized([&]() {
    auto decision = commit_record_locked(lease, request.planned, request.key, true, false,
                                         std::move(record), AttemptId{}, structure);
    // Freshness follows what this call published and is settled before the next
    // mutation can run. A replay published nothing: it neither renews the freshness of
    // whatever is bound by now nor takes it away.
    if (decision.has_value() && decision.value().outcome == DecisionOutcome::accepted) {
      EvidenceFreshness freshness;
      if (revalidated) {
        freshness.fresh = true;
        freshness.digest = decision.value().evidence_digest;
        freshness.revalidated_generation = decision.value().authoritative_generation;
        freshness.revalidated_revision = decision.value().authoritative_revision;
      }
      set_freshness(freshness);
    }
    return decision;
  });
}

Result<AuthorizationDecision> ControlPlane::bind_evidence(const WriterLease& lease,
                                                          const EvidenceBinding& evidence,
                                                          const MutationRequest& request) {
  // Binding evidence does not declare it revalidated for control purposes, and it
  // invalidates whatever freshness the previous binding had. revalidate() is the verb
  // that re-establishes freshness.
  return publish_evidence(lease, evidence, request, false);
}

Result<AuthorizationDecision> ControlPlane::revalidate(const WriterLease& lease,
                                                       const EvidenceBinding& evidence,
                                                       const MutationRequest& request) {
  return publish_evidence(lease, evidence, request, true);
}

Result<AuthorizationDecision> ControlPlane::rebind_policy(const WriterLease& lease,
                                                          const PowerPolicy& policy,
                                                          const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = policy.encode(writer, limits());
  TransitionRecord record;
  record.kind = TransitionKind::policy_rebound;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::record_interlock(const WriterLease& lease,
                                                             const Interlock& interlock,
                                                             const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_interlock(writer, interlock, limits());
  TransitionRecord record;
  record.kind = TransitionKind::interlock_recorded;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::remove_interlock(const WriterLease& lease,
                                                             const InterlockId& id,
                                                             const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_identity_payload(writer, id.view(), InterlockId::kMaxLength);
  TransitionRecord record;
  record.kind = TransitionKind::interlock_removed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::record_obligation(
    const WriterLease& lease, const ProtectedObligation& obligation,
    const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_obligation(writer, obligation, limits());
  TransitionRecord record;
  record.kind = TransitionKind::obligation_recorded;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::remove_obligation(const WriterLease& lease,
                                                              const ObligationId& id,
                                                              const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_identity_payload(writer, id.view(), ObligationId::kMaxLength);
  TransitionRecord record;
  record.kind = TransitionKind::obligation_removed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::record_commitment(
    const WriterLease& lease, const CapacityCommitment& commitment,
    const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_commitment(writer, commitment, limits());
  TransitionRecord record;
  record.kind = TransitionKind::commitment_recorded;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::remove_commitment(
    const WriterLease& lease, const CapacityCommitmentId& id,
    const MutationRequest& request) {
  CanonicalWriter writer;
  const Status structure = encode_identity_payload(writer, id.view(), CapacityCommitmentId::kMaxLength);
  TransitionRecord record;
  record.kind = TransitionKind::commitment_removed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::grant_permission(const WriterLease& lease,
                                                             const PermissionGrant& grant,
                                                             const MutationRequest& request) {
  return serialized([&]() {
    const auto pointer = authoritative_state();
    PermissionGrant prepared = grant;
    Status structure = pointer ? complete_grant(prepared, *pointer) : Status::success();
    CanonicalWriter writer;
    if (structure.ok()) {
      structure = encode_permission(writer, prepared, limits());
    }
    TransitionRecord record;
    record.kind = TransitionKind::permission_granted;
    record.payload = writer.take();
    return commit_record_locked(lease, request.planned, request.key, true, false,
                                std::move(record), AttemptId{}, structure);
  });
}

Result<AuthorizationDecision> ControlPlane::retire_permission(const WriterLease& lease,
                                                              const PermissionId& id,
                                                              PermissionState state,
                                                              const MutationRequest& request) {
  if (state == PermissionState::active) {
    AuthorizationDecision decision;
    decision.outcome = DecisionOutcome::invalid_request;
    StepSink{&limits(), &decision.steps}.add(
        ExplanationCode::invalid_request, SubjectKind::permission,
        std::to_string(id.value()),
        "retiring a permission cannot set it back to active");
    return decision;
  }
  PermissionRetirePayload payload;
  payload.id = id;
  payload.state = state;
  CanonicalWriter writer;
  const Status structure = encode_permission_retire_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::permission_retired;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       AttemptId{}, structure);
}

Result<AuthorizationDecision> ControlPlane::request_mode_transition(
    const WriterLease& lease, const ModeTransitionRequest& request) {
  return serialized([&]() -> Result<AuthorizationDecision> {
    const Limits& scope = limits();
    const auto pointer = authoritative_state();
    ModeTransitionPayload payload;
    payload.from = pointer ? pointer->mode() : OperatingMode::normal;
    payload.to = request.target;
    payload.authority = request.authority;
    payload.suspensions = request.suspensions;
    // A suspension without an authority is not malformed: the evaluation below refuses it and
    // names the obligation. Everything else about the request is judged first.
    for (ObligationSuspension& suspension : payload.suspensions) {
      if (suspension.record.authority.empty()) {
        suspension.record.authority = request.authority;
      }
    }
    TransitionRecord record;
    record.kind = TransitionKind::mode_transition;
    const auto encode = [&]() {
      CanonicalWriter writer;
      const Status encoded = encode_mode_transition_payload(writer, payload, scope);
      record.payload = writer.take();
      return encoded;
    };
    Status structure = encode();

    AuthorizationDecision decision;
    if (settle_request(lease, request.planned, request.key, record, structure, pointer.get(),
                       AttemptId{},
                       ExplanationSubject{SubjectKind::mode,
                                          std::string(to_string(request.target))},
                       decision)) {
      return decision;
    }
    decision.outcome = evaluate_mode_transition_pipeline(*pointer, request, read_freshness(),
                                                         scope, decision.steps);
    if (decision.outcome != DecisionOutcome::accepted) {
      return decision;
    }
    payload.permission = mode_transition_permission(*pointer, request.target);
    structure = encode();
    auto committed =
        commit_record_locked(lease, request.planned, request.key, true, false,
                             std::move(record), AttemptId{}, structure);
    if (committed.has_value()) {
      keep_evaluation_trace(std::move(decision.steps), committed.value(), scope);
    }
    return committed;
  });
}

Result<AuthorizationDecision> ControlPlane::authorize_action(const WriterLease& lease,
                                                             const ActionIntent& intent,
                                                             const MutationRequest& request) {
  return serialized([&]() -> Result<AuthorizationDecision> {
    const Limits& scope = limits();
    const auto pointer = authoritative_state();
    AttemptAuthorizedPayload payload;
    payload.attempt.id = pointer ? pointer->next_attempt_id() : AttemptId(1);
    payload.attempt.key = request.key;
    payload.attempt.intent = intent;
    TransitionRecord record;
    record.kind = TransitionKind::attempt_authorized;
    const auto encode = [&]() {
      CanonicalWriter writer;
      const Status encoded = encode_attempt_authorized_payload(writer, payload, scope);
      record.payload = writer.take();
      return encoded;
    };
    Status structure = validate_intent_structure(intent, scope);
    if (structure.ok() && request.key.is_zero()) {
      // An action without an idempotency key cannot be replayed after a lost
      // response, so it is refused rather than silently made non-idempotent.
      structure = Status::failure(
          ErrorCode::invalid_argument,
          "authorizing an action requires a non-zero idempotency key so that a retry of a "
          "lost response can be answered from the committed result");
    }
    if (structure.ok()) {
      structure = encode();
    }

    AuthorizationDecision decision;
    if (settle_request(lease, intent.planned, request.key, record, structure, pointer.get(),
                       AttemptId{},
                       ExplanationSubject{SubjectKind::action, std::string(intent.id.view())},
                       decision)) {
      return decision;
    }
    decision.outcome = evaluate_action_pipeline(*pointer, intent, read_freshness(), scope,
                                                decision.steps, &payload.permission);
    if (decision.outcome != DecisionOutcome::accepted) {
      return decision;
    }
    structure = encode();
    auto committed =
        commit_record_locked(lease, intent.planned, request.key, true, false,
                             std::move(record), payload.attempt.id, structure);
    if (committed.has_value()) {
      keep_evaluation_trace(std::move(decision.steps), committed.value(), scope);
    }
    return committed;
  });
}

Result<AuthorizationDecision> ControlPlane::record_issued(const WriterLease& lease,
                                                          AttemptId attempt,
                                                          Digest command_digest_value,
                                                          std::string detail,
                                                          const MutationRequest& request) {
  const AttemptTransitionPayload payload =
      issued_step(attempt, command_digest_value, std::move(detail));
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_issued;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::record_acknowledgement(
    const WriterLease& lease, AttemptId attempt, const Acknowledgement& acknowledgement,
    const MutationRequest& request) {
  const AttemptTransitionPayload payload = acknowledged_step(attempt, acknowledgement);
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_acknowledged;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::record_observed_effect(
    const WriterLease& lease, AttemptId attempt, const ObservedEffect& effect,
    const MutationRequest& request) {
  const AttemptTransitionPayload payload = effect_step(attempt, effect, true);
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_effect_observed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::record_effect_failure(
    const WriterLease& lease, AttemptId attempt, const ObservedEffect& effect,
    const MutationRequest& request) {
  const AttemptTransitionPayload payload = effect_step(attempt, effect, false);
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_effect_failed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::record_verification(
    const WriterLease& lease, AttemptId attempt, const VerificationReport& verification,
    const MutationRequest& request) {
  const AttemptTransitionPayload payload = verification_step(attempt, verification);
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = verification.matches_intent ? TransitionKind::attempt_verified
                                            : TransitionKind::attempt_verification_failed;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::cancel_attempt(const WriterLease& lease,
                                                           AttemptId attempt,
                                                           const MutationRequest& request) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = AttemptEventKind::cancelled;
  payload.resulting_state = AttemptState::cancelled;
  payload.detail = "cancelled by an operator";
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_cancelled;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::supersede_attempt(const WriterLease& lease,
                                                              AttemptId attempt,
                                                              const MutationRequest& request) {
  AttemptTransitionPayload payload;
  payload.attempt = attempt;
  payload.event = AttemptEventKind::superseded;
  payload.resulting_state = AttemptState::superseded;
  payload.detail = "superseded by a newer authorized attempt";
  CanonicalWriter writer;
  const Status structure = encode_attempt_transition_payload(writer, payload, limits());
  TransitionRecord record;
  record.kind = TransitionKind::attempt_superseded;
  record.payload = writer.take();
  return commit_record(lease, request.planned, request.key, true, false, std::move(record),
                       attempt, structure);
}

Result<AuthorizationDecision> ControlPlane::actuate(const WriterLease& lease,
                                                    const ActionIntent& intent,
                                                    const MutationRequest& request,
                                                    ActuationAdapter& adapter,
                                                    ActuationOutcome& actuation_outcome) {
  actuation_outcome = ActuationOutcome{};
  auto authorization = authorize_action(lease, intent, request);
  if (!authorization.has_value()) {
    return authorization.error();
  }
  AuthorizationDecision decision = std::move(authorization).value();
  if (!decision_committed(decision.outcome)) {
    actuation_outcome.detail =
        "the action was refused, so no command was handed to any actuation adapter";
    return decision;
  }
  if (!decision.attempt.has_value()) {
    actuation_outcome.detail = "the authorization produced no attempt";
    return decision;
  }
  const AttemptId attempt = decision.attempt.value();
  actuation_outcome.attempt = attempt;
  // The outcome tells what the attempt record says, never what a step was meant to
  // record: a step the state refused did not happen.
  const auto finish = [&](std::string detail) {
    const auto pointer = authoritative_state();
    const AttemptRecord* record = pointer ? pointer->find_attempt(attempt) : nullptr;
    if (record != nullptr) {
      describe_progress(*record, actuation_outcome);
    }
    actuation_outcome.detail = std::move(detail);
  };
  if (decision.outcome == DecisionOutcome::replayed) {
    finish("this operation was already committed and replayed; the adapter was not invoked "
           "again");
    return decision;
  }
  if (!is_physical_action(intent.kind)) {
    finish("evidence revalidation is a control-plane operation and never reaches an actuation "
           "adapter");
    return decision;
  }

  // Publishes one fact about the attempt. A fact is not planned against the state of the
  // moment, so another mutation published in between cannot make it stale: an issued
  // command never loses its acknowledgement to an unrelated publication. The key names
  // the attempt, so a step of an earlier attempt under the same request key is never
  // mistaken for this one.
  const auto publish = [&](std::string_view tag, TransitionKind kind,
                           const AttemptTransitionPayload& step) -> Result<AuthorizationDecision> {
    auto key = IdempotencyKey::derive(request.key.to_hex() + "/" +
                                      std::to_string(attempt.value()) + std::string(tag));
    if (!key.has_value()) {
      return key.error();
    }
    CanonicalWriter writer;
    const Status structure = encode_attempt_transition_payload(writer, step, limits());
    TransitionRecord record;
    record.kind = kind;
    record.payload = writer.take();
    return commit_record(lease, PlannedAgainst{}, key.value(), false, false, std::move(record),
                         attempt, structure);
  };
  const auto accepted = [](const Result<AuthorizationDecision>& recorded) {
    return recorded.has_value() && decision_committed(recorded.value().outcome);
  };
  const auto reason = [](const Result<AuthorizationDecision>& recorded) {
    return recorded.has_value() ? first_reason(recorded.value()) : recorded.error().message();
  };

  IssuedCommand command;
  command.attempt = attempt;
  command.action = intent.id;
  command.kind = intent.kind;
  command.target = intent.target;
  command.generation = decision.authoritative_generation;
  command.revision = decision.authoritative_revision;
  command.command_digest = command_digest(command);

  // The command is recorded as issued before it leaves. When the state refuses the
  // record - the authority was superseded, the attempt was cancelled - or cannot be
  // written, nothing reaches the equipment.
  auto recorded = publish("/issued", TransitionKind::attempt_issued,
                          issued_step(attempt, command.command_digest,
                                      "the command object was handed to the adapter"));
  if (!accepted(recorded)) {
    finish("no command was handed to the actuation adapter, because it could not be recorded "
           "as issued: " +
           reason(recorded));
    if (!recorded.has_value()) {
      return recorded.error();
    }
    return decision;
  }

  bool threw = false;
  auto acknowledgement =
      call_adapter<Acknowledgement>([&]() { return adapter.issue(command); }, threw);
  if (!acknowledgement.has_value()) {
    const std::string& message = acknowledgement.error().message();
    if (threw) {
      // An adapter that broke off did not say whether the command left. The attempt
      // stays issued: that is all that is known.
      finish("the command was handed to the adapter and nothing is known about its receipt: " +
             message);
      return decision;
    }
    ObservedEffect failure;
    const auto identity =
        call_adapter<AdapterId>([&]() { return Result<AdapterId>(adapter.id()); }, threw);
    failure.adapter = identity.has_value() ? identity.value() : AdapterId{};
    failure.observation_digest = sha256_domain("pcp/adapter-refusal/v1", message);
    failure.detail = bounded_detail(message, limits().max_text_field_bytes);
    recorded = publish("/effect-failed", TransitionKind::attempt_effect_failed,
                       effect_step(attempt, failure, false));
    finish("the adapter did not hand the command to the equipment boundary: " + message +
           (accepted(recorded) ? std::string()
                               : "; the failure was not recorded: " + reason(recorded)));
    if (!recorded.has_value()) {
      return recorded.error();
    }
    return decision;
  }
  actuation_outcome.command_issued = true;
  actuation_outcome.final_state = AttemptState::issued;

  recorded = publish("/acknowledged", TransitionKind::attempt_acknowledged,
                     acknowledged_step(attempt, acknowledgement.value()));
  if (!accepted(recorded)) {
    finish("the command was issued, but its acknowledgement was not recorded: " +
           reason(recorded));
    if (!recorded.has_value()) {
      return recorded.error();
    }
    return decision;
  }
  actuation_outcome.acknowledged = true;
  actuation_outcome.final_state = AttemptState::acknowledged;

  auto effect = call_adapter<ObservedEffect>([&]() { return adapter.observe(command); }, threw);
  if (!effect.has_value()) {
    finish("the command was acknowledged but no effect was observed: " +
           effect.error().message());
    return decision;
  }
  recorded = publish("/effect-observed", TransitionKind::attempt_effect_observed,
                     effect_step(attempt, effect.value(), true));
  if (!accepted(recorded)) {
    finish("the command was acknowledged, but the observed effect was not recorded: " +
           reason(recorded));
    if (!recorded.has_value()) {
      return recorded.error();
    }
    return decision;
  }
  actuation_outcome.effect_observed = true;
  actuation_outcome.final_state = AttemptState::effect_observed;

  auto verification = call_adapter<VerificationReport>(
      [&]() { return adapter.verify(command, effect.value()); }, threw);
  VerificationReport report;
  if (verification.has_value()) {
    report = verification.value();
  } else {
    const auto identity =
        call_adapter<AdapterId>([&]() { return Result<AdapterId>(adapter.id()); }, threw);
    report.verifier = identity.has_value() ? identity.value() : AdapterId{};
    report.matches_intent = false;
    report.evidence_digest = effect.value().observation_digest;
    report.detail =
        bounded_detail(verification.error().message(), limits().max_text_field_bytes);
  }
  recorded = publish("/verified",
                     report.matches_intent ? TransitionKind::attempt_verified
                                           : TransitionKind::attempt_verification_failed,
                     verification_step(attempt, report));
  if (!accepted(recorded)) {
    finish("the effect was observed, but no verification was recorded: " +
           (verification.has_value() ? reason(recorded) : verification.error().message()));
    if (!recorded.has_value()) {
      return recorded.error();
    }
    return decision;
  }
  actuation_outcome.verified = report.matches_intent;
  actuation_outcome.final_state =
      report.matches_intent ? AttemptState::verified : AttemptState::verification_failed;
  finish(report.matches_intent
             ? "an independent adapter verified the commanded state"
             : "the effect was observed but not verified as matching the intent: " +
                   report.detail);
  return decision;
}

}  // namespace power_control_plane
