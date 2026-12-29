// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// The ordered power policy: which rule decides, and what a requirement asks for.

#include <cstdint>
#include <string>
#include <vector>

#include "facility_under_test.hpp"
#include "support/test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

constexpr auto kAllow = PolicyEffect::allow;
constexpr auto kDeny = PolicyEffect::deny;
constexpr auto kNeedsPermission = PolicyEffect::require_permission;
constexpr auto kNeedsRevalidation = PolicyEffect::require_revalidation;

}  // namespace

PCP_TEST(a_deny_rule_is_the_reason_whatever_was_allowed_before_it) {
  Facility facility("contract-e-policy-deny");
  facility.policy({Facility::rule("allow-early", 1, kAllow), Facility::rule("deny-late", 90, kDeny),
                   Facility::rule("deny-later", 91, kDeny)});
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  const auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("denied policy_denied 1:deny-late"));
  PCP_CHECK(names(decision, ExplanationCode::policy_allowed, "allow-early"));
}

PCP_TEST(the_deciding_rule_is_named_behind_more_rules_than_a_trace_holds) {
  Facility facility("contract-e-policy-many");
  std::vector<PolicyRule> rules;
  for (int number = 100; number < 180; ++number) {
    rules.push_back(Facility::rule("allow-" + std::to_string(number),
                                   static_cast<std::uint32_t>(number), kAllow));
  }
  facility.policy(rules);
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(decision.outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(decision.steps.size(), Limits::defaults().max_explanation_steps);
  PCP_CHECK_EQ(decision.steps.back().code, ExplanationCode::accepted);
  rules.push_back(Facility::rule("deny-last", 1000, kDeny));
  facility.policy(rules);
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("denied policy_denied 1:deny-last"));
  PCP_CHECK_EQ(decision.steps.size(), Limits::defaults().max_explanation_steps);
}

PCP_TEST(a_requirement_that_is_met_does_not_refuse) {
  Facility facility("contract-e-policy-met");
  const std::vector<std::vector<PolicyRule>> policies = {
      {Facility::rule("needs-permission", 1, kNeedsPermission), Facility::rule("allow", 2, kAllow)},
      {Facility::rule("allow", 1, kAllow), Facility::rule("needs-fresh", 2, kNeedsRevalidation)},
      {Facility::rule("needs-permission", 1, kNeedsPermission)},
      {Facility::rule("needs-fresh", 1, kNeedsRevalidation),
       Facility::rule("needs-permission", 2, kNeedsPermission)}};
  for (const auto& rules : policies) {
    facility.policy(rules);
    // Without the permission the stage before the policy refuses.
    PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker).outcome,
                 DecisionOutcome::unauthorized);
    facility.grant({ActionKind::close_breaker}, {"bus-a"});
    const auto decision = facility.evaluate(ActionKind::close_breaker);
    PCP_CHECK_MSG(decision.outcome == DecisionOutcome::accepted,
                  describe_decision(decision, Limits::defaults()));
    for (const PolicyRule& rule : rules) {
      if (rule.effect == kNeedsPermission) {
        PCP_CHECK(names(decision, ExplanationCode::policy_requires_permission, rule.id.view()));
      }
    }
  }
}

PCP_TEST(a_met_requirement_never_outranks_a_deny_rule) {
  Facility facility("contract-e-policy-met-deny");
  facility.policy({Facility::rule("needs-permission", 1, kNeedsPermission),
                   Facility::rule("deny", 9, kDeny), Facility::rule("allow", 2, kAllow)});
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker)),
               std::string("denied policy_denied 1:deny"));
}

PCP_TEST(a_requirement_of_the_policy_holds_where_the_mode_table_asks_for_nothing) {
  Facility facility("contract-e-policy-mode");
  facility.policy({Facility::rule("needs-permission", 1, kNeedsPermission),
                   Facility::rule("allow", 2, kAllow)});
  PCP_CHECK_EQ(facility.transition(facility.mode_request(OperatingMode::emergency)).outcome,
               DecisionOutcome::accepted);
  Facility::committed(facility.fixture().revalidate());
  // The table wants no permission for this way back; the policy does.
  const auto refused = facility.transition(facility.mode_request(OperatingMode::degraded));
  PCP_CHECK_EQ(reason(refused),
               std::string("denied policy_requires_permission 1:needs-permission"));
  facility.grant({ActionKind::set_load_limit}, {});
  const auto accepted = facility.transition(facility.mode_request(OperatingMode::degraded));
  PCP_CHECK_MSG(accepted.outcome == DecisionOutcome::accepted,
                describe_decision(accepted, Limits::defaults()));
}

PCP_TEST(every_condition_is_evaluated_and_traced_in_order) {
  Facility facility("contract-e-policy-conditions");
  facility.interlock("adv", InterlockSeverity::advisory, InterlockState::unknown, {}, {"bus-z"});
  facility.obligation("comfort", false);
  auto load = Facility::rule("load", 7, kAllow, PolicyConditionKind::requested_load_at_least);
  load.condition.threshold_kw = 100;
  auto kind = Facility::rule("kind", 6, kAllow, PolicyConditionKind::action_kind_is);
  kind.condition.action_kind = ActionKind::restore_bus;
  auto target = Facility::rule("target", 5, kAllow, PolicyConditionKind::target_is);
  target.condition.target = Facility::parse_targets({"bus-b"}).front();
  auto source = Facility::rule("source", 4, kAllow, PolicyConditionKind::evidence_source_present);
  source.condition.evidence_source =
      Facility::must(EvidenceSourceId::parse("power-topology"));
  auto obligation = Facility::rule("obligation", 3, kAllow,
                                   PolicyConditionKind::obligation_state_is);
  obligation.condition.obligation_state = ObligationState::suspended;
  auto interlock = Facility::rule("interlock", 2, kAllow, PolicyConditionKind::interlock_state_is);
  interlock.condition.interlock_state = InterlockState::unknown;
  auto mode = Facility::rule("mode", 1, kAllow, PolicyConditionKind::mode_is);
  mode.condition.mode = OperatingMode::maintenance;
  facility.policy({load, kind, target, source, obligation, interlock, mode});

  const auto trace_of = [&](ActionKind wanted, std::string_view at, std::uint64_t kilowatts) {
    const auto evaluation =
        Facility::must(facility.plane().evaluate_policy(facility.intent(wanted, at, kilowatts)));
    std::string text;
    for (const PolicyRuleTrace& step : evaluation.trace) {
      text += std::string(step.rule.view()) + (step.matched ? "+ " : "- ");
    }
    return text;
  };
  PCP_CHECK_EQ(trace_of(ActionKind::restore_bus, "bus-b", 100),
               std::string("mode- interlock+ obligation- source+ target+ kind+ load+ "));
  PCP_CHECK_EQ(trace_of(ActionKind::close_breaker, "bus-a", 99),
               std::string("mode- interlock+ obligation- source+ target- kind- load- "));
}

PCP_TEST_MAIN("test_contract_policy")
