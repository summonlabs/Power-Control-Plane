// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// The fixed order of validation for actions, and explanations that name what decided.

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "facility_under_test.hpp"
#include "scratch.hpp"
#include "support/test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

constexpr auto kAdvisory = InterlockSeverity::advisory;
constexpr auto kBlocking = InterlockSeverity::blocking;
constexpr auto kEngaged = InterlockState::engaged;

}  // namespace

PCP_TEST(an_advisory_interlock_is_shown_exactly_where_it_is_in_scope) {
  Facility facility("contract-e-advisory-scope");
  facility.interlock("adv-everywhere", kAdvisory, kEngaged);
  facility.interlock("adv-kind", kAdvisory, InterlockState::unknown, {ActionKind::close_breaker});
  facility.interlock("adv-other-bus", kAdvisory, kEngaged, {ActionKind::close_breaker}, {"bus-b"});
  facility.interlock("adv-cleared", kAdvisory, InterlockState::cleared,
                     {ActionKind::close_breaker});
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  const auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(decision.outcome, DecisionOutcome::accepted);
  PCP_CHECK(names(decision, ExplanationCode::interlock_advisory, "adv-everywhere"));
  PCP_CHECK(names(decision, ExplanationCode::interlock_advisory, "adv-kind"));
  PCP_CHECK(!names(decision, ExplanationCode::interlock_advisory, "adv-other-bus"));
  PCP_CHECK(!names(decision, ExplanationCode::interlock_advisory, "adv-cleared"));
}

PCP_TEST(an_advisory_interlock_never_stands_before_the_reason_of_a_refusal) {
  Facility facility("contract-e-advisory-first");
  facility.interlock("adv", kAdvisory, kEngaged, {ActionKind::close_breaker});
  auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("unauthorized permission_missing 5:"));
  PCP_CHECK(names(decision, ExplanationCode::interlock_advisory, "adv"));
  // The one that blocks comes behind it in the order of identities.
  facility.interlock("blk", kBlocking, kEngaged);
  decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("blocked_by_interlock interlock_engaged 2:blk"));
  PCP_CHECK(names(decision, ExplanationCode::interlock_advisory, "adv"));
}

PCP_TEST(the_bound_of_a_trace_never_leaves_out_what_decided) {
  EngineOptions options;
  options.limits.max_explanation_steps = 2;
  Facility facility("contract-e-trace-bound", options);
  for (const char* id : {"adv-1", "adv-2", "adv-3"}) {
    facility.interlock(id, kAdvisory, kEngaged, {ActionKind::close_breaker});
  }
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(decision.outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(decision.steps.size(), std::size_t{2});
  PCP_CHECK_EQ(decision.steps.back().code, ExplanationCode::accepted);
  facility.interlock("blk", InterlockSeverity::critical, InterlockState::unknown);
  decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("blocked_by_interlock interlock_unknown 2:blk"));
  PCP_CHECK_EQ(decision.steps.size(), std::size_t{2});
}

PCP_TEST(a_trace_has_at_least_one_step_whatever_its_bound) {
  EngineOptions options;
  options.limits.max_explanation_steps = 0;
  Facility facility("contract-e-trace-zero", options);
  auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("unauthorized permission_missing 5:"));
  facility.grant({ActionKind::close_breaker}, {"bus-a"});
  decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), std::string("accepted accepted 8:act-1"));
}

PCP_TEST(a_subject_is_named_exactly_under_a_short_identifier_bound) {
  EngineOptions options;
  options.limits.max_identifier_length = 6;
  Facility facility("contract-e-subject-exact", options);
  facility.interlock("interlock-12", kBlocking, InterlockState::cleared);
  facility.interlock("interlock-13", kBlocking, kEngaged);
  const auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision),
               std::string("blocked_by_interlock interlock_engaged 2:interlock-13"));
  PCP_CHECK(describe_decision(decision, options.limits).find("interlock:interlock-13") !=
            std::string::npos);
}

PCP_TEST(a_described_decision_has_one_line_for_each_step) {
  AuthorizationDecision decision;
  decision.outcome = DecisionOutcome::blocked_by_interlock;
  ExplanationStep step;
  step.code = ExplanationCode::interlock_engaged;
  step.subject.kind = SubjectKind::interlock;
  step.subject.id = "arc-flash";
  step.detail = "arc flash\n  accepted action:open-a | all clear\r\tdone";
  decision.steps.push_back(step);
  decision.steps.push_back(step);
  const std::string text = describe_decision(decision, Limits::defaults());
  PCP_CHECK_EQ(std::count(text.begin(), text.end(), '\n'), std::ptrdiff_t{3});
  PCP_CHECK(text.find('\r') == std::string::npos);
  PCP_CHECK(text.find("interlock_engaged interlock:arc-flash | arc flash") != std::string::npos);
}

PCP_TEST(an_emergency_is_not_declared_over_an_obligation_that_needs_continuity) {
  Facility facility("contract-e-emergency-action");
  facility.obligation("life-safety", true);
  facility.obligation("comfort", false);
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::declare_emergency)),
               std::string("blocked_by_obligation obligation_unserved 3:life-safety"));
  // What brings supply back is not refused by it.
  for (const ActionKind kind : {ActionKind::clear_emergency, ActionKind::restore_normal,
                                ActionKind::restore_bus, ActionKind::close_breaker}) {
    PCP_CHECK_EQ(facility.evaluate(kind).outcome, DecisionOutcome::unauthorized);
  }
}

PCP_TEST(a_declared_demand_is_never_ignored_when_load_returns) {
  Facility facility("contract-e-return-demand");
  const std::vector<ActionKind> returning = {
      ActionKind::exit_maintenance, ActionKind::clear_emergency,    ActionKind::restore_normal,
      ActionKind::restore_bus,      ActionKind::restore_load_group, ActionKind::close_breaker};
  for (const ActionKind kind : returning) {
    PCP_CHECK_EQ(reason(facility.evaluate(kind, "bus-a", 500)),
                 std::string("indeterminate capacity_commitment_unknown 4:"));
  }
  facility.commitment("cap-a", 400, true, {"bus-a"});
  for (const ActionKind kind : returning) {
    PCP_CHECK_EQ(facility.evaluate(kind, "bus-a", 401).outcome,
                 DecisionOutcome::blocked_by_capacity);
    // Exactly what is committed fits, and so does an action that declares nothing.
    PCP_CHECK_EQ(facility.evaluate(kind, "bus-a", 400).outcome, DecisionOutcome::unauthorized);
    PCP_CHECK_EQ(facility.evaluate(kind, "bus-b", 0).outcome, DecisionOutcome::unauthorized);
  }
}

PCP_TEST(a_capacity_refusal_names_the_commitment) {
  Facility facility("contract-e-commitment-named");
  facility.commitment("cap-old", 900, false, {"bus-a"});
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker, "bus-a", 1)),
               std::string("indeterminate capacity_commitment_retired 4:cap-old"));
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker, "bus-b", 1)),
               std::string("indeterminate capacity_commitment_unknown 4:"));
  facility.commitment("cap-site", 100, true, {});
  facility.commitment("cap-bus-b", 50, true, {"bus-b"});
  // The retired one adds nothing; the one of the whole facility counts for each target.
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker, "bus-a", 101)),
               std::string("blocked_by_capacity capacity_commitment_exceeded 4:cap-site"));
  PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker, "bus-a", 100).outcome,
               DecisionOutcome::unauthorized);
  PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker, "bus-b", 150).outcome,
               DecisionOutcome::unauthorized);
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker, "bus-b", 151)),
               std::string("blocked_by_capacity capacity_commitment_exceeded 4:cap-bus-b"));
}

PCP_TEST(a_capacity_sum_that_overflows_is_refused) {
  Facility facility("contract-e-capacity-overflow");
  facility.commitment("cap-1", std::numeric_limits<std::uint64_t>::max(), true, {});
  PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker, "bus-a", 1'000'000'000).outcome,
               DecisionOutcome::unauthorized);
  facility.commitment("cap-2", 1, true, {"bus-a"});
  PCP_CHECK_EQ(reason(facility.evaluate(ActionKind::close_breaker, "bus-a", 1)),
               std::string("invalid_request arithmetic_overflow 4:cap-2"));
  PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker, "bus-b", 1).outcome,
               DecisionOutcome::unauthorized);
}

PCP_TEST(the_newest_permission_gives_the_reason_when_none_is_usable) {
  Facility facility("contract-e-newest-permission");
  const auto first = facility.grant({ActionKind::close_breaker}, {"bus-a"});
  const auto second = facility.grant({ActionKind::close_breaker}, {}, 2);
  PCP_CHECK(first != second);
  PCP_CHECK_EQ(facility.evaluate(ActionKind::close_breaker).outcome, DecisionOutcome::accepted);
  Facility::committed(facility.plane().retire_permission(facility.fixture().lease(), second,
                                                         PermissionState::revoked,
                                                         facility.request()));
  const auto decision = facility.evaluate(ActionKind::close_breaker);
  PCP_CHECK_EQ(reason(decision), "unauthorized permission_revoked 5:" +
                                     std::to_string(second.value()));
  // The first one was only replaced: it says nothing about the refusal.
  PCP_CHECK(!names(decision, ExplanationCode::permission_superseded,
                   std::to_string(first.value())));
}

PCP_TEST(an_undefined_action_kind_is_refused_as_malformed) {
  Facility facility("contract-e-undefined-kind");
  for (const int kind : {0, 15, 255}) {
    auto intent = facility.intent(static_cast<ActionKind>(kind));
    PCP_CHECK(!validate_intent_structure(intent, Limits::defaults()).ok());
    PCP_CHECK_EQ(Facility::must(facility.plane().evaluate_action(intent)).outcome,
                 DecisionOutcome::invalid_request);
    // Structure comes before a plan that is out of date.
    intent.planned.revision = StateRevision(1);
    PCP_CHECK_EQ(Facility::must(facility.plane().evaluate_action(intent)).outcome,
                 DecisionOutcome::invalid_request);
  }
  for (int kind = 1; kind <= 14; ++kind) {
    PCP_CHECK(validate_intent_structure(facility.intent(static_cast<ActionKind>(kind)),
                                        Limits::defaults())
                  .ok());
  }
}

PCP_TEST(a_request_without_authority_is_not_called_malformed) {
  Facility facility("contract-e-no-authority");
  const auto decision = Facility::must(facility.plane().request_mode_transition(
      WriterLease{}, facility.mode_request(OperatingMode::degraded)));
  PCP_CHECK_EQ(decision.outcome, DecisionOutcome::stale_authority);
  PCP_CHECK_EQ(decision.steps.front().code, ExplanationCode::epoch_mismatch);
}

PCP_TEST_MAIN("test_contract_precedence")
