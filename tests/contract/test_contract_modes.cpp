// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// The mode transition table and what a transition is held against.

#include <string>
#include <string_view>
#include <vector>

#include "facility_under_test.hpp"
#include "support/test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

const std::vector<OperatingMode> kModes = {OperatingMode::normal,    OperatingMode::maintenance,
                                           OperatingMode::degraded,  OperatingMode::failover,
                                           OperatingMode::emergency, OperatingMode::isolated};

bool asks_for_nothing(const ModeTransitionRule& rule) {
  return !rule.requires_fresh_evidence && !rule.requires_permission &&
         !rule.requires_obligation_plan && !rule.requires_post_event_revalidation;
}

}  // namespace

PCP_TEST(leaving_failover_needs_a_revalidation_made_after_the_failover) {
  Facility facility("contract-e-leave-failover");
  Facility::committed(facility.fixture().transition_to(OperatingMode::degraded));
  Facility::committed(facility.fixture().transition_to(OperatingMode::failover));
  facility.grant({ActionKind::restore_normal}, {}, 2);
  const auto refused = facility.transition(facility.mode_request(OperatingMode::normal));
  PCP_CHECK_EQ(reason(refused), std::string("stale_evidence evidence_not_revalidated 9:failover"));
  Facility::committed(facility.fixture().revalidate());
  PCP_CHECK_EQ(facility.transition(facility.mode_request(OperatingMode::normal)).outcome,
               DecisionOutcome::accepted);
}

PCP_TEST(leaving_an_emergency_needs_a_revalidation_made_after_it) {
  Facility facility("contract-e-leave-emergency");
  Facility::committed(facility.fixture().transition_to(OperatingMode::emergency));
  PCP_CHECK_EQ(facility.transition(facility.mode_request(OperatingMode::degraded)).outcome,
               DecisionOutcome::stale_evidence);
  Facility::committed(facility.fixture().revalidate());
  PCP_CHECK_EQ(facility.transition(facility.mode_request(OperatingMode::degraded)).outcome,
               DecisionOutcome::accepted);
}

PCP_TEST(an_emergency_names_the_obligation_it_would_drop) {
  Facility facility("contract-e-emergency-obligation");
  facility.obligation("comfort", false);
  facility.obligation("life-safety", true);
  const auto before = facility.snapshot().revision();
  PCP_CHECK_EQ(reason(facility.transition(facility.mode_request(OperatingMode::emergency))),
               std::string("blocked_by_obligation obligation_unserved 3:life-safety"));
  PCP_CHECK(facility.snapshot().revision() == before);
  // A record that keeps continuity needs no plan.
  PCP_CHECK_EQ(facility.transition(facility.mode_request(OperatingMode::degraded)).outcome,
               DecisionOutcome::accepted);
  const auto accepted = facility.transition(facility.mode_request(
      OperatingMode::emergency, {Facility::suspension("life-safety", "incident-commander")}));
  PCP_CHECK_EQ(accepted.outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(facility.snapshot().obligations().back().state, ObligationState::suspended);
  PCP_CHECK_EQ(facility.snapshot().obligations().front().state, ObligationState::active);
}

PCP_TEST(a_wrong_suspension_is_named_in_every_transition) {
  Facility facility("contract-e-wrong-suspension");
  facility.obligation("life-safety", true);
  const auto try_with = [&](std::vector<ObligationSuspension> suspensions) {
    return reason(facility.transition(
        facility.mode_request(OperatingMode::degraded, std::move(suspensions))));
  };
  PCP_CHECK_EQ(try_with({Facility::suspension("nowhere", "commander")}),
               std::string("blocked_by_obligation obligation_unserved 3:nowhere"));
  PCP_CHECK_EQ(
      try_with({Facility::suspension("life-safety", "")}),
      std::string("blocked_by_obligation obligation_suspended_without_authority 3:life-safety"));
  PCP_CHECK_EQ(try_with({Facility::suspension("life-safety", "commander"),
                         Facility::suspension("life-safety", "commander")}),
               std::string("conflict mode_transition_refused 3:life-safety"));
  PCP_CHECK_EQ(
      try_with({Facility::suspension("life-safety", "commander", ControlGeneration(99))}),
      std::string("invalid_request invalid_request 3:life-safety"));
  PCP_CHECK_EQ(facility.snapshot().mode(), OperatingMode::normal);
}

PCP_TEST(a_malformed_mode_request_is_refused_before_anything_else) {
  Facility facility("contract-e-mode-structure");
  auto nameless = facility.mode_request(OperatingMode::degraded);
  nameless.authority = AuthorityReference{};
  nameless.planned.revision = StateRevision(1);
  const auto unnamed = facility.transition(nameless);
  PCP_CHECK_EQ(unnamed.outcome, DecisionOutcome::invalid_request);
  PCP_CHECK_EQ(unnamed.steps.front().code, ExplanationCode::invalid_request);
  auto undefined = facility.mode_request(static_cast<OperatingMode>(9));
  undefined.planned.revision = StateRevision(1);
  PCP_CHECK_EQ(facility.transition(undefined).outcome, DecisionOutcome::invalid_request);
  facility.obligation("life-safety", true);
  auto wordy = facility.mode_request(OperatingMode::degraded,
                                     {Facility::suspension("life-safety", "commander")});
  wordy.suspensions.front().record.reason.assign(513, 'x');
  const auto refused = facility.plane().request_mode_transition(facility.fixture().lease(), wordy);
  PCP_CHECK(refused.has_value());
  PCP_CHECK_EQ(refused.value().outcome, DecisionOutcome::invalid_request);
  PCP_CHECK_EQ(refused.value().steps.front().code, ExplanationCode::limit_exceeded);
}

PCP_TEST(the_mode_table_is_asked_before_the_evidence) {
  Facility facility("contract-e-mode-table-first");
  auto same = facility.mode_request(OperatingMode::normal);
  same.planned.evidence_digest = Digest::zero();
  PCP_CHECK_EQ(reason(facility.transition(same)),
               std::string("conflict mode_transition_refused 9:normal"));
  auto stale = facility.mode_request(OperatingMode::maintenance);
  stale.planned.evidence_digest = Digest::zero();
  PCP_CHECK_EQ(facility.transition(stale).outcome, DecisionOutcome::stale_evidence);
  // A deterioration record does not ask for evidence, but its plan has to be current.
  auto record = facility.mode_request(OperatingMode::degraded);
  record.planned.evidence_digest = Digest::zero();
  record.planned.revision = StateRevision(1);
  PCP_CHECK_EQ(facility.transition(record).outcome, DecisionOutcome::stale_generation);
}

PCP_TEST(every_deterioration_record_of_the_table_is_a_fail_safe_direction) {
  for (const OperatingMode from : kModes) {
    for (const OperatingMode to : kModes) {
      const ModeTransitionRule* rule = find_mode_transition(from, to);
      const std::string pair =
          std::string(to_string(from)) + " to " + std::string(to_string(to));
      if (rule != nullptr && asks_for_nothing(*rule)) {
        PCP_CHECK_MSG(is_fail_safe_direction(from, to), pair);
      }
      if (from == to || to == OperatingMode::normal || to == OperatingMode::maintenance) {
        PCP_CHECK_MSG(!is_fail_safe_direction(from, to), pair);
      }
    }
  }
}

PCP_TEST(every_rule_of_the_table_asks_for_what_its_description_says) {
  for (const OperatingMode from : kModes) {
    for (const OperatingMode to : kModes) {
      const ModeTransitionRule* rule = find_mode_transition(from, to);
      if (rule == nullptr) {
        continue;
      }
      const std::string_view text = rule->description;
      const auto says = [text](std::string_view word) {
        return text.find(word) != std::string_view::npos;
      };
      PCP_CHECK_MSG(rule->from == from && rule->to == to, std::string(text));
      PCP_CHECK_MSG(rule->requires_fresh_evidence == says("current evidence"), std::string(text));
      PCP_CHECK_MSG(rule->requires_permission == says("permission"), std::string(text));
      PCP_CHECK_MSG(rule->requires_permission == (rule->required_kind != 0), std::string(text));
      PCP_CHECK_MSG(rule->requires_obligation_plan == says("plan"), std::string(text));
      PCP_CHECK_MSG(rule->requires_post_event_revalidation == says("post-event"),
                    std::string(text));
      PCP_CHECK_MSG(asks_for_nothing(*rule) == says("deterioration record"), std::string(text));
    }
  }
}

PCP_TEST_MAIN("test_contract_modes")
