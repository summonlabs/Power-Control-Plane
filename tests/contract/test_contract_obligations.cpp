// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// Protected obligations: the only way to stop serving one is a suspension that names the
// external authority which permitted it.

#include <string>
#include <vector>

#include "contract/transition_kit.hpp"
#include "fixture.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_kit;
using namespace pcp_test;

PCP_TEST(an_active_obligation_is_not_dropped_by_recording_it_as_not_required) {
  auto fixture = Fixture::create("obligations-not-required");
  PCP_CHECK(fixture.has_value());
  ControlPlane& plane = fixture.value().plane();
  WriterLease& lease = fixture.value().lease();
  PCP_CHECK(fixture.value().grant({ActionKind::open_breaker}, {"bus-a"}, 4).has_value());
  auto recorded = plane.record_obligation(lease, obligation_of("life-safety"),
                                          fixture.value().request("obligations/set").value());
  PCP_CHECK(recorded.has_value());
  PCP_CHECK_EQ(recorded.value().outcome, DecisionOutcome::accepted);

  auto weakened = plane.record_obligation(lease, obligation_of("life-safety", false),
                                          fixture.value().request("obligations/weaken").value());
  PCP_CHECK(weakened.has_value());
  PCP_CHECK_EQ(weakened.value().outcome, DecisionOutcome::blocked_by_obligation);
  auto removed = plane.remove_obligation(lease, named<ObligationId>("life-safety"),
                                         fixture.value().request("obligations/remove").value());
  PCP_CHECK(removed.has_value());
  PCP_CHECK_EQ(removed.value().outcome, DecisionOutcome::blocked_by_obligation);

  auto intent = fixture.value().intent("open-a", ActionKind::open_breaker, "bus-a");
  auto decision = fixture.value().authorize(intent.value(), "obligations/open");
  PCP_CHECK(decision.has_value());
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::blocked_by_obligation);
}

PCP_TEST(an_active_obligation_keeps_its_scope_until_it_is_suspended) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  ProtectedObligation obligation = obligation_of("life-safety");
  obligation.scope_kinds = {ActionKind::open_breaker, ActionKind::isolate_bus};
  obligation.scope_targets = {named<ActionTargetId>("bus-a"), named<ActionTargetId>("bus-b")};
  PCP_CHECK(model.record(obligation).ok());

  ProtectedObligation fewer_kinds = obligation;
  fewer_kinds.scope_kinds = {ActionKind::isolate_bus};
  PCP_CHECK_MSG(!model.record(fewer_kinds).ok(), "one kind less");
  ProtectedObligation other_target = obligation;
  other_target.scope_targets = {named<ActionTargetId>("bus-a"), named<ActionTargetId>("bus-c")};
  PCP_CHECK_MSG(!model.record(other_target).ok(), "another target");
  PCP_CHECK(obligation_requires_service(model.state.obligations().front(),
                                        ActionKind::open_breaker,
                                        named<ActionTargetId>("bus-b")));

  // An obligation without a scope covers everything; any scope is less.
  PCP_CHECK(model.record(obligation_of("everything")).ok());
  ProtectedObligation scoped = obligation_of("everything");
  scoped.scope_kinds = {ActionKind::open_breaker};
  PCP_CHECK_MSG(!model.record(scoped).ok(), "a scope where there was none");
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_obligation_can_be_extended_and_released_by_a_suspension) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  ProtectedObligation obligation = obligation_of("life-safety");
  obligation.scope_targets = {named<ActionTargetId>("bus-a")};
  PCP_CHECK(model.record(obligation).ok());
  // The same again, with another text, more targets, and everything.
  obligation.description = "life safety distribution";
  PCP_CHECK(model.record(obligation).ok());
  obligation.scope_targets.push_back(named<ActionTargetId>("bus-b"));
  PCP_CHECK(model.record(obligation).ok());
  obligation.scope_targets.clear();
  PCP_CHECK(model.record(obligation).ok());

  // Suspended needs the authority that permitted it.
  ProtectedObligation suspended = obligation;
  suspended.state = ObligationState::suspended;
  PCP_CHECK(!model.record(suspended).ok());
  suspended.suspension = SuspensionRecord{};
  PCP_CHECK(!model.record(suspended).ok());
  suspended.suspension = suspension_of("life-safety").record;
  PCP_CHECK(model.record(suspended).ok());

  // A suspended one may change in every way and may be removed.
  PCP_CHECK(model.record(obligation_of("life-safety", false)).ok());
  PCP_CHECK(model.remove(TransitionKind::obligation_removed, "life-safety").ok());
  PCP_CHECK(model.state.obligations().empty());
  // One that never required continuity needs no suspension.
  PCP_CHECK(model.record(obligation_of("comfort", false)).ok());
  PCP_CHECK(model.remove(TransitionKind::obligation_removed, "comfort").ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(an_emergency_can_be_declared_with_every_obligation_the_limits_allow) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  std::vector<ObligationSuspension> suspensions;
  // 400 of the 1024 allowed keep the case short.
  for (int index = 0; index < 400; ++index) {
    const std::string id = "obligation-" + std::to_string(index);
    CanonicalWriter writer;
    PCP_CHECK(encode_obligation(writer, obligation_of(id), model.limits).ok());
    TransitionRecord record;
    record.kind = TransitionKind::obligation_recorded;
    record.payload = writer.take();
    PCP_CHECK(apply_transition(model.state, record, model.limits).ok());
    suspensions.push_back(suspension_of(id));
  }
  std::vector<ObligationSuspension> all_but_one(suspensions.begin(), suspensions.end() - 1);
  const Status refused = model.move(OperatingMode::emergency, all_but_one);
  PCP_CHECK(!refused.ok());
  PCP_CHECK_EQ(refused.error().code(), ErrorCode::blocked_by_obligation);

  const Status declared = model.move(OperatingMode::emergency, suspensions);
  PCP_CHECK_MSG(declared.ok(), declared.describe());
  PCP_CHECK_EQ(model.state.mode(), OperatingMode::emergency);
  for (const ProtectedObligation& obligation : model.state.obligations()) {
    PCP_CHECK_EQ(obligation.state, ObligationState::suspended);
    PCP_CHECK(obligation.suspension.has_value());
  }
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(a_mode_transition_suspends_exactly_what_it_names) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.record(obligation_of("alpha")).ok());
  PCP_CHECK(model.record(obligation_of("beta")).ok());
  PCP_CHECK(model.record(obligation_of("comfort", false)).ok());

  PCP_CHECK(!model.move(OperatingMode::emergency).ok());
  PCP_CHECK(!model.move(OperatingMode::emergency, {suspension_of("alpha")}).ok());
  PCP_CHECK(!model.move(OperatingMode::emergency,
                        {suspension_of("alpha"), suspension_of("alpha")})
                 .ok());
  PCP_CHECK(!model.move(OperatingMode::emergency,
                        {suspension_of("alpha"), suspension_of("gamma")})
                 .ok());
  ObligationSuspension nameless = suspension_of("beta");
  nameless.record.authority = AuthorityReference{};
  PCP_CHECK(!model.move(OperatingMode::emergency, {suspension_of("alpha"), nameless}).ok());
  ObligationSuspension early = suspension_of("beta");
  early.record.generation = ControlGeneration(model.state.generation().value() + 2);
  PCP_CHECK(!model.move(OperatingMode::emergency, {suspension_of("alpha"), early}).ok());
  PCP_CHECK_EQ(model.state.mode(), OperatingMode::normal);

  // A mode that keeps continuity asks for no suspension and changes no obligation.
  PCP_CHECK(model.move(OperatingMode::degraded).ok());
  for (const ProtectedObligation& obligation : model.state.obligations()) {
    PCP_CHECK_EQ(obligation.state, ObligationState::active);
  }
  PCP_CHECK(model.move(OperatingMode::emergency, {suspension_of("beta"), suspension_of("alpha")})
                .ok());
  PCP_CHECK_EQ(model.state.find_obligation(named<ObligationId>("alpha"))->state,
               ObligationState::suspended);
  PCP_CHECK_EQ(model.state.find_obligation(named<ObligationId>("beta"))->state,
               ObligationState::suspended);
  PCP_CHECK_EQ(model.state.find_obligation(named<ObligationId>("comfort"))->state,
               ObligationState::active);
  // Only an active obligation can be suspended.
  PCP_CHECK(!model.move(OperatingMode::isolated, {suspension_of("alpha")}).ok());
  PCP_CHECK(model.move(OperatingMode::isolated).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST_MAIN("test_contract_obligations")
