// The order in which a mutation is judged (structure, replay, writer authority, planned
// authority), what a refusal looks like, and when bound evidence counts as fresh.

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

Interlock interlock_named(const Fixture& fixture, std::string_view id, InterlockState state) {
  Interlock interlock;
  interlock.id = InterlockId::parse(id).value();
  interlock.source = EvidenceSourceId::parse("safety-system").value();
  interlock.severity = InterlockSeverity::blocking;
  interlock.state = state;
  interlock.explanation = "contract";
  interlock.declared_generation = fixture.snapshot().value().generation();
  return interlock;
}

ModeTransitionRequest mode_request(const Fixture& fixture, OperatingMode target,
                                   std::string_view seed) {
  const MutationRequest built = fixture.request(seed).value();
  ModeTransitionRequest request;
  request.planned = built.planned;
  request.key = built.key;
  request.target = target;
  request.authority = AuthorityReference::parse("test-supervisor").value();
  return request;
}

bool names(const AuthorizationDecision& decision, ExplanationCode code, std::string_view subject) {
  for (const ExplanationStep& step : decision.steps) {
    if (step.code == code && step.subject.id == subject) {
      return true;
    }
  }
  return false;
}

}  // namespace

PCP_TEST(a_retry_is_answered_before_the_writer_authority_is_judged) {
  auto fixture = Fixture::create("contract-authority-replay-first");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const WriterLease first = use.lease();
  const Interlock interlock = interlock_named(use, "arc-flash", InterlockState::engaged);
  const MutationRequest request = use.request("authority/lost-response").value();
  auto committed = use.plane().record_interlock(first, interlock, request);
  PCP_CHECK(committed.has_value());
  PCP_CHECK_EQ(committed.value().outcome, DecisionOutcome::accepted);
  const StateRevision after = use.snapshot().value().revision();

  // The writer lost the response and its authority. Its retry is still a retry.
  PCP_CHECK(use.plane().release_writer(first).ok());
  auto successor = use.plane().acquire_writer();
  PCP_CHECK(successor.has_value());
  auto retried = use.plane().record_interlock(first, interlock, request);
  PCP_CHECK(retried.has_value());
  PCP_CHECK_EQ(retried.value().outcome, DecisionOutcome::replayed);

  // Anything new under the old authority is refused.
  auto refused = use.plane().record_interlock(first, interlock,
                                              use.request("authority/superseded").value());
  PCP_CHECK(refused.has_value());
  PCP_CHECK_EQ(refused.value().outcome, DecisionOutcome::stale_authority);
  PCP_CHECK(use.snapshot().value().revision() == after);
}

PCP_TEST(a_request_outside_the_bounds_is_a_decision_and_comes_first) {
  auto fixture = Fixture::create("contract-authority-structure");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const Digest before = use.snapshot().value().digest();
  const std::string long_text(use.limits().max_text_field_bytes + 1, 'x');
  // Wrong in every later way too: no authority, planned against nothing.
  const WriterLease nobody;
  MutationRequest stale;
  stale.key = IdempotencyKey::derive("authority/structure").value();

  std::vector<Result<AuthorizationDecision>> answers;
  Interlock interlock = interlock_named(use, "arc-flash", InterlockState::engaged);
  interlock.explanation = long_text;
  answers.push_back(use.plane().record_interlock(nobody, interlock, stale));
  ProtectedObligation obligation;
  obligation.id = ObligationId::parse("life-safety").value();
  obligation.authority_source = EvidenceSourceId::parse("facility-capacity").value();
  obligation.authority_reference = AuthorityReference::parse("charter").value();
  obligation.description = long_text;
  answers.push_back(use.plane().record_obligation(nobody, obligation, stale));
  answers.push_back(use.plane().record_issued(nobody, AttemptId(1), Digest::zero(), long_text,
                                              stale));
  ModeTransitionRequest mode = mode_request(use, OperatingMode::degraded, "authority/mode");
  mode.planned = PlannedAgainst{};
  ObligationSuspension suspension;
  suspension.obligation = obligation.id;
  suspension.record.authority = AuthorityReference::parse("commander").value();
  suspension.record.reason = long_text;
  mode.suspensions.push_back(suspension);
  answers.push_back(use.plane().request_mode_transition(nobody, mode));
  for (const auto& answer : answers) {
    PCP_CHECK(answer.has_value());
    PCP_CHECK_EQ(answer.value().outcome, DecisionOutcome::invalid_request);
    PCP_CHECK(!answer.value().steps.empty());
    PCP_CHECK_EQ(answer.value().steps.front().code, ExplanationCode::limit_exceeded);
  }

  // A mode transition nobody asked for by name, and an intent without a target.
  mode.suspensions.clear();
  mode.authority = AuthorityReference{};
  auto anonymous = use.plane().request_mode_transition(nobody, mode);
  PCP_CHECK(anonymous.has_value());
  PCP_CHECK_EQ(anonymous.value().outcome, DecisionOutcome::invalid_request);
  ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  intent.target = ActionTargetId{};
  auto nowhere = use.plane().authorize_action(nobody, intent, stale);
  PCP_CHECK(nowhere.has_value());
  PCP_CHECK_EQ(nowhere.value().outcome, DecisionOutcome::invalid_request);
  PCP_CHECK(use.snapshot().value().digest() == before);
}

PCP_TEST(an_action_without_a_key_is_refused_for_that_whatever_else_is_wrong) {
  auto fixture = Fixture::create("contract-authority-keyless");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  // No permission covers it either.
  MutationRequest keyless = use.request("authority/keyless").value();
  keyless.key = IdempotencyKey{};
  auto refused = use.plane().authorize_action(
      use.lease(), use.intent("open-a", ActionKind::open_breaker, "bus-a").value(), keyless);
  PCP_CHECK(refused.has_value());
  PCP_CHECK_EQ(refused.value().outcome, DecisionOutcome::invalid_request);
  PCP_CHECK(use.snapshot().value().attempts().empty());
}

PCP_TEST(an_accepted_decision_names_what_allowed_it) {
  auto fixture = Fixture::create("contract-authority-trace");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK(use.grant({ActionKind::open_breaker, ActionKind::enter_maintenance}, {}, 4)
                .value()
                .outcome == DecisionOutcome::accepted);
  const ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  auto decision = use.authorize(intent, "authority/trace");
  PCP_CHECK(decision.has_value());
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK(names(decision.value(), ExplanationCode::policy_allowed, "allow-open-breaker"));
  PCP_CHECK_EQ(decision.value().steps.back().code, ExplanationCode::accepted);

  auto mode = use.plane().request_mode_transition(
      use.lease(), mode_request(use, OperatingMode::maintenance, "authority/trace-mode"));
  PCP_CHECK(mode.has_value());
  PCP_CHECK_EQ(mode.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK(names(mode.value(), ExplanationCode::policy_allowed, "allow-enter-maintenance"));
}

PCP_TEST(a_replayed_revalidation_declares_nothing_fresh) {
  auto fixture = Fixture::create("contract-authority-replayed-revalidation");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const MutationRequest request = use.request("authority/revalidate").value();
  PCP_CHECK_EQ(use.plane().revalidate(use.lease(), use.evidence(), request).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK(use.plane().revalidation_status().evidence_fresh);

  // Other evidence is bound, and nobody revalidated it.
  const EvidenceBinding other = fixture_evidence(6, 1).value();
  PCP_CHECK_EQ(use.plane()
                   .bind_evidence(use.lease(), other, use.request("authority/bind").value())
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  PCP_CHECK(!use.plane().revalidation_status().evidence_fresh);
  auto retried = use.plane().revalidate(use.lease(), use.evidence(), request);
  PCP_CHECK(retried.has_value());
  PCP_CHECK_EQ(retried.value().outcome, DecisionOutcome::replayed);
  PCP_CHECK(!use.plane().revalidation_status().evidence_fresh);
  auto decision = use.plane().evaluate_action(
      use.intent("open-a", ActionKind::open_breaker, "bus-a").value());
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::stale_evidence);
}

PCP_TEST(a_revalidation_replayed_after_a_reopen_is_not_a_revalidation) {
  auto fixture = Fixture::create("contract-authority-reopened-revalidation");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const std::string root = use.root();
  const EvidenceBinding evidence = use.evidence();
  const MutationRequest request = use.request("authority/revalidate").value();
  PCP_CHECK_EQ(use.plane().revalidate(use.lease(), evidence, request).value().outcome,
               DecisionOutcome::accepted);
  use.close();

  auto reopened = ControlPlane::open(root, StoreOpenMode::read_write, EngineOptions{});
  PCP_CHECK(reopened.has_value());
  auto lease = reopened.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  auto retried = reopened.value().revalidate(lease.value(), evidence, request);
  PCP_CHECK(retried.has_value());
  PCP_CHECK_EQ(retried.value().outcome, DecisionOutcome::replayed);
  const RevalidationReport report = reopened.value().revalidation_status();
  PCP_CHECK(!report.evidence_fresh);
  PCP_CHECK(!report.revalidated_in_this_incarnation);
}

PCP_TEST(a_replayed_binding_does_not_take_freshness_away) {
  auto fixture = Fixture::create("contract-authority-replayed-binding");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const MutationRequest request = use.request("authority/bind").value();
  PCP_CHECK_EQ(use.plane().bind_evidence(use.lease(), use.evidence(), request).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK(!use.plane().revalidation_status().evidence_fresh);
  PCP_CHECK_EQ(use.revalidate().value().outcome, DecisionOutcome::accepted);
  const RevalidationReport before = use.plane().revalidation_status();
  PCP_CHECK(before.evidence_fresh);
  auto retried = use.plane().bind_evidence(use.lease(), use.evidence(), request);
  PCP_CHECK_EQ(retried.value().outcome, DecisionOutcome::replayed);
  const RevalidationReport after = use.plane().revalidation_status();
  PCP_CHECK(after.evidence_fresh);
  PCP_CHECK(after.revalidated_revision == before.revalidated_revision);
}

PCP_TEST(leaving_isolation_needs_a_revalidation_published_after_it) {
  auto fixture = Fixture::create("contract-authority-isolation");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const MutationRequest request = use.request("authority/revalidate").value();
  PCP_CHECK_EQ(use.plane().revalidate(use.lease(), use.evidence(), request).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.grant({ActionKind::isolate_bus, ActionKind::restore_normal}, {}, 4)
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.transition_to(OperatingMode::isolated).value().outcome,
               DecisionOutcome::accepted);
  // Something is published after the event, but no evidence is revalidated.
  PCP_CHECK_EQ(use.plane()
                   .record_interlock(use.lease(),
                                     interlock_named(use, "cleared", InterlockState::cleared),
                                     use.request("authority/after-isolation").value())
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.plane().revalidate(use.lease(), use.evidence(), request).value().outcome,
               DecisionOutcome::replayed);
  PCP_CHECK_EQ(use.transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::stale_evidence);
  PCP_CHECK_EQ(use.revalidate().value().outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::accepted);
}

PCP_TEST(a_refused_revalidation_leaves_freshness_and_state_alone) {
  auto fixture = Fixture::create("contract-authority-refused-revalidation");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  MutationRequest stale = use.request("authority/stale").value();
  stale.planned.revision = StateRevision(stale.planned.revision.value() + 9);
  const RevalidationReport before = use.plane().revalidation_status();
  const Digest state = use.snapshot().value().digest();
  const EvidenceBinding other = fixture_evidence(7, 1).value();
  PCP_CHECK_EQ(use.plane().revalidate(use.lease(), other, stale).value().outcome,
               DecisionOutcome::stale_generation);
  PCP_CHECK_EQ(use.plane().bind_evidence(use.lease(), other, stale).value().outcome,
               DecisionOutcome::stale_generation);
  const RevalidationReport after = use.plane().revalidation_status();
  PCP_CHECK(after.evidence_fresh);
  PCP_CHECK(after.fresh_digest == before.fresh_digest);
  PCP_CHECK(after.revalidated_revision == before.revalidated_revision);
  PCP_CHECK(use.snapshot().value().digest() == state);
}

// Two handles on one store take the authority in turn. What the other one published is
// adopted with the authority, and none of it was revalidated here.
PCP_TEST(evidence_bound_by_another_writer_is_not_fresh_after_a_takeover) {
  auto fixture = Fixture::create("contract-authority-takeover");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK(use.plane().revalidation_status().evidence_fresh);
  PCP_CHECK(use.plane().release_writer(use.lease()).ok());
  {
    auto other = ControlPlane::open(use.root(), StoreOpenMode::read_write, EngineOptions{});
    PCP_CHECK(other.has_value());
    auto lease = other.value().acquire_writer();
    PCP_CHECK(lease.has_value());
    PCP_CHECK_EQ(other.value()
                     .bind_evidence(lease.value(), use.evidence(),
                                    use.request("authority/other-writer").value())
                     .value()
                     .outcome,
                 DecisionOutcome::accepted);
    other.value().close();
  }
  PCP_CHECK(use.plane().acquire_writer().has_value());
  PCP_CHECK(!use.plane().revalidation_status().evidence_fresh);
}

PCP_TEST(a_permission_with_an_open_lifetime_can_be_used_once_it_is_granted) {
  auto fixture = Fixture::create("contract-authority-open-lifetime");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PermissionGrant grant;
  grant.kinds.push_back(ActionKind::open_breaker);
  grant.granted_by = AuthorityReference::parse("test-supervisor").value();
  PCP_CHECK_EQ(use.plane()
                   .grant_permission(use.lease(), grant, use.request("authority/open").value())
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  auto decision = use.authorize(
      use.intent("open-a", ActionKind::open_breaker, "bus-a").value(), "authority/use");
  PCP_CHECK(decision.has_value());
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
}

PCP_TEST(a_mode_transition_spends_the_permission_that_allowed_it) {
  auto fixture = Fixture::create("contract-authority-mode-permission");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::enter_maintenance, ActionKind::exit_maintenance}, {}, 1)
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.transition_to(OperatingMode::maintenance).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.snapshot().value().permissions().front().uses, std::uint32_t{1});
  PCP_CHECK_EQ(use.transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::unauthorized);
}

PCP_TEST(a_closed_control_plane_is_not_open_and_takes_no_authority) {
  auto fixture = Fixture::create("contract-authority-closed");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const WriterLease lease = use.lease();
  const MutationRequest request = use.request("authority/closed").value();
  const Interlock interlock = interlock_named(use, "late", InterlockState::engaged);
  PCP_CHECK(use.plane().is_open());
  use.plane().close();
  use.plane().close();
  PCP_CHECK(!use.plane().is_open());
  PCP_CHECK(!use.plane().revalidation_status().evidence_fresh);
  PCP_CHECK(!use.plane().acquire_writer().has_value());
  auto refused = use.plane().record_interlock(lease, interlock, request);
  PCP_CHECK(refused.has_value());
  PCP_CHECK_EQ(refused.value().outcome, DecisionOutcome::stale_authority);
}

PCP_TEST(a_control_plane_that_is_not_open_refuses_every_call) {
  auto fixture = Fixture::create("contract-authority-not-open");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const Interlock interlock = interlock_named(use, "nowhere", InterlockState::engaged);
  const MutationRequest request = use.request("authority/not-open").value();
  const ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  ControlPlane never;
  ControlPlane taken = std::move(use.plane());
  PCP_CHECK(taken.is_open());
  for (ControlPlane* plane : {&never, &use.plane()}) {
    PCP_CHECK(!plane->is_open());
    PCP_CHECK(!plane->snapshot().has_value());
    PCP_CHECK(!plane->acquire_writer().has_value());
    PCP_CHECK(!plane->revalidation_status().evidence_fresh);
    PCP_CHECK_EQ(plane->record_interlock(use.lease(), interlock, request).value().outcome,
                 DecisionOutcome::stale_authority);
    PCP_CHECK_EQ(plane->authorize_action(use.lease(), intent, request).value().outcome,
                 DecisionOutcome::stale_authority);
    plane->close();
  }
  // The one that was moved still holds the store and its authority.
  PCP_CHECK_EQ(taken.record_interlock(use.lease(), interlock, request).value().outcome,
               DecisionOutcome::accepted);
}

PCP_TEST_MAIN("test_contract_authority")
