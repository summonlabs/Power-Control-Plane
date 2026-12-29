// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// The facility state as a value: every field is part of the payload and of the digest, the
// records are found, and whatever a transition produces can be read back.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "contract/state_samples.hpp"
#include "power_control_plane/state.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

using Editor = power_control_plane::detail::StateEditor;

constexpr std::uint64_t kLast = std::numeric_limits<std::uint64_t>::max();

struct Change {
  const char* name;
  std::function<void(Editor&)> apply;
};

PowerPolicy policy_with(const std::function<void(PolicyRule&)>& change) {
  PolicyRule rule = rule_of("only", 5);
  change(rule);
  return PowerPolicy::create(PolicyRevision(3), {rule}, Limits::defaults()).value();
}

EvidenceBinding binding_with(const std::function<void(EvidenceRef&)>& change) {
  EvidenceRef ref = reference_of("ups-a", 1);
  change(ref);
  return EvidenceBinding::create({ref}, Limits::defaults()).value();
}

// One change of one field for each field a state has.
std::vector<Change> changes() {
  std::vector<Change> all = {
      {"generation", [](Editor& e) { e.generation() = ControlGeneration(8); }},
      {"policy revision", [](Editor& e) { e.policy_revision() = PolicyRevision(4); }},
      {"tick", [](Editor& e) { e.tick() = LogicalTick(42); }},
      {"mode", [](Editor& e) { e.mode() = OperatingMode::isolated; }},
      {"facility", [](Editor& e) { e.facility() = id_of<FacilityId>("dc2"); }},
      {"incarnation high",
       [](Editor& e) { e.incarnation() = StoreIncarnation::from_parts(12, 22); }},
      {"incarnation low",
       [](Editor& e) { e.incarnation() = StoreIncarnation::from_parts(11, 23); }},
      {"interlock id", [](Editor& e) { e.interlocks()[0].id = id_of<InterlockId>("a"); }},
      {"interlock source",
       [](Editor& e) { e.interlocks()[0].source = id_of<EvidenceSourceId>("other"); }},
      {"interlock severity",
       [](Editor& e) { e.interlocks()[0].severity = InterlockSeverity::blocking; }},
      {"interlock state", [](Editor& e) { e.interlocks()[0].state = InterlockState::unknown; }},
      {"interlock declared",
       [](Editor& e) { e.interlocks()[0].declared_generation = ControlGeneration(1); }},
      {"interlock updated",
       [](Editor& e) { e.interlocks()[0].updated_generation = ControlGeneration(1); }},
      {"interlock kinds", [](Editor& e) { e.interlocks()[1].scope_kinds.pop_back(); }},
      {"interlock targets", [](Editor& e) { e.interlocks()[1].scope_targets.pop_back(); }},
      {"interlock explanation", [](Editor& e) { e.interlocks()[0].explanation = "other"; }},
      {"obligation source",
       [](Editor& e) {
         e.obligations()[0].authority_source = id_of<EvidenceSourceId>("other");
       }},
      {"obligation authority",
       [](Editor& e) {
         e.obligations()[0].authority_reference = id_of<AuthorityReference>("other");
       }},
      {"obligation kinds", [](Editor& e) { e.obligations()[1].scope_kinds.clear(); }},
      {"obligation targets", [](Editor& e) { e.obligations()[1].scope_targets.clear(); }},
      {"obligation state",
       [](Editor& e) { e.obligations()[1].state = ObligationState::active; }},
      {"obligation continuity",
       [](Editor& e) { e.obligations()[1].continuity_required = true; }},
      {"obligation suspension", [](Editor& e) { e.obligations()[1].suspension.reset(); }},
      {"suspension authority",
       [](Editor& e) {
         e.obligations()[1].suspension->authority = id_of<AuthorityReference>("other");
       }},
      {"suspension generation",
       [](Editor& e) { e.obligations()[1].suspension->generation = ControlGeneration(1); }},
      {"suspension tick",
       [](Editor& e) { e.obligations()[1].suspension->tick = LogicalTick(1); }},
      {"suspension reason",
       [](Editor& e) { e.obligations()[1].suspension->reason = "other"; }},
      {"obligation description", [](Editor& e) { e.obligations()[0].description.clear(); }},
      {"commitment source",
       [](Editor& e) { e.commitments()[0].source = id_of<EvidenceSourceId>("other"); }},
      {"commitment authority",
       [](Editor& e) {
         e.commitments()[0].authority_reference = id_of<AuthorityReference>("other");
       }},
      {"commitment demand", [](Editor& e) { e.commitments()[0].committed_kw = kLast; }},
      {"commitment active", [](Editor& e) { e.commitments()[0].active = false; }},
      {"commitment targets", [](Editor& e) { e.commitments()[1].targets.clear(); }},
      {"commitment evidence",
       [](Editor& e) { e.commitments()[0].evidence.revision = EvidenceRevision(8); }},
      {"permission id", [](Editor& e) { e.permissions()[1].id = PermissionId(3); }},
      {"permission kinds",
       [](Editor& e) { e.permissions()[1].kinds.push_back(ActionKind::restore_bus); }},
      {"permission targets", [](Editor& e) { e.permissions()[1].targets.clear(); }},
      {"permission issued generation",
       [](Editor& e) { e.permissions()[1].issued_generation = ControlGeneration(2); }},
      {"permission expiry generation",
       [](Editor& e) { e.permissions()[1].expiry_generation = ControlGeneration(8); }},
      {"permission issued revision",
       [](Editor& e) { e.permissions()[1].issued_revision = StateRevision(2); }},
      {"permission expiry revision",
       [](Editor& e) { e.permissions()[1].expiry_revision = StateRevision(80); }},
      {"permission policy revision",
       [](Editor& e) { e.permissions()[1].policy_revision = PolicyRevision(2); }},
      {"permission evidence",
       [](Editor& e) { e.permissions()[1].evidence = EvidenceBinding(); }},
      {"permission state",
       [](Editor& e) { e.permissions()[1].state = PermissionState::revoked; }},
      {"permission authority",
       [](Editor& e) { e.permissions()[1].granted_by = id_of<AuthorityReference>("other"); }},
      {"permission uses allowed", [](Editor& e) { e.permissions()[1].max_uses = 5; }},
      {"permission uses", [](Editor& e) { e.permissions()[1].uses = 3; }},
      {"permission updated",
       [](Editor& e) { e.permissions()[1].updated_revision = StateRevision(1); }},
      {"attempt key", [](Editor& e) { e.attempts()[7].key = key_of("other"); }},
      {"intent id", [](Editor& e) { e.attempts()[7].intent.id = id_of<ActionId>("other"); }},
      {"intent kind",
       [](Editor& e) { e.attempts()[7].intent.kind = ActionKind::revalidate_evidence; }},
      {"intent target",
       [](Editor& e) { e.attempts()[7].intent.target = id_of<ActionTargetId>("other"); }},
      {"intent generation",
       [](Editor& e) { e.attempts()[7].intent.planned.generation = ControlGeneration(1); }},
      {"intent revision",
       [](Editor& e) { e.attempts()[7].intent.planned.revision = StateRevision(1); }},
      {"intent policy",
       [](Editor& e) { e.attempts()[7].intent.planned.policy_revision = PolicyRevision(9); }},
      {"intent evidence",
       [](Editor& e) { e.attempts()[7].intent.planned.evidence_digest = Digest::zero(); }},
      {"intent load", [](Editor& e) { e.attempts()[7].intent.requested_load_kw = 0; }},
      {"attempt state",
       [](Editor& e) { e.attempts()[7].state = AttemptState::verification_failed; }},
      {"attempt authorized generation",
       [](Editor& e) { e.attempts()[7].authorized_generation = ControlGeneration(1); }},
      {"attempt authorized revision",
       [](Editor& e) { e.attempts()[7].authorized_revision = StateRevision(1); }},
      {"attempt updated generation",
       [](Editor& e) { e.attempts()[7].updated_generation = ControlGeneration(1); }},
      {"attempt updated revision",
       [](Editor& e) { e.attempts()[7].updated_revision = StateRevision(1); }},
      {"attempt retained", [](Editor& e) { e.attempts()[7].replay_retained = true; }},
      {"event kind",
       [](Editor& e) { e.attempts()[7].events[0].kind = AttemptEventKind::refused; }},
      {"event generation",
       [](Editor& e) { e.attempts()[7].events[0].generation = ControlGeneration(1); }},
      {"event revision",
       [](Editor& e) { e.attempts()[7].events[0].revision = StateRevision(1); }},
      {"event tick", [](Editor& e) { e.attempts()[7].events[0].tick = LogicalTick(1); }},
      {"event digest",
       [](Editor& e) { e.attempts()[7].events[0].payload_digest = Digest::zero(); }},
      {"event detail", [](Editor& e) { e.attempts()[7].events[0].detail.clear(); }},
      {"events", [](Editor& e) { e.attempts()[7].events.clear(); }},
      {"acknowledgement adapter",
       [](Editor& e) { e.attempts()[7].acknowledgement->adapter = id_of<AdapterId>("other"); }},
      {"acknowledgement command",
       [](Editor& e) { e.attempts()[7].acknowledgement->command_digest = Digest::zero(); }},
      {"acknowledgement detail",
       [](Editor& e) { e.attempts()[7].acknowledgement->detail.clear(); }},
      {"acknowledgement", [](Editor& e) { e.attempts()[7].acknowledgement.reset(); }},
      {"effect adapter",
       [](Editor& e) { e.attempts()[7].effect->adapter = id_of<AdapterId>("other"); }},
      {"effect observation",
       [](Editor& e) { e.attempts()[7].effect->observation_digest = Digest::zero(); }},
      {"effect detail", [](Editor& e) { e.attempts()[7].effect->detail.clear(); }},
      {"effect", [](Editor& e) { e.attempts()[7].effect.reset(); }},
      {"verifier",
       [](Editor& e) { e.attempts()[7].verification->verifier = id_of<AdapterId>("other"); }},
      {"verification verdict",
       [](Editor& e) { e.attempts()[7].verification->matches_intent = false; }},
      {"verification evidence",
       [](Editor& e) { e.attempts()[7].verification->evidence_digest = Digest::zero(); }},
      {"verification detail", [](Editor& e) { e.attempts()[7].verification->detail.clear(); }},
      {"verification", [](Editor& e) { e.attempts()[7].verification.reset(); }},
      {"operation kind",
       [](Editor& e) {
         e.operation_index().begin()->second.kind = TransitionKind::attempt_superseded;
       }},
      {"operation generation",
       [](Editor& e) { e.operation_index().begin()->second.generation = ControlGeneration(1); }},
      {"operation revision",
       [](Editor& e) { e.operation_index().begin()->second.revision = StateRevision(1); }},
      {"operation outcome",
       [](Editor& e) { e.operation_index().begin()->second.outcome = DecisionOutcome::conflict; }},
      {"operation attempt",
       [](Editor& e) { e.operation_index().begin()->second.attempt = AttemptId(8); }},
      {"operation attempt state",
       [](Editor& e) {
         e.operation_index().begin()->second.attempt_state = AttemptState::verification_failed;
       }},
      {"operation tick",
       [](Editor& e) { e.operation_index().begin()->second.tick = LogicalTick(1); }},
      {"operations", [](Editor& e) { e.operation_index().erase(e.operation_index().begin()); }},
      {"history generation",
       [](Editor& e) { e.mode_history()[0].generation = ControlGeneration(1); }},
      {"history revision", [](Editor& e) { e.mode_history()[0].revision = StateRevision(1); }},
      {"history from", [](Editor& e) { e.mode_history()[0].from = OperatingMode::failover; }},
      {"history to", [](Editor& e) { e.mode_history()[0].to = OperatingMode::failover; }},
      {"history tick", [](Editor& e) { e.mode_history()[0].tick = LogicalTick(1); }},
      {"history authority",
       [](Editor& e) { e.mode_history()[0].authority = id_of<AuthorityReference>("other"); }},
      {"log generation",
       [](Editor& e) { e.transition_log()[0].generation = ControlGeneration(6); }},
      {"log kind",
       [](Editor& e) { e.transition_log()[0].kind = TransitionKind::attempt_superseded; }},
      {"log key", [](Editor& e) { e.transition_log()[0].key = IdempotencyKey(); }},
      {"log predecessor",
       [](Editor& e) { e.transition_log()[0].previous_state_digest = digest_of("other"); }},
      {"log tick", [](Editor& e) { e.transition_log()[0].tick = LogicalTick(1); }},
      {"log payload", [](Editor& e) { e.transition_log()[0].payload.clear(); }},
      {"next attempt", [](Editor& e) { e.next_attempt_id() = AttemptId(kLast); }},
      {"next permission", [](Editor& e) { e.next_permission_id() = PermissionId(kLast); }},
      {"pruned attempts", [](Editor& e) { e.pruned_attempts() = kLast; }},
      {"pruned records", [](Editor& e) { e.pruned_replay_records() = kLast; }},
  };
  const auto rule = [&all](const char* name, std::function<void(PolicyRule&)> change) {
    all.push_back({name, [change = std::move(change)](Editor& e) {
                     e.policy() = policy_with(change);
                   }});
  };
  rule("rule", [](PolicyRule&) {});
  rule("rule id", [](PolicyRule& r) { r.id = id_of<RuleId>("other"); });
  rule("rule order", [](PolicyRule& r) { r.order = 0xFFFFFFFFu; });
  rule("rule effect", [](PolicyRule& r) { r.effect = PolicyEffect::require_revalidation; });
  rule("rule explanation", [](PolicyRule& r) { r.explanation.clear(); });
  rule("condition kind",
       [](PolicyRule& r) { r.condition.kind = PolicyConditionKind::requested_load_at_least; });
  rule("condition mode", [](PolicyRule& r) { r.condition.mode = OperatingMode::isolated; });
  rule("condition action",
       [](PolicyRule& r) { r.condition.action_kind = ActionKind::restore_normal; });
  rule("condition target",
       [](PolicyRule& r) { r.condition.target = id_of<ActionTargetId>("bus-a"); });
  rule("condition interlock",
       [](PolicyRule& r) { r.condition.interlock_state = InterlockState::unknown; });
  rule("condition obligation",
       [](PolicyRule& r) { r.condition.obligation_state = ObligationState::suspended; });
  rule("condition source",
       [](PolicyRule& r) { r.condition.evidence_source = id_of<EvidenceSourceId>("ups"); });
  rule("condition threshold", [](PolicyRule& r) { r.condition.threshold_kw = kLast; });
  const auto ref = [&all](const char* name, std::function<void(EvidenceRef&)> change) {
    all.push_back({name, [change = std::move(change)](Editor& e) {
                     e.evidence() = binding_with(change);
                   }});
  };
  ref("reference", [](EvidenceRef&) {});
  ref("reference source", [](EvidenceRef& r) { r.source = id_of<EvidenceSourceId>("other"); });
  ref("reference kind", [](EvidenceRef& r) { r.kind = EvidenceKind::safety_system; });
  ref("reference generation", [](EvidenceRef& r) { r.generation = EvidenceGeneration(kLast); });
  ref("reference revision", [](EvidenceRef& r) { r.revision = EvidenceRevision(kLast); });
  ref("reference epoch", [](EvidenceRef& r) { r.epoch = ControllerEpoch(kLast); });
  ref("reference incarnation high",
      [](EvidenceRef& r) { r.incarnation = ControllerIncarnation::from_parts(9, 6); });
  ref("reference incarnation low",
      [](EvidenceRef& r) { r.incarnation = ControllerIncarnation::from_parts(5, 9); });
  ref("reference digest", [](EvidenceRef& r) { r.content_digest = Digest::zero(); });
  return all;
}

}  // namespace

PCP_TEST(every_field_is_part_of_the_payload_and_of_the_digest) {
  std::vector<std::pair<std::string, Digest>> seen;
  seen.emplace_back("unchanged", full_state().canonical_digest());
  for (const Change& change : changes()) {
    FacilityState state = full_state();
    Editor editor(state);
    change.apply(editor);
    const Digest digest = state.canonical_digest();
    for (const auto& other : seen) {
      PCP_CHECK_MSG(!(other.second == digest),
                    std::string(change.name) + " has the digest of " + other.first);
    }
    seen.emplace_back(change.name, digest);
    const Bytes payload = state.encode(Limits::defaults());
    auto decoded = FacilityState::decode(payload, Limits::defaults());
    PCP_CHECK_MSG(decoded.has_value(),
                  std::string(change.name) + ": " + decoded.error().describe());
    PCP_CHECK_MSG(decoded.value().encode(Limits::defaults()) == payload, change.name);
  }
}

PCP_TEST(a_policy_names_a_rule_only_once) {
  for (const std::uint32_t other : {1u, 2u, 3u, 0xFFFFFFFFu}) {
    auto refused = PowerPolicy::create(
        PolicyRevision(1), {rule_of("same", 1), rule_of("between", 2), rule_of("same", other)},
        Limits::defaults());
    PCP_CHECK_MSG(!refused.has_value(), "second order " + std::to_string(other));
    PCP_CHECK_EQ(refused.error().code(), ErrorCode::duplicate_identity);
  }
  PCP_CHECK(PowerPolicy::create(PolicyRevision(1), {rule_of("one", 1), rule_of("two", 1)},
                                Limits::defaults())
                .has_value());
}

PCP_TEST(a_released_policy_with_one_rule_on_both_sides_of_another_is_still_read) {
  // Version 1.0.0 accepted and published it, so the store that holds it has to open.
  CanonicalWriter writer;
  writer.u64(2);
  writer.u32(3);
  PCP_CHECK(encode_policy_rule(writer, rule_of("same", 1), Limits::defaults()).ok());
  PCP_CHECK(encode_policy_rule(writer, rule_of("between", 5), Limits::defaults()).ok());
  PCP_CHECK(encode_policy_rule(writer, rule_of("same", 7), Limits::defaults()).ok());
  const FacilityState vacant =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  FacilityState state = vacant;
  PCP_CHECK(apply_transition(state, bootstrap_record(vacant, EvidenceBinding(), Limits()),
                             Limits::defaults())
                .ok());
  TransitionRecord record;
  record.kind = TransitionKind::policy_rebound;
  record.payload = writer.take();
  PCP_CHECK(apply_transition(state, record, Limits::defaults()).ok());
  PCP_CHECK_EQ(state.policy().rules().size(), std::size_t{3});
  const Bytes payload = state.encode(Limits::defaults());
  auto decoded = FacilityState::decode(payload, Limits::defaults());
  PCP_CHECK_MSG(decoded.has_value(), decoded.error().describe());
  PCP_CHECK(decoded.value().encode(Limits::defaults()) == payload);
}

PCP_TEST(records_out_of_order_or_beside_their_allocator_are_refused) {
  const std::vector<Change> broken = {
      {"interlocks", [](Editor& e) { std::swap(e.interlocks()[0], e.interlocks()[1]); }},
      {"one interlock twice", [](Editor& e) { e.interlocks()[1].id = e.interlocks()[0].id; }},
      {"obligations", [](Editor& e) { std::swap(e.obligations()[0], e.obligations()[1]); }},
      {"one obligation twice", [](Editor& e) { e.obligations()[1].id = e.obligations()[0].id; }},
      {"commitments", [](Editor& e) { std::swap(e.commitments()[0], e.commitments()[1]); }},
      {"one commitment twice", [](Editor& e) { e.commitments()[1].id = e.commitments()[0].id; }},
      {"permissions", [](Editor& e) { std::swap(e.permissions()[0], e.permissions()[1]); }},
      {"one permission twice", [](Editor& e) { e.permissions()[1].id = e.permissions()[0].id; }},
      {"attempts", [](Editor& e) { std::swap(e.attempts()[0], e.attempts()[1]); }},
      {"one attempt twice", [](Editor& e) { e.attempts()[1].id = e.attempts()[0].id; }},
      {"next attempt is taken", [](Editor& e) { e.next_attempt_id() = AttemptId(8); }},
      {"next permission is taken", [](Editor& e) { e.next_permission_id() = PermissionId(5); }},
      {"no next attempt",
       [](Editor& e) {
         e.attempts().clear();
         e.next_attempt_id() = AttemptId(0);
       }},
      {"no next permission",
       [](Editor& e) {
         e.permissions().clear();
         e.next_permission_id() = PermissionId(0);
       }},
      {"log with a gap", [](Editor& e) { e.transition_log().erase(e.transition_log().begin() + 1); }},
      {"log behind the state", [](Editor& e) { e.transition_log().pop_back(); }},
      {"log without a predecessor",
       [](Editor& e) { e.transition_log()[2].previous_state_digest = Digest::zero(); }},
      {"operation of the future",
       [](Editor& e) { e.operation_index().begin()->second.revision = StateRevision(41); }},
  };
  for (const Change& change : broken) {
    FacilityState state = full_state();
    Editor editor(state);
    change.apply(editor);
    auto refused = FacilityState::decode(state.encode(Limits::defaults()), Limits::defaults());
    PCP_CHECK_MSG(!refused.has_value(), change.name);
    PCP_CHECK_EQ(refused.error().code(), ErrorCode::corrupt_store);
  }
}

PCP_TEST(records_are_found_and_absent_ones_are_not) {
  const FacilityState state = full_state();
  for (const Interlock& item : state.interlocks()) {
    PCP_CHECK(state.find_interlock(item.id) == &item);
  }
  for (const ProtectedObligation& item : state.obligations()) {
    PCP_CHECK(state.find_obligation(item.id) == &item);
  }
  for (const CapacityCommitment& item : state.commitments()) {
    PCP_CHECK(state.find_commitment(item.id) == &item);
  }
  for (const PermissionGrant& item : state.permissions()) {
    PCP_CHECK(state.find_permission(item.id) == &item);
  }
  for (const AttemptRecord& item : state.attempts()) {
    PCP_CHECK(state.find_attempt(item.id) == &item);
  }
  for (const EvidenceRef& item : state.evidence().refs()) {
    PCP_CHECK(state.evidence().find(item.source) == &item);
  }
  for (const char* absent : {"0", "interlock-aa", "obligation-bb", "commitment-", "ups-bb", "z"}) {
    PCP_CHECK(state.find_interlock(id_of<InterlockId>(absent)) == nullptr);
    PCP_CHECK(state.find_obligation(id_of<ObligationId>(absent)) == nullptr);
    PCP_CHECK(state.find_commitment(id_of<CapacityCommitmentId>(absent)) == nullptr);
    PCP_CHECK(state.evidence().find(id_of<EvidenceSourceId>(absent)) == nullptr);
  }
  for (const std::uint64_t absent : {std::uint64_t{0}, std::uint64_t{9}, kLast}) {
    PCP_CHECK(state.find_permission(PermissionId(absent)) == nullptr);
    PCP_CHECK(state.find_attempt(AttemptId(absent)) == nullptr);
  }
  PCP_CHECK(state.find_operation(key_of("operation-4")) == nullptr);
  PCP_CHECK(state.find_attempt_by_key(key_of("operation-0")) == nullptr);
  for (std::uint64_t number = 1; number < 4; ++number) {
    const AttemptRecord* attempt =
        state.find_attempt_by_key(key_of("operation-" + std::to_string(number)));
    PCP_CHECK(attempt != nullptr);
    PCP_CHECK_EQ(attempt->id.value(), number);
  }
  PCP_CHECK_EQ(state.last_entry_generation(OperatingMode::degraded).value(), std::uint64_t{7});
  PCP_CHECK_EQ(state.last_entry_revision(OperatingMode::maintenance).value(), std::uint64_t{12});
  PCP_CHECK(state.last_entry_revision(OperatingMode::emergency).is_zero());
}

PCP_TEST(a_vacant_state_has_no_generation_and_is_read_back) {
  const FacilityState state =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  PCP_CHECK(!state.has_authoritative_generation());
  PCP_CHECK(state.revision().is_zero());
  PCP_CHECK_EQ(state.next_attempt_id().value(), std::uint64_t{1});
  PCP_CHECK_EQ(state.next_permission_id().value(), std::uint64_t{1});
  auto decoded =
      FacilityState::decode(state.encode(Limits::defaults()), Limits::defaults());
  PCP_CHECK(decoded.has_value());
  PCP_CHECK(!decoded.value().has_authoritative_generation());
  PCP_CHECK(decoded.value().facility() == state.facility());
  PCP_CHECK(decoded.value().incarnation() == state.incarnation());
}

PCP_TEST(a_transition_at_the_last_counter_value_is_refused_and_changes_nothing) {
  const std::vector<Change> ends = {
      {"tick", [](Editor& e) { e.tick() = LogicalTick(kLast); }},
      {"revision", [](Editor& e) { e.revision() = StateRevision(kLast); }},
  };
  for (const Change& change : ends) {
    FacilityState state = full_state();
    Editor editor(state);
    editor.transition_log().clear();
    change.apply(editor);
    const Bytes before = state.encode(Limits::defaults());
    const Status refused = apply_transition(
        state, interlock_record(interlock_of("new", "text"), Limits()), Limits::defaults());
    PCP_CHECK_MSG(!refused.ok(), change.name);
    PCP_CHECK_EQ(refused.code(), ErrorCode::arithmetic_overflow);
    PCP_CHECK(state.encode(Limits::defaults()) == before);
  }

  // The last identity of an allocator is never handed out, because no successor exists.
  FacilityState state = full_state();
  Editor editor(state);
  editor.next_permission_id() = PermissionId(kLast);
  const Bytes before = state.encode(Limits::defaults());
  CanonicalWriter writer;
  PCP_CHECK(encode_permission(writer, permission_of(kLast), Limits::defaults()).ok());
  TransitionRecord record;
  record.kind = TransitionKind::permission_granted;
  record.payload = writer.take();
  const Status refused = apply_transition(state, record, Limits::defaults());
  PCP_CHECK(!refused.ok());
  PCP_CHECK_EQ(refused.code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK(state.encode(Limits::defaults()) == before);
}

PCP_TEST(whatever_transitions_produce_is_read_back_with_the_same_limits) {
#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
  const int rounds = 4;
#else
  const int rounds = 24;
#endif
  Limits limits;
  limits.max_text_field_bytes = 40;
  limits.max_evidence_bindings = 3;
  limits.max_interlocks = 3;
  limits.max_obligations = 3;
  limits.max_permissions = 3;
  limits.max_policy_rules = 3;
  limits.max_attempts = 3;
  limits.max_replay_records = 4;
  limits.max_transition_log_entries = 5;
  for (int round = 0; round < rounds; ++round) {
    SeededRandom random(1000 + static_cast<std::uint64_t>(round));
    const FacilityState vacant =
        FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
    FacilityState state = vacant;
    const TransitionRecord first = bootstrap_record(vacant, EvidenceBinding(), limits);
    PCP_CHECK(apply_transition(state, first, limits).ok());
    int accepted = 0;
    for (int step = 0; step < 120; ++step) {
      CanonicalWriter writer;
      TransitionRecord record;
      record.key = random.below(3) == 0
                       ? IdempotencyKey()
                       : key_of("step-" + std::to_string(step));
      const std::string name = "n" + std::to_string(random.below(5));
      const std::string text(random.below(41), 't');
      Status encoded = Status::success();
      switch (random.below(8)) {
        case 0:
          record.kind = TransitionKind::interlock_recorded;
          encoded = encode_interlock(writer, interlock_of(name, text), limits);
          break;
        case 1: {
          record.kind = TransitionKind::obligation_recorded;
          ProtectedObligation obligation = obligation_of(name);
          obligation.description = text;
          encoded = encode_obligation(writer, obligation, limits);
          break;
        }
        case 2: {
          record.kind = TransitionKind::policy_rebound;
          std::vector<PolicyRule> rules;
          for (std::uint64_t index = random.below(4); index > 0; --index) {
            rules.push_back(rule_of("r" + std::to_string(index),
                                    static_cast<std::uint32_t>(random.below(3))));
          }
          encoded = PowerPolicy::create(PolicyRevision(state.policy_revision().value() + 1),
                                        std::move(rules), limits)
                        .value()
                        .encode(writer, limits);
          break;
        }
        case 3: {
          record.kind = TransitionKind::evidence_rebound;
          std::vector<EvidenceRef> refs;
          for (std::uint64_t index = random.below(4); index > 0; --index) {
            refs.push_back(reference_of("s" + std::to_string(index), random.next()));
          }
          encoded = EvidenceBinding::create(std::move(refs), limits).value().encode(writer, limits);
          break;
        }
        case 4: {
          record.kind = TransitionKind::permission_granted;
          PermissionGrant grant = permission_of(state.next_permission_id().value());
          grant.evidence = state.evidence();
          grant.expiry_revision = StateRevision(kLast);
          encoded = encode_permission(writer, grant, limits);
          break;
        }
        case 5: {
          record.kind = TransitionKind::attempt_authorized;
          AttemptAuthorizedPayload payload;
          payload.attempt = attempt_of(state.next_attempt_id().value(), 0);
          payload.attempt.key = record.key;
          encoded = encode_attempt_authorized_payload(writer, payload, limits);
          break;
        }
        case 6:
          record.kind = TransitionKind::interlock_removed;
          encoded = encode_identity_payload(writer, name, InterlockId::kMaxLength);
          break;
        default: {
          record.kind = TransitionKind::attempt_issued;
          AttemptTransitionPayload payload;
          payload.attempt =
              state.attempts().empty() ? AttemptId(1) : state.attempts().back().id;
          payload.detail = text;
          encoded = encode_attempt_transition_payload(writer, payload, limits);
          break;
        }
      }
      PCP_CHECK_MSG(encoded.ok(), encoded.describe());
      record.payload = writer.take();
      const Bytes before = state.encode(limits);
      if (!apply_transition(state, record, limits).ok()) {
        PCP_CHECK(state.encode(limits) == before);
        continue;
      }
      ++accepted;
      const Bytes payload = state.encode(limits);
      PCP_CHECK(!payload.empty());
      PCP_CHECK(state.transition_log().back().previous_state_digest ==
                sha256_domain(kStateDigestDomain, before.data(), before.size()));
      auto decoded = FacilityState::decode(payload, limits);
      PCP_CHECK_MSG(decoded.has_value(), decoded.error().describe());
      PCP_CHECK(decoded.value().encode(limits) == payload);
    }
    PCP_CHECK(accepted > 40);
  }
}

PCP_TEST_MAIN("test_contract_state")
