// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// What a digest names: SHA-256 itself, and the digests of a state, a policy and an evidence
// binding, whatever limits the values were made under.

#include <cstdint>
#include <string>
#include <vector>

#include "contract/scratch.hpp"
#include "contract/state_samples.hpp"
#include "fixture.hpp"
#include "power_control_plane/engine.hpp"
#include "power_control_plane/store.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

// More text and more references than the defaults allow, as README lets an operator choose.
Limits raised_limits() {
  Limits limits;
  limits.max_text_field_bytes = 2048;
  limits.max_evidence_bindings = 100;
  limits.max_policy_rules = 400;
  return limits;
}

// Seventy references: more than the default bound of a binding.
EvidenceBinding large_binding(std::uint64_t generation) {
  std::vector<EvidenceRef> refs;
  for (int index = 0; index < 70; ++index) {
    refs.push_back(reference_of("s" + std::to_string(index), generation));
  }
  return EvidenceBinding::create(std::move(refs), raised_limits()).value();
}

Digest digest_of_nothing() { return sha256_domain(kStateDigestDomain, nullptr, 0); }

}  // namespace

PCP_TEST(sha256_is_right_at_every_block_boundary) {
  PCP_CHECK_EQ(sha256(std::string(55, 'a')).to_hex(), std::string("9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
  PCP_CHECK_EQ(sha256(std::string(56, 'a')).to_hex(), std::string("b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
  PCP_CHECK_EQ(sha256(std::string(63, 'a')).to_hex(), std::string("7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"));
  PCP_CHECK_EQ(sha256(std::string(64, 'a')).to_hex(), std::string("ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));
  PCP_CHECK_EQ(sha256(std::string(119, 'a')).to_hex(), std::string("31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"));
  PCP_CHECK_EQ(sha256(std::string(120, 'a')).to_hex(), std::string("2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"));
  for (std::size_t size = 0; size <= 130; ++size) {
    const std::string text(size, 'q');
    const Digest whole = sha256(text);
    for (std::size_t cut = 0; cut <= size; ++cut) {
      Sha256 hasher;
      hasher.update(std::string_view(text).substr(0, cut));
      hasher.update(std::string_view(text).substr(cut));
      PCP_CHECK(hasher.finalize() == whole);
    }
  }
}

PCP_TEST(digests_of_released_states_policies_and_bindings_stay_the_same) {
  const FacilityState state = full_state();
  PCP_CHECK_EQ(state.canonical_digest().to_hex(), std::string("5fafab9073662aedd0ec4985c97f039507b4996b91a349f977ce0250d3130878"));
  PCP_CHECK_EQ(state.policy().digest().to_hex(), std::string("5239a34c73dd45e952c53117a228854681e2b715cc149856401425a4bf44b3ce"));
  PCP_CHECK_EQ(state.evidence().digest().to_hex(), std::string("05174f2db067471c6a8e57d449d1fe26aef425a60861d9bde23c0d93f8015d85"));
  PCP_CHECK_EQ(EvidenceBinding().digest().to_hex(), std::string("6151cecf7d8003e5dd3ae4e51e00fc8dfaf9a4692d391f25d256c0d2d4e15b21"));
  PCP_CHECK_EQ(key_of("operation").to_hex(), std::string("8a09023a4502725a48d4c607ebd5533b41661186b351f3e9399a4b8a7633db84"));
}

PCP_TEST(states_above_the_default_bounds_have_digests_of_their_own) {
  const Limits limits = raised_limits();
  const FacilityState vacant =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  FacilityState base = vacant;
  PCP_CHECK(apply_transition(base, bootstrap_record(vacant, EvidenceBinding(), limits), limits)
                .ok());
  FacilityState first = base;
  FacilityState second = base;
  PCP_CHECK(apply_transition(
                first, interlock_record(interlock_of("i", std::string(600, 'x')), limits), limits)
                .ok());
  PCP_CHECK(apply_transition(
                second, interlock_record(interlock_of("i", std::string(600, 'y')), limits), limits)
                .ok());
  PCP_CHECK(!(first.canonical_digest() == second.canonical_digest()));
  for (const FacilityState* state : {&first, &second}) {
    const Bytes payload = state->encode(limits);
    PCP_CHECK(!payload.empty());
    PCP_CHECK(state->canonical_digest() ==
              sha256_domain(kStateDigestDomain, payload.data(), payload.size()));
    PCP_CHECK(!(state->canonical_digest() == digest_of_nothing()));
  }
}

PCP_TEST(the_log_names_the_state_before_a_transition_above_the_default_bounds) {
  const Limits limits = raised_limits();
  const FacilityState vacant =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  FacilityState state = vacant;
  PCP_CHECK(apply_transition(state, bootstrap_record(vacant, EvidenceBinding(), limits), limits)
                .ok());
  for (int step = 0; step < 3; ++step) {
    const Bytes before = state.encode(limits);
    const std::string text(static_cast<std::size_t>(600 + step), 'x');
    PCP_CHECK(
        apply_transition(state, interlock_record(interlock_of("i", text), limits), limits).ok());
    PCP_CHECK(state.transition_log().back().previous_state_digest ==
              sha256_domain(kStateDigestDomain, before.data(), before.size()));
  }
}

PCP_TEST(evidence_bindings_above_the_default_bound_have_digests_of_their_own) {
  const EvidenceBinding older = large_binding(1);
  const EvidenceBinding newer = large_binding(2);
  PCP_CHECK(!older.digest().is_zero());
  PCP_CHECK(!newer.digest().is_zero());
  PCP_CHECK(!(older.digest() == newer.digest()));
  PCP_CHECK(large_binding(1).digest() == older.digest());
}

PCP_TEST(policies_above_the_default_bounds_have_digests_of_their_own) {
  std::vector<PolicyRule> many;
  for (std::uint32_t index = 0; index < 300; ++index) {
    many.push_back(rule_of("rule-" + std::to_string(index), index));
  }
  auto first = PowerPolicy::create(PolicyRevision(1), many, raised_limits());
  many.back().effect = PolicyEffect::deny;
  auto second = PowerPolicy::create(PolicyRevision(1), many, raised_limits());
  PCP_CHECK(first.has_value() && second.has_value());
  PCP_CHECK(!first.value().digest().is_zero());
  PCP_CHECK(!(first.value().digest() == second.value().digest()));

  PolicyRule wordy = rule_of("wordy", 1);
  wordy.explanation.assign(700, 'x');
  auto third = PowerPolicy::create(PolicyRevision(1), {wordy}, raised_limits());
  PCP_CHECK(third.has_value());
  PCP_CHECK(!third.value().digest().is_zero());
}

PCP_TEST(authority_of_another_large_evidence_binding_is_refused) {
  EngineOptions options;
  options.limits = raised_limits();
  auto fixture = Fixture::create("contract-digest-binding", options);
  PCP_CHECK_MSG(fixture.has_value(), fixture.error().describe());
  Fixture& facility = fixture.value();
  const EvidenceBinding older = large_binding(1);
  const EvidenceBinding newer = large_binding(2);

  auto bound = facility.plane().revalidate(facility.lease(), older,
                                           facility.request("digest/older").value());
  PCP_CHECK(bound.has_value());
  PCP_CHECK_EQ(bound.value().outcome, DecisionOutcome::accepted);
  auto granted = facility.grant({ActionKind::open_breaker}, {"bus-a"}, 4);
  PCP_CHECK(granted.has_value());
  PCP_CHECK_EQ(granted.value().outcome, DecisionOutcome::accepted);
  auto intent = facility.intent("open", ActionKind::open_breaker, "bus-a");
  PCP_CHECK(intent.has_value());
  auto usable = facility.plane().evaluate_action(intent.value());
  PCP_CHECK(usable.has_value());
  PCP_CHECK_EQ(usable.value().outcome, DecisionOutcome::accepted);

  auto rebound = facility.plane().revalidate(facility.lease(), newer,
                                             facility.request("digest/newer").value());
  PCP_CHECK(rebound.has_value());
  PCP_CHECK_EQ(rebound.value().outcome, DecisionOutcome::accepted);

  // The permission was granted against the older binding.
  intent = facility.intent("open", ActionKind::open_breaker, "bus-a");
  PCP_CHECK(intent.has_value());
  auto drifted = facility.plane().evaluate_action(intent.value());
  PCP_CHECK(drifted.has_value());
  PCP_CHECK_EQ(drifted.value().outcome, DecisionOutcome::unauthorized);

  // An intent planned against the older binding is stale evidence.
  intent.value().planned.evidence_digest = older.digest();
  auto stale = facility.plane().evaluate_action(intent.value());
  PCP_CHECK(stale.has_value());
  PCP_CHECK_EQ(stale.value().outcome, DecisionOutcome::stale_evidence);
  facility.close();
}

PCP_TEST(a_state_that_is_not_the_result_of_its_transition_is_never_published) {
  Scratch scratch;
  StoreOptions options;
  options.limits = raised_limits();
  auto opened = DurableStore::open(scratch.file("store"), StoreOpenMode::read_write, options);
  PCP_CHECK_MSG(opened.has_value(), opened.error().describe());
  DurableStore& store = opened.value();
  auto lease = store.acquire_writer();
  PCP_CHECK(lease.has_value());

  const FacilityState vacant =
      FacilityState::vacant(id_of<FacilityId>("dc1"), store.incarnation());
  const TransitionRecord bootstrap =
      bootstrap_record(vacant, EvidenceBinding(), options.limits);
  FacilityState state = vacant;
  PCP_CHECK(apply_transition(state, bootstrap, options.limits).ok());
  PCP_CHECK(store.commit(lease.value(), state, bootstrap).has_value());

  const TransitionRecord named =
      interlock_record(interlock_of("i", std::string(600, 'x')), options.limits);
  const TransitionRecord other =
      interlock_record(interlock_of("i", std::string(600, 'y')), options.limits);
  FacilityState forged = state;
  PCP_CHECK(apply_transition(forged, other, options.limits).ok());
  auto refused = store.commit(lease.value(), forged, named);
  PCP_CHECK(!refused.has_value());
  PCP_CHECK_EQ(store.head().revision.value(), std::uint64_t{1});

  // The state the transition does give is published, read back and replayed.
  FacilityState honest = state;
  PCP_CHECK(apply_transition(honest, named, options.limits).ok());
  auto accepted = store.commit(lease.value(), honest, named);
  PCP_CHECK_MSG(accepted.has_value(), accepted.error().describe());
  PCP_CHECK(accepted.value().payload_digest == honest.canonical_digest());
  auto loaded = store.load_state();
  PCP_CHECK(loaded.has_value());
  PCP_CHECK(loaded.value().encode(options.limits) == honest.encode(options.limits));
  auto replay = store.verify_deterministic_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
  store.close();
}

PCP_TEST_MAIN("test_contract_digest")
