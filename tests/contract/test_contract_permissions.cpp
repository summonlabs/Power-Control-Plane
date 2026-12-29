// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// Control permissions: how they are issued, spent, superseded and retired, and what makes
// room for new ones.

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "contract/transition_kit.hpp"
#include "fixture.hpp"
#include "src/detail/state_editor.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_kit;
using namespace pcp_test;

namespace {

// A transition from degraded to normal that spends the given permission. Libraries
// without the field answer "true" to everything that is asked here.
template <class Payload>
bool restores_with(Model& model, PermissionId permission, bool expected) {
  Payload payload;
  if constexpr (requires { payload.permission = permission; }) {
    payload.from = model.state.mode();
    payload.to = OperatingMode::normal;
    payload.authority = named<AuthorityReference>("operator");
    payload.permission = permission;
    return model
               .encode_and_apply(TransitionKind::mode_transition,
                                 [&](CanonicalWriter& writer) {
                                   return encode_mode_transition_payload(writer, payload,
                                                                         model.limits);
                                 })
               .ok() == expected;
  } else {
    return true;
  }
}

template <class Payload>
constexpr bool kSpendsPermission = requires(Payload payload) { payload.permission; };

}  // namespace

PCP_TEST(a_permission_is_granted_active_and_unused) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.grant(model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 3)).ok());

  for (const PermissionState state : {PermissionState::revoked, PermissionState::superseded,
                                      PermissionState::exhausted}) {
    PermissionGrant grant = model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 3);
    grant.state = state;
    PCP_CHECK_MSG(!model.grant(grant).ok(), std::string(to_string(state)));
  }
  for (const std::uint32_t uses : {1u, 3u, 7u}) {
    PermissionGrant grant = model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 3);
    grant.uses = uses;
    PCP_CHECK_MSG(!model.grant(grant).ok(), "uses " + std::to_string(uses));
  }
  // The usable grant was not superseded by one that nobody could use.
  PCP_CHECK_EQ(model.state.permissions().size(), std::size_t{1});
  PCP_CHECK_EQ(model.state.permissions().front().state, PermissionState::active);
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(a_mode_transition_spends_one_use_of_its_permission) {
  auto fixture = Fixture::create("permissions-mode");
  PCP_CHECK(fixture.has_value());
  auto granted = fixture.value().grant({ActionKind::restore_normal}, {}, 1);
  PCP_CHECK(granted.has_value());
  PCP_CHECK_EQ(granted.value().outcome, DecisionOutcome::accepted);

  PCP_CHECK_EQ(fixture.value().transition_to(OperatingMode::degraded).value().outcome,
               DecisionOutcome::accepted);
  // A deterioration record asks for no permission and spends none.
  PCP_CHECK_EQ(fixture.value().snapshot().value().permissions().front().uses, 0u);
  PCP_CHECK_EQ(fixture.value().transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(fixture.value().snapshot().value().permissions().front().uses, 1u);
  PCP_CHECK_EQ(fixture.value().snapshot().value().permissions().front().state,
               PermissionState::exhausted);

  PCP_CHECK_EQ(fixture.value().transition_to(OperatingMode::degraded).value().outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(fixture.value().transition_to(OperatingMode::normal).value().outcome,
               DecisionOutcome::unauthorized);
  auto replay = fixture.value().plane().verify_replay();
  PCP_CHECK(replay.has_value());
  PCP_CHECK_MSG(replay.value().ok, replay.value().detail);
}

PCP_TEST(a_mode_transition_spends_only_a_permission_that_authorizes_it) {
  Model model;
  PCP_CHECK(model.bootstrap(OperatingMode::degraded).ok());
  const auto granted = [&model](PermissionGrant grant) {
    const PermissionId id = grant.id;
    return model.grant(grant).ok() ? id : PermissionId{};
  };
  const PermissionId other_kind =
      granted(model.grant_of({ActionKind::open_breaker}, {}, 2));
  const PermissionId other_target =
      granted(model.grant_of({ActionKind::restore_normal}, {"bus-a"}, 2));
  PermissionGrant foreign_evidence = model.grant_of({ActionKind::restore_normal}, {"facility"}, 2);
  foreign_evidence.evidence = evidence_of(99);
  const PermissionId elsewhere = granted(foreign_evidence);
  PCP_CHECK(!elsewhere.is_zero());
  for (const PermissionId id : {other_kind, other_target, elsewhere, PermissionId(77)}) {
    PCP_CHECK_MSG(restores_with<ModeTransitionPayload>(model, id, false),
                  "permission " + std::to_string(id.value()));
  }
  // Usable, but this library has to spend it in the same publication.
  const PermissionId usable =
      granted(model.grant_of({ActionKind::restore_normal}, {"facility"}, 2));
  PCP_CHECK(restores_with<ModeTransitionPayload>(model, usable, true));
  if constexpr (kSpendsPermission<ModeTransitionPayload>) {
    PCP_CHECK_EQ(model.state.mode(), OperatingMode::normal);
    PCP_CHECK_EQ(model.state.find_permission(usable)->uses, 1u);
    PCP_CHECK_EQ(model.state.find_permission(other_target)->uses, 0u);
  }
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(permissions_of_an_earlier_policy_make_room_for_new_ones) {
  Model model;
  model.limits.max_permissions = 3;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.rebind(policy_of(1)).ok());
  for (int index = 0; index < 3; ++index) {
    PCP_CHECK(model.grant(model.grant_of({ActionKind::open_breaker},
                                         {"bus-" + std::to_string(index)}, 5))
                  .ok());
  }
  // Three usable grants fill the table.
  PCP_CHECK(!model.grant(model.grant_of({ActionKind::open_breaker}, {"bus-3"}, 5)).ok());
  // No policy revision ever comes back, so none of them can be used again.
  PCP_CHECK(model.rebind(policy_of(2)).ok());
  for (int index = 3; index < 6; ++index) {
    const Status granted = model.grant(
        model.grant_of({ActionKind::open_breaker}, {"bus-" + std::to_string(index)}, 5));
    PCP_CHECK_MSG(granted.ok(), granted.describe());
  }
  PCP_CHECK_EQ(model.state.permissions().size(), std::size_t{3});
  PCP_CHECK_EQ(model.state.permissions().front().id.value(), std::uint64_t{4});
  PCP_CHECK(!model.grant(model.grant_of({ActionKind::open_breaker}, {"bus-6"}, 5)).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(a_grant_supersedes_exactly_the_active_grants_it_overlaps) {
  SeededRandom random(4711);
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  for (int round = 0; round < 120; ++round) {
    std::vector<ActionKind> kinds;
    std::vector<std::string> targets;
    for (int kind = 1; kind <= 4; ++kind) {
      if (random.below(3) == 0) {
        kinds.push_back(static_cast<ActionKind>(kind));
      }
    }
    for (int target = 0; target < 3; ++target) {
      if (random.below(3) == 0) {
        targets.push_back("bus-" + std::to_string(target));
      }
    }
    const std::vector<PermissionGrant> before = model.state.permissions();
    const PermissionGrant grant = model.grant_of(kinds, targets, 2);
    const bool accepted = model.grant(grant).ok();
    PCP_CHECK_EQ(accepted, !kinds.empty());
    if (!accepted) {
      continue;
    }
    for (const PermissionGrant& old : before) {
      bool overlaps = false;
      for (int kind = 1; kind <= 4; ++kind) {
        for (int target = 0; target < 4; ++target) {
          // bus-3 stands for every target nobody names.
          const auto bus = named<ActionTargetId>("bus-" + std::to_string(target));
          const auto action = static_cast<ActionKind>(kind);
          overlaps = overlaps || (permission_covers(old, action, bus) &&
                                  permission_covers(grant, action, bus));
        }
      }
      const PermissionGrant* now = model.state.find_permission(old.id);
      PCP_CHECK(now != nullptr);
      const PermissionState expected =
          old.state == PermissionState::active && overlaps ? PermissionState::superseded
                                                           : old.state;
      PCP_CHECK_EQ(now->state, expected);
    }
  }
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(a_permission_is_spent_to_its_last_use_and_retired_once) {
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  PCP_CHECK(model.grant(model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 2)).ok());
  const PermissionId id(1);
  PCP_CHECK(model.authorize("use-1", id).ok());
  PCP_CHECK_EQ(model.state.find_permission(id)->state, PermissionState::active);
  PCP_CHECK(model.authorize("use-2", id).ok());
  PCP_CHECK_EQ(model.state.find_permission(id)->state, PermissionState::exhausted);
  PCP_CHECK(!model.authorize("use-3", id).ok());
  PCP_CHECK_EQ(model.state.find_permission(id)->uses, 2u);
  PCP_CHECK_EQ(model.state.attempts().size(), std::size_t{2});
  PCP_CHECK(!model.retire(id, PermissionState::revoked).ok());

  PCP_CHECK(model.grant(model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 2)).ok());
  PCP_CHECK(!model.retire(PermissionId(2), PermissionState::active).ok());
  PCP_CHECK(model.retire(PermissionId(2), PermissionState::revoked).ok());
  PCP_CHECK(!model.retire(PermissionId(2), PermissionState::superseded).ok());
  PCP_CHECK(!model.authorize("use-4", PermissionId(2)).ok());
  PCP_CHECK_EQ(model.state.find_permission(PermissionId(2))->state, PermissionState::revoked);
  // A retired identity never comes back.
  PermissionGrant again = model.grant_of({ActionKind::open_breaker}, {"bus-a"}, 2);
  again.id = PermissionId(2);
  PCP_CHECK(!model.grant(again).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST(counters_at_their_end_refuse_and_change_nothing) {
  const std::uint64_t last = std::numeric_limits<std::uint64_t>::max();
  Model model;
  PCP_CHECK(model.bootstrap().ok());
  power_control_plane::detail::StateEditor(model.state).next_permission_id() = PermissionId(last);
  power_control_plane::detail::StateEditor(model.state).next_attempt_id() = AttemptId(last);
  PCP_CHECK(!model.grant(model.grant_of({ActionKind::open_breaker}, {}, 1)).ok());
  PCP_CHECK(!model.authorize("last").ok());
  PCP_CHECK(model.state.permissions().empty());
  PCP_CHECK(model.state.attempts().empty());

  Model generation;
  PCP_CHECK(generation.bootstrap().ok());
  power_control_plane::detail::StateEditor(generation.state).generation() = ControlGeneration(last);
  PCP_CHECK(!generation.move(OperatingMode::degraded).ok());
  PCP_CHECK_EQ(generation.state.mode(), OperatingMode::normal);
  PCP_CHECK(generation.record(commitment_of("still-possible", 1)).ok());
  PCP_CHECK_MSG(model.violation.empty(), model.violation);
}

PCP_TEST_MAIN("test_contract_permissions")
