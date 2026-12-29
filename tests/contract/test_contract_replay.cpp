// A key belongs to one operation: its retry gets the recorded result, and any other
// request under the key is refused instead of being answered with somebody else's result.

#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

using Decision = Result<AuthorizationDecision>;

bool same_result(const AuthorizationDecision& first, const AuthorizationDecision& again) {
  return again.outcome == DecisionOutcome::replayed &&
         again.authoritative_generation == first.authoritative_generation &&
         again.authoritative_revision == first.authoritative_revision &&
         again.attempt == first.attempt && again.idempotency_key == first.idempotency_key;
}

bool refused_as_other(const Decision& decision) {
  return decision.has_value() && decision.value().outcome == DecisionOutcome::conflict &&
         !decision.value().attempt.has_value() && !decision.value().steps.empty() &&
         decision.value().steps.front().code == ExplanationCode::attempt_conflict;
}

Interlock interlock_named(const Fixture& fixture, std::string_view id, InterlockState state) {
  Interlock interlock;
  interlock.id = InterlockId::parse(id).value();
  interlock.source = EvidenceSourceId::parse("safety-system").value();
  interlock.severity = InterlockSeverity::advisory;
  interlock.state = state;
  interlock.explanation = "contract";
  interlock.declared_generation = fixture.snapshot().value().generation();
  return interlock;
}

ProtectedObligation obligation_named(std::string_view id) {
  ProtectedObligation obligation;
  obligation.id = ObligationId::parse(id).value();
  obligation.authority_source = EvidenceSourceId::parse("facility-capacity").value();
  obligation.authority_reference = AuthorityReference::parse("charter").value();
  obligation.scope_kinds.push_back(ActionKind::shed_load_group);
  obligation.continuity_required = false;
  obligation.description = "contract";
  return obligation;
}

CapacityCommitment commitment_named(std::string_view id, std::uint64_t kilowatts) {
  CapacityCommitment commitment;
  commitment.id = CapacityCommitmentId::parse(id).value();
  commitment.source = EvidenceSourceId::parse("power-capacity").value();
  commitment.authority_reference = AuthorityReference::parse("capacity-grant").value();
  commitment.committed_kw = kilowatts;
  commitment.evidence.source = commitment.source;
  commitment.evidence.kind = EvidenceKind::power_capacity;
  commitment.evidence.content_digest = sha256_domain("pcp/contract/v1", "commitment");
  return commitment;
}

PermissionGrant grant_for(const Fixture& fixture, std::vector<ActionKind> kinds,
                          std::uint32_t uses) {
  const FacilitySnapshot now = fixture.snapshot().value();
  PermissionGrant grant;
  grant.kinds = std::move(kinds);
  grant.granted_by = AuthorityReference::parse("test-supervisor").value();
  grant.max_uses = uses;
  grant.issued_generation = now.generation();
  grant.issued_revision = now.revision();
  grant.expiry_generation = ControlGeneration(now.generation().value() + 8);
  grant.expiry_revision = StateRevision(now.revision().value() + 200);
  grant.policy_revision = now.policy_revision();
  grant.evidence = now.evidence();
  return grant;
}

ModeTransitionRequest mode_request(const Fixture& fixture, OperatingMode target,
                                   const IdempotencyKey& key) {
  ModeTransitionRequest request;
  request.planned = fixture.request("unused").value().planned;
  request.key = key;
  request.target = target;
  request.authority = AuthorityReference::parse("test-supervisor").value();
  return request;
}

MutationRequest under(const Fixture& fixture, const IdempotencyKey& key) {
  MutationRequest request = fixture.request("unused").value();
  request.key = key;
  return request;
}

IdempotencyKey key_of(std::string_view seed) { return IdempotencyKey::derive(seed).value(); }

}  // namespace

PCP_TEST(a_replay_returns_the_recorded_generation_revision_and_attempt) {
  auto fixture = Fixture::create("contract-replay-recorded");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 8).value().outcome,
               DecisionOutcome::accepted);
  const ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  const MutationRequest request = use.request("replay/open-a").value();
  const auto first = use.plane().authorize_action(use.lease(), intent, request);
  PCP_CHECK_EQ(first.value().outcome, DecisionOutcome::accepted);
  const ModeTransitionRequest degrade =
      mode_request(use, OperatingMode::degraded, key_of("replay/degrade"));
  const auto mode = use.plane().request_mode_transition(use.lease(), degrade);
  PCP_CHECK_EQ(mode.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.plane()
                   .bind_evidence(use.lease(), fixture_evidence(9, 9).value(),
                                  use.request("replay/other-evidence").value())
                   .value()
                   .outcome,
               DecisionOutcome::accepted);

  const Digest before = use.snapshot().value().digest();
  const auto again = use.plane().authorize_action(use.lease(), intent, request);
  PCP_CHECK(same_result(first.value(), again.value()));
  PCP_CHECK(again.value().evidence_digest == first.value().evidence_digest);
  PCP_CHECK(again.value().policy_revision == first.value().policy_revision);
  PCP_CHECK(same_result(mode.value(),
                        use.plane().request_mode_transition(use.lease(), degrade).value()));
  PCP_CHECK(use.snapshot().value().digest() == before);
}

PCP_TEST(a_bootstrap_answers_its_retry) {
  const std::string root = scratch_directory("contract-replay-bootstrap");
  auto plane = ControlPlane::open(root, StoreOpenMode::read_write, EngineOptions{});
  PCP_CHECK(plane.has_value());
  auto lease = plane.value().acquire_writer();
  PCP_CHECK(lease.has_value());
  const FacilityId facility = FacilityId::parse("dc-contract").value();
  const EvidenceBinding evidence = fixture_evidence().value();
  const auto first = plane.value().bootstrap(lease.value(), facility, OperatingMode::normal,
                                             evidence, key_of("replay/bootstrap"));
  PCP_CHECK_EQ(first.value().outcome, DecisionOutcome::accepted);
  const auto again = plane.value().bootstrap(lease.value(), facility, OperatingMode::normal,
                                             evidence, key_of("replay/bootstrap"));
  PCP_CHECK(again.has_value());
  PCP_CHECK(same_result(first.value(), again.value()));
  PCP_CHECK(refused_as_other(plane.value().bootstrap(lease.value(),
                                                     FacilityId::parse("dc-other").value(),
                                                     OperatingMode::normal, evidence,
                                                     key_of("replay/bootstrap"))));
  PCP_CHECK_EQ(plane.value()
                   .bootstrap(lease.value(), facility, OperatingMode::normal, evidence,
                              key_of("replay/bootstrap-2"))
                   .value()
                   .outcome,
               DecisionOutcome::conflict);
  PCP_CHECK_EQ(plane.value().snapshot().value().revision().value(), std::uint64_t{1});
}

PCP_TEST(every_step_of_an_attempt_answers_its_retry_with_the_attempt) {
  auto fixture = Fixture::create("contract-replay-steps");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 8).value().outcome,
               DecisionOutcome::accepted);
  const auto authorized = use.authorize(
      use.intent("open-a", ActionKind::open_breaker, "bus-a").value(), "replay/steps");
  const auto other = use.authorize(
      use.intent("open-b", ActionKind::open_breaker, "bus-b").value(), "replay/steps-other");
  PCP_CHECK_EQ(authorized.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(other.value().outcome, DecisionOutcome::accepted);
  const AttemptId attempt = authorized.value().attempt.value();
  const Digest command = sha256_domain("pcp/contract/v1", "command");
  Acknowledgement acknowledgement;
  acknowledgement.adapter = AdapterId::parse("adapter-a").value();
  acknowledgement.command_digest = command;
  ObservedEffect effect;
  effect.adapter = acknowledgement.adapter;
  effect.observation_digest = sha256_domain("pcp/contract/v1", "observation");
  VerificationReport report;
  report.verifier = AdapterId::parse("verifier-b").value();
  report.matches_intent = true;
  report.evidence_digest = sha256_domain("pcp/contract/v1", "verification");

  using Step = std::function<Decision(const MutationRequest&)>;
  const std::vector<Step> steps = {
      [&](const MutationRequest& request) {
        return use.plane().record_issued(use.lease(), attempt, command, "issued", request);
      },
      [&](const MutationRequest& request) {
        return use.plane().record_acknowledgement(use.lease(), attempt, acknowledgement, request);
      },
      [&](const MutationRequest& request) {
        return use.plane().record_observed_effect(use.lease(), attempt, effect, request);
      },
      [&](const MutationRequest& request) {
        return use.plane().record_verification(use.lease(), attempt, report, request);
      }};
  for (std::size_t index = 0; index < steps.size(); ++index) {
    const MutationRequest request = use.request("replay/step/" + std::to_string(index)).value();
    const auto first = steps[index](request);
    PCP_CHECK_EQ(first.value().outcome, DecisionOutcome::accepted);
    PCP_CHECK(first.value().attempt == attempt);
    const auto again = steps[index](request);
    PCP_CHECK_MSG(same_result(first.value(), again.value()), "step " + std::to_string(index));
  }
  // The same step of another attempt, and another verdict, are other operations.
  PCP_CHECK(refused_as_other(use.plane().record_issued(
      use.lease(), other.value().attempt.value(), command, "issued",
      under(use, key_of("replay/step/0")))));
  report.matches_intent = false;
  PCP_CHECK(refused_as_other(use.plane().record_verification(
      use.lease(), attempt, report, under(use, key_of("replay/step/3")))));
}

PCP_TEST(a_key_of_another_verb_answers_nothing) {
  auto fixture = Fixture::create("contract-replay-other-verb");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 8).value().outcome,
               DecisionOutcome::accepted);
  const IdempotencyKey key = key_of("replay/one-key");
  PCP_CHECK_EQ(use.plane()
                   .record_interlock(use.lease(),
                                     interlock_named(use, "door", InterlockState::engaged),
                                     under(use, key))
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  const Digest before = use.snapshot().value().digest();
  PCP_CHECK(refused_as_other(use.plane().authorize_action(
      use.lease(), use.intent("open-a", ActionKind::open_breaker, "bus-a").value(),
      under(use, key))));
  PCP_CHECK(refused_as_other(use.plane().remove_interlock(
      use.lease(), InterlockId::parse("door").value(), under(use, key))));
  PCP_CHECK(refused_as_other(use.plane().request_mode_transition(
      use.lease(), mode_request(use, OperatingMode::degraded, key))));
  // An adapter is never reached under somebody else's key.
  SimulationAdapter adapter(AdapterId::parse("adapter-a").value(),
                            SimulationBehaviour::full_success);
  ActuationOutcome outcome;
  PCP_CHECK(refused_as_other(use.plane().actuate(
      use.lease(), use.intent("open-a", ActionKind::open_breaker, "bus-a").value(),
      under(use, key), adapter, outcome)));
  PCP_CHECK_EQ(adapter.issues(), std::size_t{0});
  PCP_CHECK(use.snapshot().value().digest() == before);
}

PCP_TEST(a_key_answers_only_the_request_it_was_committed_for) {
  auto fixture = Fixture::create("contract-replay-other-content");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  // Every pair: the request that is committed, and another one of the same verb.
  struct Pair {
    std::string name;
    std::function<Decision(const MutationRequest&)> committed;
    std::function<Decision(const MutationRequest&)> other;
  };
  const auto interlock = [&](InterlockState state) {
    return [&use, state](const MutationRequest& request) {
      return use.plane().record_interlock(use.lease(), interlock_named(use, "door", state),
                                          request);
    };
  };
  const auto policy = [&](bool permissive) {
    return [&use, permissive](const MutationRequest& request) {
      const PolicyRevision next(use.snapshot().value().policy_revision().value() + 1);
      return use.plane().rebind_policy(use.lease(),
                                       (permissive ? permissive_policy(next, use.limits())
                                                   : fixture_policy(next, use.limits()))
                                           .value(),
                                       request);
    };
  };
  const auto grant = [&](std::uint32_t uses) {
    return [&use, uses](const MutationRequest& request) {
      return use.plane().grant_permission(
          use.lease(), grant_for(use, {ActionKind::open_breaker}, uses), request);
    };
  };
  const auto authorize = [&](std::string target) {
    return [&use, target](const MutationRequest& request) {
      return use.plane().authorize_action(
          use.lease(), use.intent("open-x", ActionKind::open_breaker, target).value(), request);
    };
  };
  const auto evidence = [&](std::uint64_t generation) {
    return [&use, generation](const MutationRequest& request) {
      return use.plane().revalidate(use.lease(), fixture_evidence(generation).value(), request);
    };
  };
  const auto commitment = [&](std::uint64_t kilowatts) {
    return [&use, kilowatts](const MutationRequest& request) {
      return use.plane().record_commitment(use.lease(), commitment_named("feed", kilowatts),
                                           request);
    };
  };
  const auto obligation = [&](std::string id) {
    return [&use, id](const MutationRequest& request) {
      return use.plane().record_obligation(use.lease(), obligation_named(id), request);
    };
  };
  const auto retire = [&](PermissionState state) {
    return [&use, state](const MutationRequest& request) {
      return use.plane().retire_permission(use.lease(), PermissionId(1), state, request);
    };
  };
  const auto mode = [&](OperatingMode target) {
    return [&use, target](const MutationRequest& request) {
      return use.plane().request_mode_transition(use.lease(),
                                                 mode_request(use, target, request.key));
    };
  };
  const std::vector<Pair> pairs = {
      {"interlock", interlock(InterlockState::cleared), interlock(InterlockState::engaged)},
      {"policy", policy(false), policy(true)},
      {"grant", grant(4), grant(5)},
      {"authorize", authorize("bus-a"), authorize("bus-b")},
      {"commitment", commitment(100), commitment(200)},
      {"obligation", obligation("one"), obligation("two")},
      {"retire", retire(PermissionState::revoked), retire(PermissionState::superseded)},
      {"mode", mode(OperatingMode::degraded), mode(OperatingMode::failover)},
      {"evidence", evidence(6), evidence(7)}};
  std::vector<AuthorizationDecision> results;
  for (const Pair& pair : pairs) {
    const auto first = pair.committed(under(use, key_of("replay/pair/" + pair.name)));
    PCP_CHECK_MSG(first.has_value() && first.value().outcome == DecisionOutcome::accepted,
                  pair.name);
    results.push_back(first.value());
  }
  // Judged after everything moved on, and rebuilt from the state of now: declared
  // generations, issue and expiry marks and the policy revision differ, the requests do not.
  const Digest before = use.snapshot().value().digest();
  for (std::size_t index = 0; index < pairs.size(); ++index) {
    const MutationRequest request = under(use, key_of("replay/pair/" + pairs[index].name));
    PCP_CHECK_MSG(same_result(results[index], pairs[index].committed(request).value()),
                  pairs[index].name + " retried");
    PCP_CHECK_MSG(refused_as_other(pairs[index].other(request)), pairs[index].name + " other");
  }
  PCP_CHECK(use.snapshot().value().digest() == before);
}

PCP_TEST(an_action_is_told_apart_after_the_log_dropped_its_payload) {
  EngineOptions options;
  options.limits.max_transition_log_entries = 2;
  auto fixture = Fixture::create("contract-replay-short-log", options);
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 8).value().outcome,
               DecisionOutcome::accepted);
  const auto first = use.authorize(
      use.intent("open-a", ActionKind::open_breaker, "bus-a").value(), "replay/short-log");
  PCP_CHECK_EQ(first.value().outcome, DecisionOutcome::accepted);
  for (int index = 0; index < 3; ++index) {
    PCP_CHECK_EQ(use.revalidate().value().outcome, DecisionOutcome::accepted);
  }
  PCP_CHECK(same_result(
      first.value(),
      use.authorize(use.intent("open-a", ActionKind::open_breaker, "bus-a").value(),
                    "replay/short-log")
          .value()));
  PCP_CHECK(refused_as_other(
      use.authorize(use.intent("open-a", ActionKind::open_breaker, "bus-b").value(),
                    "replay/short-log")));
}

// Random requests under a small pool of keys against a plain list of what was committed.
PCP_TEST(random_requests_under_reused_keys_follow_a_plain_list) {
  auto fixture = Fixture::create("contract-replay-random");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 1000).value().outcome,
               DecisionOutcome::accepted);
  SeededRandom random(2310);
  std::map<std::uint64_t, std::pair<std::uint64_t, AuthorizationDecision>> committed;
#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
  const int rounds = 60;
#else
  const int rounds = 200;
#endif
  for (int round = 0; round < rounds; ++round) {
    const std::uint64_t slot = random.below(24);
    const std::uint64_t content = random.below(6);
    const IdempotencyKey key = key_of("replay/random/" + std::to_string(slot));
    const StateRevision before = use.snapshot().value().revision();
    const Decision decision =
        content < 3
            ? use.plane().authorize_action(
                  use.lease(),
                  use.intent("open", ActionKind::open_breaker, "bus-" + std::to_string(content))
                      .value(),
                  under(use, key))
            : use.plane().record_interlock(
                  use.lease(),
                  interlock_named(use, content == 3 ? "gate" : "door",
                                  content == 5 ? InterlockState::cleared
                                               : InterlockState::engaged),
                  under(use, key));
    PCP_CHECK(decision.has_value());
    const auto known = committed.find(slot);
    const std::string where = "round " + std::to_string(round);
    if (known == committed.end()) {
      PCP_CHECK_MSG(decision.value().outcome == DecisionOutcome::accepted, where);
      PCP_CHECK(decision.value().authoritative_revision.value() == before.value() + 1);
      committed.emplace(slot, std::make_pair(content, decision.value()));
    } else if (known->second.first == content) {
      PCP_CHECK_MSG(same_result(known->second.second, decision.value()), where);
    } else {
      PCP_CHECK_MSG(refused_as_other(decision), where);
    }
    if (known != committed.end()) {
      PCP_CHECK(use.snapshot().value().revision() == before);
    }
  }
}

PCP_TEST_MAIN("test_contract_replay")
