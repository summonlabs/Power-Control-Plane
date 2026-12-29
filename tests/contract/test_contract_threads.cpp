// Several threads on one control plane, and calls that arrive while a publication is in
// progress.

#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "fixture.hpp"
#include "test_harness.hpp"

namespace {

using namespace power_control_plane;
using namespace pcp_test;

Interlock advisory(const Fixture& fixture, std::string_view id) {
  Interlock interlock;
  interlock.id = InterlockId::parse(id).value();
  interlock.source = EvidenceSourceId::parse("safety-system").value();
  interlock.severity = InterlockSeverity::advisory;
  interlock.state = InterlockState::engaged;
  interlock.explanation = "contract";
  interlock.declared_generation = fixture.snapshot().value().generation();
  return interlock;
}

// Runs an action once, in the first stage of the next publication.
class DuringPublication final : public CommitObserver {
 public:
  void on_commit_stage(CommitStage stage, const CommitReport&) override {
    if (action && stage == CommitStage::staging_written) {
      const auto once = std::move(action);
      action = nullptr;
      once();
    }
  }
  std::function<void()> action;
};

// Two simulators, one that acts and one that verifies.
class Pair final : public ActuationAdapter {
 public:
  [[nodiscard]] AdapterId id() const override { return actor_.id(); }
  [[nodiscard]] Result<Acknowledgement> issue(const IssuedCommand& command) override {
    issued.fetch_add(1);
    return actor_.issue(command);
  }
  [[nodiscard]] Result<ObservedEffect> observe(const IssuedCommand& command) override {
    return actor_.observe(command);
  }
  [[nodiscard]] Result<VerificationReport> verify(const IssuedCommand& command,
                                                  const ObservedEffect& effect) override {
    return verifier_.verify(command, effect);
  }
  [[nodiscard]] bool synthetic() const noexcept override { return true; }
  std::atomic<int> issued{0};

 private:
  SimulationAdapter actor_{AdapterId::parse("adapter-a").value(),
                           SimulationBehaviour::full_success};
  SimulationAdapter verifier_{AdapterId::parse("verifier-b").value(),
                              SimulationBehaviour::full_success};
};

}  // namespace

PCP_TEST(a_verb_called_from_inside_a_publication_is_refused_and_reads_are_served) {
  DuringPublication observer;
  EngineOptions options;
  options.commit_observer = &observer;
  auto fixture = Fixture::create("contract-threads-reentrant", options);
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  const StateRevision before = use.snapshot().value().revision();
  const Interlock inner = advisory(use, "inner");
  const ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  const MutationRequest inner_request = use.request("threads/inner").value();
  std::vector<DecisionOutcome> outcomes;
  bool read = false;
  bool acquired = true;
  observer.action = [&]() {
    outcomes.push_back(
        use.plane().record_interlock(use.lease(), inner, inner_request).value().outcome);
    outcomes.push_back(
        use.plane().authorize_action(use.lease(), intent, inner_request).value().outcome);
    outcomes.push_back(
        use.plane().revalidate(use.lease(), use.evidence(), inner_request).value().outcome);
    acquired = use.plane().acquire_writer().has_value();
    read = use.plane().snapshot().value().revision() == before &&
           use.plane().evaluate_action(intent).has_value() &&
           use.plane().revalidation_status().evidence_fresh;
  };
  const auto outer = use.plane().record_interlock(use.lease(), advisory(use, "outer"),
                                                  use.request("threads/outer").value());
  PCP_CHECK_EQ(outer.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK_EQ(outcomes.size(), std::size_t{3});
  for (const DecisionOutcome outcome : outcomes) {
    PCP_CHECK_EQ(outcome, DecisionOutcome::conflict);
  }
  PCP_CHECK(!acquired);
  PCP_CHECK(read);
  // The refused calls left nothing behind and the plane goes on working.
  PCP_CHECK_EQ(use.plane()
                   .record_interlock(use.lease(), inner,
                                     use.request("threads/inner").value())
                   .value()
                   .outcome,
               DecisionOutcome::accepted);
  PCP_CHECK_EQ(use.snapshot().value().revision().value(), before.value() + 2);
}

PCP_TEST(status_describes_one_publication) {
  DuringPublication observer;
  EngineOptions options;
  options.commit_observer = &observer;
  auto fixture = Fixture::create("contract-threads-status", options);
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  ControlPlaneStatus status;
  std::thread reader;
  observer.action = [&]() {
    std::atomic<bool> started{false};
    reader = std::thread([&]() {
      started.store(true);
      status = use.plane().status().value();
    });
    while (!started.load()) {
      std::this_thread::yield();
    }
    // Time for the reader to get into the call before the publication completes. The
    // case holds without it as well, it only sees less then.
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
  };
  const auto bound = use.plane().revalidate(use.lease(), fixture_evidence(8, 1).value(),
                                            use.request("threads/status").value());
  reader.join();
  PCP_CHECK_EQ(bound.value().outcome, DecisionOutcome::accepted);
  PCP_CHECK(status.head.revision == status.revision);
  PCP_CHECK(status.head.payload_digest == status.state_digest);
  PCP_CHECK(status.revalidation.bound_digest == status.evidence_digest);
  const ControlPlaneStatus now = use.plane().status().value();
  PCP_CHECK(now.revalidation.evidence_fresh);
  PCP_CHECK(now.evidence_digest == fixture_evidence(8, 1).value().digest());
}

PCP_TEST(facts_about_an_attempt_survive_the_publications_of_others) {
  auto fixture = Fixture::create("contract-threads-facts");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 64, 8, 100000).value().outcome,
               DecisionOutcome::accepted);
  std::atomic<bool> stop{false};
  std::atomic<int> published{0};
  std::thread other;
  // The other writer starts when the command is out, and publishes until the attempt is
  // finished.
  class Starting final : public ActuationAdapter {
   public:
    Starting(Pair& pair, std::function<void()> start)
        : pair_(pair), start_(std::move(start)) {}
    [[nodiscard]] AdapterId id() const override { return pair_.id(); }
    [[nodiscard]] Result<Acknowledgement> issue(const IssuedCommand& command) override {
      start_();
      return pair_.issue(command);
    }
    [[nodiscard]] Result<ObservedEffect> observe(const IssuedCommand& command) override {
      return pair_.observe(command);
    }
    [[nodiscard]] Result<VerificationReport> verify(const IssuedCommand& command,
                                                    const ObservedEffect& effect) override {
      return pair_.verify(command, effect);
    }
    [[nodiscard]] bool synthetic() const noexcept override { return true; }

   private:
    Pair& pair_;
    std::function<void()> start_;
  };
  Pair pair;
  Starting adapter(pair, [&]() {
    other = std::thread([&]() {
      for (int index = 0; !stop.load(); ++index) {
        const auto recorded = use.plane().record_interlock(
            use.lease(), advisory(use, "note-" + std::to_string(index % 3)),
            use.request("threads/note/" + std::to_string(index)).value());
        if (recorded.has_value() && recorded.value().outcome == DecisionOutcome::accepted) {
          published.fetch_add(1);
        }
      }
    });
    while (published.load() < 2) {
      std::this_thread::yield();
    }
  });
  ActuationOutcome outcome;
  const auto decision = use.plane().actuate(
      use.lease(), use.intent("open-a", ActionKind::open_breaker, "bus-a").value(),
      use.request("threads/facts").value(), adapter, outcome);
  stop.store(true);
  other.join();
  PCP_CHECK_EQ(decision.value().outcome, DecisionOutcome::accepted);
  const FacilitySnapshot after = use.snapshot().value();
  const AttemptRecord* record = after.state().find_attempt(outcome.attempt);
  PCP_CHECK(record != nullptr);
  PCP_CHECK_EQ(record->state, AttemptState::verified);
  PCP_CHECK(outcome.verified);
}

PCP_TEST(one_key_on_many_threads_is_one_attempt_and_one_command) {
  auto fixture = Fixture::create("contract-threads-one-key");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 64).value().outcome,
               DecisionOutcome::accepted);
  const ActionIntent intent = use.intent("open-a", ActionKind::open_breaker, "bus-a").value();
  const MutationRequest request = use.request("threads/one-key").value();
  Pair pair;
  constexpr std::size_t kThreads = 6;
  std::vector<AuthorizationDecision> decisions(kThreads);
  std::vector<std::thread> threads;
  for (std::size_t index = 0; index < kThreads; ++index) {
    threads.emplace_back([&, index]() {
      ActuationOutcome outcome;
      auto decision = use.plane().actuate(use.lease(), intent, request, pair, outcome);
      if (decision.has_value()) {
        decisions[index] = std::move(decision).value();
      }
    });
  }
  for (std::thread& thread : threads) {
    thread.join();
  }
  std::size_t accepted = 0;
  for (const AuthorizationDecision& decision : decisions) {
    PCP_CHECK(decision_committed(decision.outcome));
    accepted += decision.outcome == DecisionOutcome::accepted ? 1u : 0u;
    PCP_CHECK(decision.attempt == decisions.front().attempt);
    PCP_CHECK(decision.authoritative_revision == decisions.front().authoritative_revision);
  }
  PCP_CHECK_EQ(accepted, std::size_t{1});
  PCP_CHECK_EQ(pair.issued.load(), 1);
  PCP_CHECK_EQ(use.snapshot().value().attempts().size(), std::size_t{1});
  PCP_CHECK_EQ(use.snapshot().value().permissions().front().uses, std::uint32_t{1});
}

PCP_TEST(freshness_follows_the_last_binding_that_was_published) {
  auto fixture = Fixture::create("contract-threads-freshness");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  constexpr int kRounds = 8;
  for (int round = 0; round < kRounds; ++round) {
    std::vector<AuthorizationDecision> last(2);
    std::vector<std::thread> threads;
    for (std::size_t side = 0; side < 2; ++side) {
      threads.emplace_back([&, side, round]() {
        // Both sides try until theirs is published once.
        for (int again = 0; last[side].outcome != DecisionOutcome::accepted; ++again) {
          const MutationRequest request =
              use.request("threads/freshness/" + std::to_string(round) + "/" +
                          std::to_string(side) + "/" + std::to_string(again))
                  .value();
          auto decision = side == 0
                              ? use.plane().revalidate(use.lease(), use.evidence(), request)
                              : use.plane().bind_evidence(use.lease(), use.evidence(), request);
          last[side] = std::move(decision).value();
        }
      });
    }
    for (std::thread& thread : threads) {
      thread.join();
    }
    const bool revalidated_last =
        last[0].authoritative_revision > last[1].authoritative_revision;
    PCP_CHECK_EQ(use.plane().revalidation_status().evidence_fresh, revalidated_last);
  }
}

PCP_TEST(mixed_writers_leave_one_consecutive_history) {
  auto fixture = Fixture::create("contract-threads-mixed");
  PCP_CHECK(fixture.has_value());
  Fixture& use = fixture.value();
  PCP_CHECK_EQ(use.grant({ActionKind::open_breaker}, {}, 1000, 8, 100000).value().outcome,
               DecisionOutcome::accepted);
  const std::uint64_t before = use.snapshot().value().revision().value();
  std::atomic<std::uint64_t> accepted{0};
  std::atomic<int> unexpected{0};
  std::vector<std::thread> threads;
  for (std::uint64_t writer = 0; writer < 4; ++writer) {
    threads.emplace_back([&, writer]() {
      SeededRandom random(7000 + writer);
      for (int step = 0; step < 12; ++step) {
        const std::string seed = std::to_string(writer) + "/" + std::to_string(step);
        const auto decision =
            random.below(2) == 0
                ? use.plane().record_interlock(
                      use.lease(), advisory(use, "note-" + std::to_string(writer)),
                      use.request("threads/mixed/" + seed).value())
                : use.authorize(
                      use.intent("open-" + std::to_string(writer), ActionKind::open_breaker,
                                 "bus-" + std::to_string(random.below(3)))
                          .value(),
                      "threads/mixed/" + seed);
        if (!decision.has_value()) {
          unexpected.fetch_add(1);
        } else if (decision.value().outcome == DecisionOutcome::accepted) {
          accepted.fetch_add(1);
        } else if (decision.value().outcome != DecisionOutcome::stale_generation) {
          unexpected.fetch_add(1);
        }
      }
    });
  }
  for (std::thread& thread : threads) {
    thread.join();
  }
  PCP_CHECK_EQ(unexpected.load(), 0);
  PCP_CHECK(accepted.load() >= 1);
  PCP_CHECK_EQ(use.snapshot().value().revision().value(), before + accepted.load());
  PCP_CHECK(use.plane().verify_store().value().ok);
  PCP_CHECK(use.plane().verify_replay().value().ok);
}

PCP_TEST_MAIN("test_contract_threads")
