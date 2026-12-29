// The administration tool against its README: every verb and option, what a usage error may
// touch, the exit codes, the derived key, the assertion of evidence, and what is printed.

#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "contract/run_program.hpp"
#include "contract/scratch.hpp"
#include "power_control_plane/engine.hpp"
#include "test_harness.hpp"

#ifdef PROGRAM_PCP_CLI
namespace {

using namespace power_control_plane;
using pcp_test::Finished;
using pcp_test::Program;
using pcp_test::Scratch;

using Words = std::vector<std::string>;

// An evidence reference that differs from every other `number`.
std::string evidence(int number) {
  const std::string digits = std::to_string(number);
  return "power-topology:power_topology:" + digits + ":4:3:0123456789abcdeffedcba9876543210:" +
         std::string(64 - digits.size(), '1') + digits;
}

// The digest of the binding that holds just that reference.
std::string binding_digest(int number) {
  EvidenceRef reference;
  reference.source = EvidenceSourceId::parse("power-topology").value();
  reference.kind = EvidenceKind::power_topology;
  reference.generation = EvidenceGeneration(static_cast<std::uint64_t>(number));
  reference.revision = EvidenceRevision(4);
  reference.epoch = ControllerEpoch(3);
  reference.incarnation =
      ControllerIncarnation::from_hex("0123456789abcdeffedcba9876543210").value();
  const std::string digits = std::to_string(number);
  reference.content_digest =
      Digest::from_hex(std::string(64 - digits.size(), '1') + digits).value();
  return EvidenceBinding::create({reference}, Limits::defaults()).value().digest().to_hex();
}

struct Tool {
  Scratch scratch;
  std::string store = scratch.file("store");

  Finished run(const Words& words, bool writable = true) {
    Words all{"--store", store};
    all.insert(all.end(), words.begin(), words.end());
    return Program(scratch, PROGRAM_PCP_CLI, all, scratch.file("."), writable).finish();
  }
  Finished bare(const Words& words) {
    return Program(scratch, PROGRAM_PCP_CLI, words, scratch.file(".")).finish();
  }
  [[nodiscard]] bool init() { return run({"init", "--facility", "dc1", "--evidence", evidence(1)}).code == 0; }

  // The authoritative state as the library reads it.
  [[nodiscard]] FacilitySnapshot state() const {
    auto plane = ControlPlane::open(store, StoreOpenMode::read_only, EngineOptions{});
    return plane.has_value() ? plane.value().snapshot().value() : FacilitySnapshot();
  }
  [[nodiscard]] std::uint64_t revision() const { return state().revision().value(); }

  // Every file of the store with its bytes.
  [[nodiscard]] std::map<std::string, std::string> files() const {
    std::map<std::string, std::string> found;
    const std::filesystem::path root = pcp_test::from_utf8(store);
    if (std::filesystem::exists(root)) {
      for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        const std::string name = Scratch::utf8(entry.path());
        found[name] = entry.is_regular_file() ? pcp_test::read_bytes(name) : "folder";
      }
    }
    return found;
  }
};

bool says(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

std::size_t count(const std::string& text, const std::string& part) {
  std::size_t found = 0;
  for (std::size_t at = text.find(part); at != std::string::npos; at = text.find(part, at + 1)) {
    ++found;
  }
  return found;
}

std::string shown(const Words& words) {
  std::string out;
  for (const std::string& word : words) {
    out += word + " ";
  }
  return out;
}

// Runs the commands side by side: each has to end with 1, and together they must leave every
// byte of the store as it is. Says what was wrong, or nothing.
std::string not_a_usage_error(Tool& tool, const std::vector<Words>& commands) {
  const auto before = tool.files();
  std::vector<std::unique_ptr<Program>> running;
  for (const Words& words : commands) {
    Words all{"--store", tool.store};
    all.insert(all.end(), words.begin(), words.end());
    running.push_back(
        std::make_unique<Program>(tool.scratch, PROGRAM_PCP_CLI, all, tool.scratch.file(".")));
  }
  std::string wrong;
  for (std::size_t index = 0; index < commands.size(); ++index) {
    const Finished finished = running[index]->finish();
    if (finished.code != 1) {
      wrong += shown(commands[index]) + "-> " + std::to_string(finished.code) + "; ";
    }
  }
  return tool.files() == before ? wrong : wrong + "the store was changed";
}

#define EACH_IS_A_USAGE_ERROR(tool, ...)                                              \
  do {                                                                                \
    const std::string wrong = not_a_usage_error((tool), std::vector<Words>{__VA_ARGS__}); \
    PCP_CHECK_MSG(wrong.empty(), wrong);                                              \
  } while (false)

}  // namespace

PCP_TEST(a_number_is_decimal_digits_within_its_range) {
  Tool tool;
  PCP_CHECK(tool.init());
  EACH_IS_A_USAGE_ERROR(
      tool, {"commitments", "set", "c1", "--kw", "12x"}, {"commitments", "set", "c1", "--kw", "-1"},
      {"commitments", "set", "c1", "--kw", "18446744073709551616"},
      {"commitments", "set", "c1", "--kw", " 5"}, {"commitments", "set", "c1", "--kw", ""},
      {"permissions", "grant", "--kind", "open_breaker", "--uses", "4294967297"},
      {"permissions", "grant", "--kind", "open_breaker", "--uses", "0"},
      {"permissions", "grant", "--kind", "open_breaker", "--generations", "-1"},
      {"permissions", "grant", "--kind", "open_breaker", "--revisions", "ten"},
      {"permissions", "revoke", "one"}, {"permissions", "retire", "1x", "revoked"},
      {"evaluate", "--kind", "open_breaker", "--load-kw", "5kw"},
      {"evaluate", "--kind", "open_breaker", "--expect-revision", "x"},
      {"policy", "set", "--rule", "4294967297|allow|always||wraps to one"},
      {"policy", "set", "--rule", "1|allow|load|many|text"},
      {"revalidate", "--evidence",
       "power-topology:power_topology:x:4:3:0123456789abcdeffedcba9876543210:" +
           std::string(64, '1')});
}

PCP_TEST(an_option_that_is_unknown_misplaced_repeated_or_empty_is_refused) {
  Tool tool;
  PCP_CHECK(tool.init());
  EACH_IS_A_USAGE_ERROR(
      tool, {"permissions", "grant", "--kind", "open_breaker", "--use", "5"},
      {"interlocks", "set", "i1", "--sevrity", "advisory"},
      {"obligations", "set", "o1", "--no-contnuity"}, {"state", "--replay"},
      {"commitments", "set", "c1", "--kw", "5", "--kw", "7"},
      {"attempt", "--action", "a", "--kind", "open_breaker", "--target", "bus-a", "--target",
       "bus-b"},
      {"interlocks", "set", "i1", "--explain"}, {"interlocks", "set", "i1", "--source", "--state"},
      {"verify", "--replay=no"}, {"--store", "elsewhere", "state"});
}

PCP_TEST(a_word_the_verb_does_not_know_is_refused) {
  Tool tool;
  PCP_CHECK(tool.init());
  EACH_IS_A_USAGE_ERROR(tool, {"mode", "sett", "degraded"}, {"mode", "set"},
                        {"mode", "set", "degraded", "now"}, {"state", "all"},
                        {"interlocks", "remove", "i1"}, {"authority", "take"},
                        {"policy", "clear"}, {"permissions", "revoke"},
                        {"permissions", "retire", "1"}, {"interlocks", "clear"},
                        {"revalidate"}, {"policy", "set"});
}

PCP_TEST(an_option_without_value_does_not_swallow_the_next_word) {
  Tool tool;
  PCP_CHECK(tool.init());
  const Finished set = tool.run({"obligations", "set", "--no-continuity", "o1"});
  PCP_CHECK_MSG(set.code == 0, set.out + set.err);
  PCP_CHECK_EQ(tool.state().obligations().size(), std::size_t{1});
  PCP_CHECK(!tool.state().obligations().front().continuity_required);
}

PCP_TEST(rules_and_evidence_with_missing_or_surplus_fields_are_refused) {
  Tool tool;
  PCP_CHECK(tool.init());
  const std::string digest(64, '1');
  const std::string head = "power-topology:power_topology:1:4:3:";
  EACH_IS_A_USAGE_ERROR(
      tool, {"policy", "set", "--rule", "1|allow|always|"},
      {"policy", "set", "--rule", "1|allow|always||a|b"},
      {"policy", "set", "--rule", "1|allow|always|bus-a|the argument would be ignored"},
      {"policy", "set", "--rule", "1|permit|always||text"},
      {"policy", "set", "--rule", "|allow|always||text"},
      {"revalidate", "--evidence", head + "0123456789abcdeffedcba9876543210"},
      {"revalidate", "--evidence", head + "0123456789abcdeffedcba9876543210:" + digest + ":x"},
      {"revalidate", "--evidence", head + "0123456789abcdef:" + digest},
      {"revalidate", "--evidence", head + "0123456789abcdeffedcba9876543210:" + digest + "1"},
      {"revalidate", "--evidence", evidence(1), "--evidence", evidence(2)},
      {"authority", "acquire", "--key", "12"},
      {"interlocks", "set", "i1", "--key", std::string(64, 'g')},
      {"interlocks", "set", "i1", "--key", std::string(64, '0')},
      {"interlocks", "set", "i1", "--explain", std::string(513, 'x')});
}

PCP_TEST(a_usage_error_creates_no_store) {
  Tool tool;
  EACH_IS_A_USAGE_ERROR(tool, {"init"}, {"init", "--facility", "dc1", "--mode", "sideways"},
                        {"init", "--facility", "dc1", "--evidence", "nonsense"},
                        {"init", "--facility", "dc 1"}, {"--retain", "1", "init", "--facility", "d"},
                        {"--retain", "17", "init", "--facility", "d"},
                        {"--retain", "8x", "init", "--facility", "d"});
  PCP_CHECK(!std::filesystem::exists(pcp_test::from_utf8(tool.store)));
}

PCP_TEST(only_init_creates_a_store) {
  Tool tool;
  for (const Words& words : std::vector<Words>{{"state"},
                                               {"mode"},
                                               {"authority"},
                                               {"interlocks"},
                                               {"evidence"},
                                               {"store"},
                                               {"verify", "--replay"},
                                               {"--read-only", "state"},
                                               {"evaluate", "--kind", "open_breaker"},
                                               {"mode", "set", "degraded"},
                                               {"authority", "acquire"}}) {
    const Finished finished = tool.run(words);
    PCP_CHECK_MSG(finished.code == 3, shown(words) + std::to_string(finished.code));
    PCP_CHECK_MSG(tool.files().empty(), shown(words) + "made a store");
    PCP_CHECK(!std::filesystem::exists(pcp_test::from_utf8(tool.store)));
  }
}

PCP_TEST(an_inspection_changes_no_file) {
  Tool tool;
  PCP_CHECK(tool.run({"--retain", "12", "init", "--facility", "dc1"}).code == 0);
  for (int number = 0; number < 10; ++number) {
    PCP_CHECK(
        tool.run({"--retain", "12", "interlocks", "set", "i" + std::to_string(number)}).code == 0);
  }
  PCP_CHECK_EQ(tool.revision(), std::uint64_t{11});
  const auto before = tool.files();
  for (const Words& words : std::vector<Words>{{"state"},
                                               {"mode"},
                                               {"authority"},
                                               {"interlocks"},
                                               {"obligations"},
                                               {"commitments"},
                                               {"permissions"},
                                               {"attempts"},
                                               {"evidence"},
                                               {"revalidation"},
                                               {"history"},
                                               {"store"},
                                               {"verify", "--replay"},
                                               {"policy"},
                                               {"policy-eval", "--kind", "open_breaker"}}) {
    const Finished finished = tool.run(words);
    PCP_CHECK_MSG(finished.code == 0, shown(words) + finished.out + finished.err);
    PCP_CHECK_MSG(tool.files() == before, shown(words) + "changed the store");
  }
}

PCP_TEST(read_only_refuses_every_verb_that_writes) {
  Tool tool;
  PCP_CHECK(tool.init());
  EACH_IS_A_USAGE_ERROR(
      tool, {"--read-only", "mode", "set", "degraded"}, {"--read-only", "authority", "acquire"},
      {"--read-only", "authority", "release"}, {"--read-only", "interlocks", "set", "i1"},
      {"--read-only", "interlocks", "clear", "i1"}, {"--read-only", "obligations", "set", "o1"},
      {"--read-only", "commitments", "set", "c1", "--kw", "5"},
      {"--read-only", "permissions", "grant", "--kind", "open_breaker"},
      {"--read-only", "permissions", "revoke", "1"},
      {"--read-only", "revalidate", "--evidence", evidence(1)},
      {"--read-only", "evaluate", "--kind", "open_breaker", "--evidence", evidence(1)},
      {"--read-only", "attempt", "--kind", "open_breaker"},
      {"--read-only", "init", "--facility", "dc2"},
      {"policy", "set", "--read-only", "--rule", "1|allow|always||text"});
}

PCP_TEST(two_different_commands_never_share_the_derived_key) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--state", "engaged"}).code == 0);
  const Finished cleared = tool.run({"interlocks", "set", "i1", "--state", "cleared"});
  PCP_CHECK_MSG(cleared.code == 0 && says(cleared.out, "outcome=accepted"), cleared.out);
  PCP_CHECK(tool.state().interlocks().front().state == InterlockState::cleared);

  PCP_CHECK(tool.run({"permissions", "grant", "--kind", "open_breaker"}).code == 0);
  const Finished second = tool.run({"permissions", "grant", "--kind", "close_breaker"});
  PCP_CHECK_MSG(second.code == 0 && says(second.out, "outcome=accepted"), second.out);
  PCP_CHECK_EQ(tool.state().permissions().size(), std::size_t{2});

  PCP_CHECK(tool.run({"policy", "set", "--rule", "1|allow|always||first"}).code == 0);
  const Finished policy = tool.run({"policy", "set", "--rule", "1|deny|always||second"});
  PCP_CHECK_MSG(policy.code == 0 && says(policy.out, "outcome=accepted"), policy.out);
  PCP_CHECK(tool.state().policy().rules().front().effect == PolicyEffect::deny);

  PCP_CHECK(tool.run({"commitments", "set", "c1", "--kw", "5"}).code == 0);
  PCP_CHECK(tool.run({"commitments", "set", "c1", "--kw", "7"}).code == 0);
  PCP_CHECK_EQ(tool.state().commitments().front().committed_kw, std::uint64_t{7});
}

PCP_TEST(the_same_command_again_is_replayed) {
  Tool tool;
  PCP_CHECK(tool.init());
  for (const auto& [first, again] : std::vector<std::pair<Words, Words>>{
           {{"policy", "set", "--rule", "1|allow|always||text"},
            {"policy", "set", "--rule=1|allow|always||text"}},
           {{"interlocks", "set", "i1", "--state", "cleared", "--severity", "advisory"},
            {"interlocks", "set", "i1", "--severity", "advisory", "--state", "cleared"}},
           {{"commitments", "set", "c1", "--kw", "5"}, {"commitments", "set", "c1", "--kw", "5"}},
           {{"obligations", "set", "o1"}, {"obligations", "set", "o1"}},
           {{"permissions", "grant", "--kind", "open_breaker"},
            {"permissions", "grant", "--kind", "open_breaker"}},
           {{"permissions", "revoke", "1"}, {"permissions", "revoke", "1"}},
           {{"revalidate", "--evidence", evidence(1)}, {"revalidate", "--evidence", evidence(1)}}}) {
    const Finished done = tool.run(first);
    PCP_CHECK_MSG(done.code == 0 && says(done.out, "outcome=accepted"), shown(first) + done.out);
    const std::uint64_t revision = tool.revision();
    const Finished replayed = tool.run(again);
    PCP_CHECK_MSG(replayed.code == 0 && says(replayed.out, "outcome=replayed"),
                  shown(again) + replayed.out + replayed.err);
    PCP_CHECK_EQ(tool.revision(), revision);
  }
}

PCP_TEST(an_explicit_key_belongs_to_the_verb_and_not_to_the_assertion) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"policy", "set", "--rule", "1|allow|always||text"}).code == 0);
  PCP_CHECK(tool.run({"permissions", "grant", "--kind", "open_breaker", "--uses", "2"}).code == 0);
  const Words attempt{"attempt", "--evidence", evidence(1), "--key", std::string(64, 'a'),
                      "--action", "open-a", "--kind", "open_breaker", "--target", "bus-a"};
  const Finished first = tool.run(attempt);
  PCP_CHECK_MSG(first.code == 0 && says(first.out, "outcome=accepted"), first.out + first.err);
  PCP_CHECK_EQ(tool.state().attempts().size(), std::size_t{1});
  const std::uint64_t revision = tool.revision();
  const Finished again = tool.run(attempt);
  PCP_CHECK_MSG(again.code == 0 && says(again.out, "outcome=replayed"), again.out + again.err);
  PCP_CHECK_EQ(tool.state().attempts().size(), std::size_t{1});
  // The answer comes from the record: nothing had to be published for it.
  PCP_CHECK_EQ(tool.revision(), revision);
}

PCP_TEST(evidence_is_current_only_when_it_was_asserted) {
  Tool tool;
  PCP_CHECK(tool.init());
  for (const int number : {2, 3, 2}) {
    const Finished seen = tool.run({"revalidation", "--evidence", evidence(number)});
    PCP_CHECK_MSG(seen.code == 0 && says(seen.out, "evidence fresh: yes"), seen.out + seen.err);
    PCP_CHECK_MSG(says(seen.out, "bound digest: " + binding_digest(number)), seen.out);
    PCP_CHECK_EQ(tool.state().evidence().digest().to_hex(), binding_digest(number));
  }
  for (const int number : {4, 5, 4}) {
    const Finished done = tool.run({"revalidate", "--evidence", evidence(number)});
    PCP_CHECK_MSG(done.code == 0, done.out + done.err);
    PCP_CHECK_EQ(tool.state().evidence().digest().to_hex(), binding_digest(number));
  }
}

PCP_TEST(the_expected_revision_is_the_one_before_the_assertion) {
  Tool tool;
  PCP_CHECK(tool.init());
  const std::uint64_t revision = tool.revision();
  const auto before = tool.state().digest();
  const Finished stale = tool.run({"evaluate", "--evidence", evidence(1), "--kind", "open_breaker",
                                   "--expect-revision", std::to_string(revision + 1)});
  PCP_CHECK_MSG(stale.code == 2, stale.out + stale.err);
  PCP_CHECK(tool.state().digest() == before);
  const Finished planned = tool.run({"evaluate", "--evidence", evidence(1), "--kind",
                                     "open_breaker", "--expect-revision",
                                     std::to_string(revision)});
  // No permission exists, so that is what refuses it, not the plan.
  PCP_CHECK_MSG(planned.code == 2 && says(planned.out, "outcome=unauthorized"),
                planned.out + planned.err);
}

PCP_TEST(a_usage_error_publishes_no_evidence) {
  Tool tool;
  PCP_CHECK(tool.init());
  EACH_IS_A_USAGE_ERROR(
      tool, {"evaluate", "--evidence", evidence(2), "--kind", "nonsense"},
      {"attempt", "--evidence", evidence(2), "--kind", "open_breaker", "--adapter", "nonsense"},
      {"attempt", "--evidence", evidence(2), "--kind", "open_breaker", "--verifier", "nonsense"},
      {"mode", "set", "degraded", "--evidence", evidence(2), "--suspend", "no-authority"},
      {"mode", "set", "sideways", "--evidence", evidence(2)},
      {"interlocks", "set", "i1", "--evidence", evidence(2), "--severity", "nonsense"},
      {"permissions", "grant", "--evidence", evidence(2)});
  const std::uint64_t revision = tool.revision();
  PCP_CHECK_EQ(tool.run({"init", "--facility", "dc2", "--evidence", evidence(2)}).code, 2);
  PCP_CHECK_EQ(tool.revision(), revision);
}

PCP_TEST(the_verifier_is_another_adapter_and_its_answer_is_recorded) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"policy", "set", "--rule", "1|allow|always||text"}).code == 0);
  PCP_CHECK(tool.run({"permissions", "grant", "--kind", "open_breaker", "--uses", "9"}).code == 0);
  const auto attempt = [&tool](const std::string& action, const Words& more) {
    Words words{"attempt", "--evidence", evidence(1), "--action", action,
                "--kind",  "open_breaker", "--target", "bus-a"};
    words.insert(words.end(), more.begin(), more.end());
    return tool.run(words);
  };
  const Finished good = attempt("a1", {});
  PCP_CHECK_MSG(good.code == 0 && says(good.out, " verified=yes"), good.out + good.err);
  const Finished doubted = attempt("a2", {"--verifier", "effect_contradicts_intent"});
  PCP_CHECK_MSG(doubted.code == 0 && says(doubted.out, " verified=no"), doubted.out);
  const Finished wrong = attempt("a3", {"--adapter", "effect_contradicts_intent"});
  PCP_CHECK_MSG(wrong.code == 0 && says(wrong.out, " verified=no"), wrong.out);
  const Finished silent = attempt("a4", {"--adapter", "acknowledge_only"});
  PCP_CHECK_MSG(silent.code == 0 && says(silent.out, "final attempt state: acknowledged"),
                silent.out);
  const FacilitySnapshot state = tool.state();
  PCP_CHECK_EQ(state.attempts().size(), std::size_t{4});
  const AttemptState expected[] = {AttemptState::verified, AttemptState::verification_failed,
                                   AttemptState::verification_failed, AttemptState::acknowledged};
  for (std::size_t index = 0; index < 4; ++index) {
    PCP_CHECK_MSG(state.attempts()[index].state == expected[index],
                  std::to_string(index) + " " +
                      std::string(to_string(state.attempts()[index].state)));
  }
  PCP_CHECK_EQ(state.attempts()[0].verification->verifier.value(), std::string("verifier-b"));
}

PCP_TEST(a_refused_attempt_has_no_state) {
  Tool tool;
  PCP_CHECK(tool.init());
  const Finished refused = tool.run({"attempt", "--action", "a", "--kind", "open_breaker"});
  PCP_CHECK_EQ(refused.code, 2);
  PCP_CHECK_MSG(says(refused.out, "final attempt state: none"), refused.out);
  PCP_CHECK(tool.state().attempts().empty());
}

PCP_TEST(every_option_of_the_readme_reaches_the_state) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--source", "safety", "--severity", "critical",
                      "--state", "unknown", "--kind", "open_breaker", "--kind", "close_breaker",
                      "--target", "bus-a", "--target", "bus-b", "--explain", "arc | flash"})
                .code == 0);
  PCP_CHECK(tool.run({"obligations", "set", "o1", "--source", "capacity", "--authority", "charter",
                      "--kind", "isolate_bus", "--target", "bus-c", "--description", "life safety"})
                .code == 0);
  PCP_CHECK(tool.run({"commitments", "set", "c1", "--source", "capacity", "--authority", "plan-7",
                      "--kw", "18446744073709551615", "--target", "bus-a", "--target", "bus-d"})
                .code == 0);
  const std::uint64_t revision = tool.revision();
  PCP_CHECK(tool.run({"permissions", "grant", "--kind", "open_breaker", "--kind", "isolate_bus",
                      "--target", "bus-a", "--uses", "4294967295", "--generations", "3",
                      "--revisions", "40", "--authority", "shift"})
                .code == 0);
  const FacilitySnapshot state = tool.state();
  const Interlock& interlock = state.interlocks().at(0);
  PCP_CHECK_EQ(interlock.source.value(), std::string("safety"));
  PCP_CHECK(interlock.severity == InterlockSeverity::critical);
  PCP_CHECK(interlock.state == InterlockState::unknown);
  PCP_CHECK_EQ(interlock.scope_kinds.size(), std::size_t{2});
  PCP_CHECK_EQ(interlock.scope_targets.size(), std::size_t{2});
  PCP_CHECK_EQ(interlock.explanation, std::string("arc | flash"));
  const ProtectedObligation& obligation = state.obligations().at(0);
  PCP_CHECK_EQ(obligation.authority_reference.value(), std::string("charter"));
  PCP_CHECK_EQ(obligation.scope_kinds.size(), std::size_t{1});
  PCP_CHECK_EQ(obligation.scope_targets.at(0).value(), std::string("bus-c"));
  PCP_CHECK(obligation.continuity_required);
  PCP_CHECK_EQ(obligation.description, std::string("life safety"));
  const CapacityCommitment& commitment = state.commitments().at(0);
  PCP_CHECK_EQ(commitment.committed_kw, std::uint64_t{18446744073709551615U});
  PCP_CHECK_EQ(commitment.targets.size(), std::size_t{2});
  PCP_CHECK_EQ(commitment.authority_reference.value(), std::string("plan-7"));
  const PermissionGrant& grant = state.permissions().at(0);
  PCP_CHECK_EQ(grant.max_uses, std::uint32_t{4294967295U});
  PCP_CHECK_EQ(grant.kinds.size(), std::size_t{2});
  PCP_CHECK_EQ(grant.targets.size(), std::size_t{1});
  PCP_CHECK_EQ(grant.expiry_generation.value(), state.generation().value() + 3);
  PCP_CHECK_EQ(grant.expiry_revision.value(), revision + 40);
  PCP_CHECK_EQ(grant.granted_by.value(), std::string("shift"));
  for (const Words& words : std::vector<Words>{{"interlocks", "clear", "i1"},
                                               {"commitments", "remove", "c1"},
                                               {"permissions", "retire", "1", "superseded"}}) {
    const Finished done = tool.run(words);
    PCP_CHECK_MSG(done.code == 0, shown(words) + done.out + done.err);
  }
  PCP_CHECK(tool.state().interlocks().empty());
  PCP_CHECK(tool.state().commitments().empty());
  PCP_CHECK(tool.state().permissions().at(0).state == PermissionState::superseded);
}

PCP_TEST(the_exit_code_names_the_kind_of_failure) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK_EQ(tool.run({"interlocks", "clear", "nobody"}).code, 2);
  PCP_CHECK_EQ(tool.run({"permissions", "revoke", "77"}).code, 2);
  PCP_CHECK_EQ(tool.run({"mode", "set", "degraded", "--expect-generation", "99", "--evidence",
                         evidence(1)})
                   .code,
               2);
  PCP_CHECK_EQ(tool.bare({}).code, 1);
  PCP_CHECK_EQ(tool.bare({"--store"}).code, 1);
  PCP_CHECK_EQ(tool.bare({"--store", "", "state"}).code, 1);
  PCP_CHECK_EQ(tool.bare({"help"}).code, 0);
  PCP_CHECK_EQ(tool.run({"verify", "--replay"}).code, 0);
  // A damaged store is an integrity failure for every verb, whether it reads or writes.
  const std::string head = tool.store + "/pcp-head.bin";
  std::string bytes = pcp_test::read_bytes(head);
  PCP_CHECK(bytes.size() > 40);
  bytes[40] = static_cast<char>(bytes[40] ^ 1);
  PCP_CHECK(pcp_test::write_bytes(head, bytes));
  for (const Words& words :
       std::vector<Words>{{"state"}, {"verify"}, {"verify", "--replay"}, {"interlocks", "set", "i"},
                          {"evaluate", "--kind", "open_breaker"}, {"--read-only", "mode"}}) {
    const Finished finished = tool.run(words);
    PCP_CHECK_MSG(finished.code == 3, shown(words) + std::to_string(finished.code));
  }
}

PCP_TEST(a_result_that_cannot_be_printed_is_no_success) {
  Tool tool;
  PCP_CHECK(tool.init());
  for (const Words& words : std::vector<Words>{{"state"}, {"history"}, {"verify"}, {"version"}}) {
    const Finished finished = tool.run(words, false);
    PCP_CHECK_MSG(finished.code == 3, shown(words) + std::to_string(finished.code));
  }
}

PCP_TEST(a_recorded_text_stays_on_its_line) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--explain",
                      "first\n  blocks in scope: no\ni2 state=cleared\x1b[2J"})
                .code == 0);
  const Finished listed = tool.run({"interlocks"});
  PCP_CHECK_EQ(listed.code, 0);
  PCP_CHECK_MSG(count(listed.out, "\n") == 3, listed.out);
  PCP_CHECK(!says(listed.out, "\x1b"));
  PCP_CHECK(tool.run({"policy", "set", "--rule", "1|deny|always||no\n  order=2 rule-2 effect=allow"}).code ==
            0);
  const Finished rules = tool.run({"policy"});
  PCP_CHECK_MSG(count(rules.out, "\n") == 3, rules.out);
}

PCP_TEST(the_listing_says_whether_an_interlock_blocks_in_its_own_scope) {
  Tool tool;
  PCP_CHECK(tool.init());
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--severity", "critical", "--state", "engaged",
                      "--kind", "close_breaker", "--target", "bus-b"})
                .code == 0);
  PCP_CHECK(says(tool.run({"interlocks"}).out, "blocks in scope: yes"));
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--severity", "critical", "--state", "cleared",
                      "--kind", "close_breaker", "--target", "bus-b"})
                .code == 0);
  PCP_CHECK(says(tool.run({"interlocks"}).out, "blocks in scope: no"));
}

PCP_TEST(a_store_and_a_text_of_any_script_are_kept_as_given) {
  Tool tool;
  const std::string name = "\xD1\x81\xD0\xBA\xD0\xBB\xD0\xB0\xD0\xB4-\xE9\x9B\xBB\xE5\x8A\x9B";
  tool.store = tool.scratch.file(name);
  const Finished made = tool.run({"init", "--facility", "dc1"});
  PCP_CHECK_MSG(made.code == 0, made.out + made.err);
  PCP_CHECK(std::filesystem::exists(pcp_test::from_utf8(tool.store + "/pcp-head.bin")));
  PCP_CHECK(tool.run({"interlocks", "set", "i1", "--explain", name}).code == 0);
  PCP_CHECK_EQ(tool.state().interlocks().at(0).explanation, name);
  PCP_CHECK(says(tool.run({"interlocks"}).out, "explanation: " + name));
  PCP_CHECK(says(tool.run({"store"}).out, name));
}
#endif

PCP_TEST_MAIN("test_contract_tool")
