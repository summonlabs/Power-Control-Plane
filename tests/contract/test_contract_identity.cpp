// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// Identities and tokens: every spelling is read back as the value it was written for, and
// nothing else is accepted.

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>

#include "contract/state_samples.hpp"
#include "power_control_plane/adapter.hpp"
#include "power_control_plane/checked.hpp"
#include "power_control_plane/report.hpp"
#include "power_control_plane/store.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

constexpr std::uint64_t kLast = std::numeric_limits<std::uint64_t>::max();

// The number of values of an enumeration that have a token of their own; zero when two share one.
template <class Enum>
std::size_t tokens() {
  std::set<std::string> seen;
  std::size_t count = 0;
  for (unsigned raw = 0; raw < 256; ++raw) {
    const std::string token(to_string(static_cast<Enum>(raw)));
    if (token.empty()) {
      return 0;
    }
    if (token != "unknown") {
      ++count;
      if (!seen.insert(token).second) {
        return 0;
      }
    }
  }
  return count;
}

// The number of values that are read back from their token; zero when one is read as another.
template <class Enum, class Parse>
std::size_t read_back(Parse parse) {
  std::size_t count = 0;
  for (unsigned raw = 0; raw < 256; ++raw) {
    const auto value = static_cast<Enum>(raw);
    const std::string token(to_string(value));
    auto parsed = parse(token);
    if (parsed.has_value() && parsed.value() == value) {
      ++count;
    } else if (parsed.has_value() && token != "unknown") {
      return 0;
    }
    if (parse(token + " ").has_value() || parse(token + "x").has_value()) {
      return 0;
    }
  }
  return parse(std::string()).has_value() ? 0 : count;
}

template <class Id>
bool grammar_holds() {
  for (unsigned raw = 0; raw < 256; ++raw) {
    const char character = static_cast<char>(static_cast<unsigned char>(raw));
    const bool alphanumeric = (raw >= '0' && raw <= '9') || (raw >= 'A' && raw <= 'Z') ||
                              (raw >= 'a' && raw <= 'z');
    const bool punctuation = raw == '.' || raw == '_' || raw == ':' || raw == '-';
    if (Id::parse(std::string(1, character)).has_value() != alphanumeric) {
      return false;
    }
    if (Id::parse(std::string("a") + character).has_value() != (alphanumeric || punctuation)) {
      return false;
    }
  }
  const std::string longest(64, 'z');
  auto accepted = Id::parse(longest);
  return accepted.has_value() && accepted.value().value() == longest &&
         !Id::parse(longest + "z").has_value() && !Id::parse("").has_value() &&
         !Id::parse("..").has_value() && Id().empty();
}

}  // namespace

PCP_TEST(every_token_names_one_value_and_is_read_back) {
  PCP_CHECK_EQ(read_back<OperatingMode>(parse_mode), std::size_t{6});
  PCP_CHECK_EQ(read_back<ActionKind>(parse_action_kind), std::size_t{14});
  PCP_CHECK_EQ(read_back<EvidenceKind>(parse_evidence_kind), std::size_t{11});
  PCP_CHECK_EQ(read_back<InterlockSeverity>(parse_interlock_severity), std::size_t{3});
  // "unknown" is a state of its own, the third.
  PCP_CHECK_EQ(read_back<InterlockState>(parse_interlock_state), std::size_t{3});
  PCP_CHECK_EQ(parse_interlock_state("unknown").value(), InterlockState::unknown);
  PCP_CHECK_EQ(read_back<ObligationState>(parse_obligation_state), std::size_t{2});
  PCP_CHECK_EQ(read_back<PolicyEffect>(parse_policy_effect), std::size_t{4});
  PCP_CHECK_EQ(read_back<PolicyConditionKind>(parse_condition_kind), std::size_t{8});
  PCP_CHECK_EQ(read_back<PermissionState>(parse_permission_state), std::size_t{4});
  PCP_CHECK_EQ(read_back<AttemptState>(parse_attempt_state), std::size_t{10});
  PCP_CHECK_EQ(read_back<TransitionKind>(parse_transition_kind), std::size_t{21});
  PCP_CHECK_EQ(read_back<StoreOpenMode>(parse_store_open_mode), std::size_t{2});
  PCP_CHECK_EQ(read_back<SimulationBehaviour>(parse_simulation_behaviour), std::size_t{6});
  PCP_CHECK_EQ(tokens<PolicyOutcome>(), std::size_t{5});
  PCP_CHECK_EQ(tokens<PermissionRejection>(), std::size_t{6});
  PCP_CHECK_EQ(tokens<DecisionOutcome>(), std::size_t{14});
  PCP_CHECK_EQ(tokens<ExplanationCode>(), std::size_t{45});
  PCP_CHECK_EQ(tokens<AttemptEventKind>(), std::size_t{10});
  PCP_CHECK_EQ(tokens<CommitStage>(), std::size_t{7});
  PCP_CHECK_EQ(tokens<ErrorCode>(), std::size_t{31});
}

PCP_TEST(every_identifier_has_the_documented_grammar) {
  PCP_CHECK(grammar_holds<FacilityId>());
  PCP_CHECK(grammar_holds<ActionId>());
  PCP_CHECK(grammar_holds<ActionTargetId>());
  PCP_CHECK(grammar_holds<RuleId>());
  PCP_CHECK(grammar_holds<InterlockId>());
  PCP_CHECK(grammar_holds<ObligationId>());
  PCP_CHECK(grammar_holds<CapacityCommitmentId>());
  PCP_CHECK(grammar_holds<EvidenceSourceId>());
  PCP_CHECK(grammar_holds<AuthorityReference>());
  PCP_CHECK(grammar_holds<AdapterId>());
  PCP_CHECK(grammar_holds<OperationTag>());
}

PCP_TEST(hex_identities_are_read_back_and_nothing_else_is_accepted) {
  const std::string digits = "0123456789abcdefABCDEF";
  SeededRandom random(231);
  for (int round = 0; round < 200; ++round) {
    const auto id = StoreIncarnation::from_parts(random.next(), random.next());
    auto parsed = StoreIncarnation::from_hex(id.to_hex());
    PCP_CHECK(parsed.has_value());
    PCP_CHECK(parsed.value() == id);
    const Digest digest = digest_of(id.to_hex());
    auto read = Digest::from_hex(digest.to_hex());
    PCP_CHECK(read.has_value());
    PCP_CHECK(read.value() == digest);
  }
  for (unsigned raw = 0; raw < 256; ++raw) {
    const char character = static_cast<char>(static_cast<unsigned char>(raw));
    const bool hex = digits.find(character) != std::string::npos;
    for (const std::size_t place : {std::size_t{0}, std::size_t{15}, std::size_t{16},
                                    std::size_t{31}}) {
      std::string text(32, '0');
      text[place] = character;
      PCP_CHECK_EQ(ControllerIncarnation::from_hex(text).has_value(), hex);
      text.append(32, '0');
      PCP_CHECK_EQ(Digest::from_hex(text).has_value(), hex);
    }
  }
  PCP_CHECK(StoreIncarnation::from_hex(std::string(32, 'F')).value() ==
            StoreIncarnation::from_parts(kLast, kLast));
  PCP_CHECK(StoreIncarnation::from_hex(std::string(32, '0')).value().is_zero());
  PCP_CHECK(!StoreIncarnation::from_parts(0, 1).is_zero());
  PCP_CHECK(!StoreIncarnation::from_parts(1, 0).is_zero());
  PCP_CHECK(StoreIncarnation::from_parts(1, 9) < StoreIncarnation::from_parts(2, 0));
  PCP_CHECK(StoreIncarnation::from_parts(1, 1) < StoreIncarnation::from_parts(1, 2));
  PCP_CHECK(!StoreIncarnation::from_hex(std::string(31, '0')).has_value());
  PCP_CHECK(!StoreIncarnation::from_hex(std::string(33, '0')).has_value());
  PCP_CHECK(!(StoreIncarnation::generate() == StoreIncarnation::generate()));
}

PCP_TEST(digests_are_made_of_exactly_thirty_two_bytes) {
  const Digest digest = digest_of("bytes");
  PCP_CHECK(Digest::from_bytes(digest.bytes().data(), 32).value() == digest);
  PCP_CHECK(!Digest::from_bytes(digest.bytes().data(), 31).has_value());
  PCP_CHECK(!Digest::from_bytes(nullptr, 32).has_value());
  PCP_CHECK(Digest::from_array(digest.bytes()) == digest);
  for (std::size_t index = 0; index < Digest::kBytes; ++index) {
    std::array<std::uint8_t, Digest::kBytes> bytes{};
    bytes[index] = 1;
    PCP_CHECK(!Digest::from_array(bytes).is_zero());
    PCP_CHECK(Digest::zero() < Digest::from_array(bytes));
  }
}

PCP_TEST(checked_arithmetic_refuses_only_what_does_not_fit) {
  PCP_CHECK_EQ(checked_add(kLast - 1, 1).value(), kLast);
  PCP_CHECK_EQ(checked_add(kLast, 0).value(), kLast);
  PCP_CHECK_EQ(checked_add(kLast, 1).code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(checked_add(1, kLast).code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(checked_sub(kLast, kLast).value(), std::uint64_t{0});
  PCP_CHECK_EQ(checked_sub(0, 1).code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(checked_mul(0, kLast).value(), std::uint64_t{0});
  PCP_CHECK_EQ(checked_mul(kLast, 1).value(), kLast);
  PCP_CHECK_EQ(checked_mul(std::uint64_t{1} << 32, (std::uint64_t{1} << 32) - 1).value(),
               ((std::uint64_t{1} << 32) - 1) << 32);
  PCP_CHECK_EQ(checked_mul(std::uint64_t{1} << 32, std::uint64_t{1} << 32).code(),
               ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(checked_accumulate(kLast - 5, 5).value(), kLast);
  PCP_CHECK_EQ(checked_accumulate(kLast - 5, 6).code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(StateRevision(kLast - 1).next().value().value(), kLast);
  PCP_CHECK_EQ(StateRevision(kLast).next().code(), ErrorCode::arithmetic_overflow);
  PCP_CHECK_EQ(StateRevision(3).advance_by(kLast - 3).value().value(), kLast);
  PCP_CHECK_EQ(StateRevision(3).advance_by(kLast - 2).code(), ErrorCode::arithmetic_overflow);
}

PCP_TEST(operation_keys_are_told_apart_from_other_digests) {
  PCP_CHECK(!IdempotencyKey::derive("").has_value());
  PCP_CHECK(IdempotencyKey().is_zero());
  PCP_CHECK(!(key_of("text") == key_of("texu")));
  PCP_CHECK(!(key_of("text").digest() == sha256("text")));
  PCP_CHECK(!(sha256_domain("a", "bc") == sha256_domain("ab", "c")));
  PCP_CHECK(IdempotencyKey::from_hex(key_of("text").to_hex()).value() == key_of("text"));
  PCP_CHECK(IdempotencyKey::from_digest(digest_of("text")).value().digest() == digest_of("text"));
}

PCP_TEST_MAIN("test_contract_identity")
