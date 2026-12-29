// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Summon Software Labs.

// The canonical payload of docs/FORMAT.md: one spelling for every state, nothing left over,
// nothing guessed, nothing reserved for entries that are not there.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "contract/scratch.hpp"
#include "contract/state_samples.hpp"
#include "fixture.hpp"
#include "power_control_plane/store.hpp"
#include "test_harness.hpp"

using namespace power_control_plane;
using namespace pcp_test;

namespace {

struct Bound {
  const char* name;
  std::size_t Limits::*member;
  // The largest count of that kind full_state() holds.
  std::size_t used;
};

constexpr Bound kBounds[] = {
    {"policy rules", &Limits::max_policy_rules, 3},
    {"evidence references", &Limits::max_evidence_bindings, 3},
    {"interlocks", &Limits::max_interlocks, 2},
    {"obligations", &Limits::max_obligations, 4},
    {"commitments", &Limits::max_capacity_commitments, 2},
    {"permissions", &Limits::max_permissions, 3},
    {"action kinds", &Limits::max_permission_scope_kinds, 2},
    {"permission targets", &Limits::max_permission_scope_targets, 1},
    {"scope targets", &Limits::max_scope_targets, 2},
    {"attempts", &Limits::max_attempts, 8},
    {"attempt events", &Limits::max_attempt_events, 1},
    {"committed operations", &Limits::max_replay_records, 4},
    {"mode history", &Limits::max_mode_history, 2},
    {"transition log", &Limits::max_transition_log_entries, 3},
    {"text bytes", &Limits::max_text_field_bytes, 23},
};

// Builds that check every access look at fewer places of a payload.
#if defined(__SANITIZE_ADDRESS__) || !defined(NDEBUG)
constexpr std::size_t kStride = 7;
#else
constexpr std::size_t kStride = 1;
#endif

std::uint32_t u32_at(const Bytes& bytes, std::size_t offset) {
  CanonicalReader reader(bytes.data() + offset, bytes.size() - offset);
  return reader.u32().value();
}

std::uint64_t u64_at(const Bytes& bytes, std::size_t offset) {
  CanonicalReader reader(bytes.data() + offset, bytes.size() - offset);
  return reader.u64().value();
}

Digest digest_at(const Bytes& bytes, std::size_t offset) {
  return Digest::from_bytes(bytes.data() + offset, Digest::kBytes).value();
}

Bytes bytes_of(const std::string& path) {
  const std::string text = read_bytes(path);
  return Bytes(text.begin(), text.end());
}

std::string text_at(const Bytes& bytes, std::size_t offset, std::size_t size) {
  std::string text;
  for (std::size_t index = 0; index < size; ++index) {
    text.push_back(static_cast<char>(bytes[offset + index]));
  }
  return text;
}

bool sealed(const Bytes& record, std::string_view tag) {
  const std::size_t body = record.size() - Digest::kBytes;
  return digest_at(record, body) == sha256_domain(tag, record.data(), body);
}

}  // namespace

PCP_TEST(a_state_with_every_field_set_is_read_back_byte_for_byte) {
  const FacilityState state = full_state();
  const Bytes payload = state.encode(Limits::defaults());
  PCP_CHECK(!payload.empty());
  auto decoded = FacilityState::decode(payload, Limits::defaults());
  PCP_CHECK_MSG(decoded.has_value(), decoded.error().describe());
  PCP_CHECK(decoded.value().encode(Limits::defaults()) == payload);
  PCP_CHECK(decoded.value().canonical_digest() == state.canonical_digest());
}

PCP_TEST(every_accepted_payload_is_the_only_spelling_of_its_state) {
  // One changed byte is a refusal or another state, and never a payload that is put in order
  // on the way in: what is accepted encodes to exactly the bytes it was read from.
  const Bytes payload = full_state().encode(Limits::defaults());
  for (std::size_t offset = 0; offset < payload.size(); offset += kStride) {
    for (const unsigned change : {0x01u, 0x02u, 0x80u}) {
      Bytes candidate = payload;
      candidate[offset] = static_cast<std::uint8_t>(candidate[offset] ^ change);
      auto decoded = FacilityState::decode(candidate, Limits::defaults());
      if (decoded.has_value()) {
        PCP_CHECK_MSG(decoded.value().encode(Limits::defaults()) == candidate,
                      "changed byte " + std::to_string(offset));
      }
    }
  }
}

PCP_TEST(policy_rules_in_another_order_are_refused) {
  const std::vector<PolicyRule> sorted = {rule_of("a", 1), rule_of("b", 2), rule_of("c", 2)};
  const std::vector<std::vector<std::size_t>> orders = {{1, 0, 2}, {0, 2, 1}, {2, 1, 0}};
  for (const std::vector<std::size_t>& order : orders) {
    CanonicalWriter writer;
    writer.u64(4);
    writer.u32(3);
    for (const std::size_t index : order) {
      PCP_CHECK(encode_policy_rule(writer, sorted[index], Limits::defaults()).ok());
    }
    CanonicalReader reader(writer.buffer());
    PCP_CHECK(!PowerPolicy::decode(reader, Limits::defaults()).has_value());
  }
  auto policy = PowerPolicy::create(PolicyRevision(4), {sorted[2], sorted[0], sorted[1]},
                                    Limits::defaults());
  PCP_CHECK(policy.has_value());
  CanonicalWriter writer;
  PCP_CHECK(policy.value().encode(writer, Limits::defaults()).ok());
  CanonicalReader reader(writer.buffer());
  auto decoded = PowerPolicy::decode(reader, Limits::defaults());
  PCP_CHECK(decoded.has_value());
  PCP_CHECK(decoded.value().digest() == policy.value().digest());
}

PCP_TEST(evidence_references_in_another_order_are_refused) {
  std::vector<Bytes> parts;
  for (const char* source : {"ups-a", "ups-b"}) {
    auto single = EvidenceBinding::create({reference_of(source, 1)}, Limits::defaults());
    CanonicalWriter writer;
    PCP_CHECK(single.value().encode(writer, Limits::defaults()).ok());
    // Without the count in front.
    parts.emplace_back(writer.buffer().begin() + 4, writer.buffer().end());
  }
  const auto joined = [&parts](std::size_t first, std::size_t second) {
    CanonicalWriter writer;
    writer.u32(2);
    Bytes bytes = writer.take();
    bytes.insert(bytes.end(), parts[first].begin(), parts[first].end());
    bytes.insert(bytes.end(), parts[second].begin(), parts[second].end());
    return bytes;
  };
  const Bytes ascending = joined(0, 1);
  CanonicalReader good(ascending);
  PCP_CHECK(EvidenceBinding::decode(good, Limits::defaults()).has_value());
  const Bytes descending = joined(1, 0);
  CanonicalReader bad(descending);
  PCP_CHECK(!EvidenceBinding::decode(bad, Limits::defaults()).has_value());
  const Bytes twice = joined(0, 0);
  CanonicalReader repeated(twice);
  PCP_CHECK(!EvidenceBinding::decode(repeated, Limits::defaults()).has_value());
}

PCP_TEST(committed_operations_in_another_order_are_refused) {
  FacilityState state =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  power_control_plane::detail::StateEditor editor(state);
  editor.revision() = StateRevision(5);
  std::vector<Bytes> entries;
  for (const char* name : {"one", "two"}) {
    CommittedOperation operation;
    operation.key = key_of(name);
    operation.revision = StateRevision(3);
    editor.operation_index().emplace(operation.key, operation);
  }
  for (const auto& entry : state.operation_index()) {
    CanonicalWriter writer;
    PCP_CHECK(encode_committed_operation(writer, entry.second, Limits::defaults()).ok());
    entries.push_back(writer.take());
  }
  const Bytes payload = state.encode(Limits::defaults());
  Bytes both = entries[0];
  both.insert(both.end(), entries[1].begin(), entries[1].end());
  const auto place = std::search(payload.begin(), payload.end(), both.begin(), both.end());
  PCP_CHECK(place != payload.end());
  const std::ptrdiff_t offset = place - payload.begin();

  Bytes swapped = payload;
  std::copy(entries[1].begin(), entries[1].end(), swapped.begin() + offset);
  std::copy(entries[0].begin(), entries[0].end(),
            swapped.begin() + offset + static_cast<std::ptrdiff_t>(entries[1].size()));
  PCP_CHECK(FacilityState::decode(payload, Limits::defaults()).has_value());
  auto refused = FacilityState::decode(swapped, Limits::defaults());
  PCP_CHECK(!refused.has_value());
  PCP_CHECK_EQ(refused.error().code(), ErrorCode::corrupt_store);

  Bytes repeated = payload;
  std::copy(entries[0].begin(), entries[0].end(),
            repeated.begin() + offset + static_cast<std::ptrdiff_t>(entries[0].size()));
  PCP_CHECK(!FacilityState::decode(repeated, Limits::defaults()).has_value());
}

PCP_TEST(a_count_without_its_entries_is_refused_before_memory_is_reserved) {
  // An operator may raise every bound; a count of four thousand million then passes the bound
  // and has to be compared with the bytes that follow.
  Limits limits;
  for (const Bound& bound : kBounds) {
    limits.*bound.member = std::numeric_limits<std::size_t>::max() / 64;
  }
  const FacilityState vacant =
      FacilityState::vacant(id_of<FacilityId>("dc1"), StoreIncarnation::from_parts(1, 2));
  const Bytes payload = vacant.encode(Limits::defaults());
  // Behind the mode: the policy revision, then ten counts of zero, then four counters.
  const std::size_t counts = payload.size() - 4 * 8 - 10 * 4;
  for (std::size_t list = 0; list < 10; ++list) {
    Bytes candidate = payload;
    for (std::size_t byte = 0; byte < 4; ++byte) {
      PCP_CHECK_EQ(static_cast<unsigned>(candidate[counts + list * 4 + byte]), 0u);
      candidate[counts + list * 4 + byte] = 0xFF;
    }
    auto refused = FacilityState::decode(candidate, limits);
    PCP_CHECK_MSG(!refused.has_value(), "list " + std::to_string(list));
    PCP_CHECK_EQ(refused.error().code(), ErrorCode::corrupt_store);
  }
}

PCP_TEST(the_same_bounds_hold_for_writing_and_for_reading) {
  const FacilityState state = full_state();
  const Bytes payload = state.encode(Limits::defaults());
  for (const Bound& bound : kBounds) {
    Limits exact;
    exact.*bound.member = bound.used;
    PCP_CHECK_MSG(state.encode(exact) == payload, bound.name);
    PCP_CHECK_MSG(FacilityState::decode(payload, exact).has_value(), bound.name);
    Limits below;
    below.*bound.member = bound.used - 1;
    PCP_CHECK_MSG(state.encode(below).empty(), bound.name);
    auto refused = FacilityState::decode(payload, below);
    PCP_CHECK_MSG(!refused.has_value(), bound.name);
    PCP_CHECK_EQ(refused.error().code(), ErrorCode::limit_exceeded);
  }
}

PCP_TEST(a_shortened_or_lengthened_payload_is_refused) {
  const Bytes payload = full_state().encode(Limits::defaults());
  for (std::size_t size = 0; size < payload.size(); size += kStride) {
    const Bytes shortened(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(size));
    PCP_CHECK_MSG(!FacilityState::decode(shortened, Limits::defaults()).has_value(),
                  std::to_string(size));
  }
  Bytes lengthened = payload;
  lengthened.push_back(0);
  auto refused = FacilityState::decode(lengthened, Limits::defaults());
  PCP_CHECK(!refused.has_value());
  PCP_CHECK_EQ(refused.error().code(), ErrorCode::corrupt_store);
}

PCP_TEST(ordinals_nobody_defined_are_refused) {
  const Limits limits = Limits::defaults();
  const auto refused = [&limits](auto encode, auto decode) {
    CanonicalWriter writer;
    if (!encode(writer, limits).ok()) {
      return true;
    }
    CanonicalReader reader(writer.buffer());
    return !decode(reader, limits).has_value();
  };
  for (const unsigned ordinal : {0u, 255u}) {
    const auto raw = static_cast<std::uint8_t>(ordinal);
    Interlock interlock = interlock_of("i", "text");
    interlock.severity = static_cast<InterlockSeverity>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_interlock(w, interlock, l); },
                      decode_interlock));
    interlock = interlock_of("i", "text");
    interlock.state = static_cast<InterlockState>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_interlock(w, interlock, l); },
                      decode_interlock));
    interlock = interlock_of("i", "text");
    interlock.scope_kinds = {static_cast<ActionKind>(raw)};
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_interlock(w, interlock, l); },
                      decode_interlock));
    ProtectedObligation obligation = obligation_of("o");
    obligation.state = static_cast<ObligationState>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_obligation(w, obligation, l); },
                      decode_obligation));
    CapacityCommitment commitment = commitment_of("c");
    commitment.evidence.kind = static_cast<EvidenceKind>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_commitment(w, commitment, l); },
                      decode_commitment));
    PermissionGrant grant = permission_of(1);
    grant.state = static_cast<PermissionState>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_permission(w, grant, l); },
                      decode_permission));
    AttemptRecord attempt = attempt_of(1, 7);
    attempt.state = static_cast<AttemptState>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_attempt(w, attempt, l); },
                      decode_attempt));
    attempt = attempt_of(1, 7);
    attempt.events.front().kind = static_cast<AttemptEventKind>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_attempt(w, attempt, l); },
                      decode_attempt));
    attempt = attempt_of(1, 7);
    attempt.intent.kind = static_cast<ActionKind>(raw);
    PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_attempt(w, attempt, l); },
                      decode_attempt));
    for (int field = 0; field < 6; ++field) {
      PolicyRule rule = rule_of("r", 1);
      if (field == 0) {
        rule.effect = static_cast<PolicyEffect>(raw);
      } else if (field == 1) {
        rule.condition.kind = static_cast<PolicyConditionKind>(raw);
      } else if (field == 2) {
        rule.condition.mode = static_cast<OperatingMode>(raw);
      } else if (field == 3) {
        rule.condition.action_kind = static_cast<ActionKind>(raw);
      } else if (field == 4) {
        rule.condition.interlock_state = static_cast<InterlockState>(raw);
      } else {
        rule.condition.obligation_state = static_cast<ObligationState>(raw);
      }
      PCP_CHECK(refused([&](auto& w, const auto& l) { return encode_policy_rule(w, rule, l); },
                        decode_policy_rule));
    }
    for (int field = 0; field < 3; ++field) {
      CommittedOperation operation;
      operation.key = key_of("operation");
      if (field == 0) {
        operation.kind = static_cast<TransitionKind>(raw);
      } else if (field == 1) {
        operation.outcome = static_cast<DecisionOutcome>(raw);
      } else {
        operation.attempt_state = static_cast<AttemptState>(raw);
      }
      PCP_CHECK(refused(
          [&](auto& w, const auto& l) { return encode_committed_operation(w, operation, l); },
          decode_committed_operation));
    }
  }
}

PCP_TEST(the_files_of_a_store_follow_the_format_document) {
  auto fixture = Fixture::create("contract-format-files");
  PCP_CHECK_MSG(fixture.has_value(), fixture.error().describe());
  const FacilityState state = fixture.value().snapshot().value().state();
  const std::string root = fixture.value().root();
  fixture.value().close();

  const Bytes authority = bytes_of(root + "/pcp-authority.bin");
  PCP_CHECK_EQ(authority.size(), std::size_t{256});
  PCP_CHECK_EQ(text_at(authority, 0, 8), std::string("PCPAUTH1"));
  PCP_CHECK_EQ(u32_at(authority, 8), 1u);
  PCP_CHECK_EQ(u32_at(authority, 12), 256u);
  PCP_CHECK_EQ(u64_at(authority, 16), state.incarnation().high());
  PCP_CHECK_EQ(u64_at(authority, 24), state.incarnation().low());
  PCP_CHECK_EQ(u64_at(authority, 56), state.revision().value());
  PCP_CHECK_EQ(u64_at(authority, 64), state.generation().value());
  PCP_CHECK(sealed(authority, "pcp/authority-record/v1"));

  const Bytes head = bytes_of(root + "/pcp-head.bin");
  PCP_CHECK_EQ(head.size(), std::size_t{288});
  PCP_CHECK_EQ(text_at(head, 0, 8), std::string("PCPHEAD1"));
  PCP_CHECK_EQ(u32_at(head, 8), 1u);
  PCP_CHECK_EQ(u32_at(head, 12), 288u);
  PCP_CHECK_EQ(u64_at(head, 16), state.incarnation().high());
  PCP_CHECK_EQ(u64_at(head, 24), state.incarnation().low());
  PCP_CHECK_EQ(u64_at(head, 32), state.generation().value());
  PCP_CHECK_EQ(u64_at(head, 40), state.revision().value());
  PCP_CHECK(digest_at(head, 56) == state.canonical_digest());
  PCP_CHECK_EQ(u64_at(head, 88), state.tick().value());
  const std::uint32_t name_size = u32_at(head, 96);
  PCP_CHECK(name_size >= 1 && name_size <= 96);
  const std::string name = text_at(head, 100, name_size);
  PCP_CHECK_EQ(name, state_file_name(state.revision()));
  PCP_CHECK(sealed(head, "pcp/head-record/v1"));

  const Bytes generation = bytes_of(root + "/" + name);
  const Bytes payload = state.encode(Limits::defaults());
  PCP_CHECK_EQ(generation.size(), 96 + payload.size() + 32);
  PCP_CHECK_EQ(u64_at(head, 48), static_cast<std::uint64_t>(payload.size()));
  PCP_CHECK_EQ(text_at(generation, 0, 8), std::string("PCPGEN01"));
  PCP_CHECK_EQ(u32_at(generation, 8), 1u);
  PCP_CHECK_EQ(static_cast<std::size_t>(u32_at(generation, 12)), generation.size());
  PCP_CHECK_EQ(u64_at(generation, 16), state.generation().value());
  PCP_CHECK_EQ(u64_at(generation, 24), state.revision().value());
  PCP_CHECK_EQ(u64_at(generation, 48), static_cast<std::uint64_t>(payload.size()));
  PCP_CHECK(digest_at(generation, 56) == state.canonical_digest());
  PCP_CHECK_EQ(u64_at(generation, 88), state.tick().value());
  PCP_CHECK(std::equal(payload.begin(), payload.end(), generation.begin() + 96));
  PCP_CHECK(sealed(generation, "pcp/state-record/v1"));
}

PCP_TEST_MAIN("test_contract_format")
