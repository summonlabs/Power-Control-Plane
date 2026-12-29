#pragma once

// What the store suites share: a small facility in a folder of its own, publications that
// change nothing but the interlock table, and files as the store writes them.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "contract/scratch.hpp"
#include "fixture.hpp"
#include "power_control_plane/digest.hpp"
#include "power_control_plane/engine.hpp"
#include "test_harness.hpp"

namespace pcp_test {

namespace pcp = power_control_plane;

[[nodiscard]] inline pcp::Result<pcp::ControlPlane> open_plane(
    const std::string& root, pcp::StoreOpenMode mode = pcp::StoreOpenMode::read_write,
    pcp::EngineOptions options = {}) {
  return pcp::ControlPlane::open(root, mode, options);
}

/// The first publication of a store.
[[nodiscard]] inline bool found(pcp::ControlPlane& plane, const pcp::WriterLease& lease) {
  auto evidence = fixture_evidence();
  auto key = pcp::IdempotencyKey::derive("contract/bootstrap");
  auto facility = pcp::FacilityId::parse("dc-contract");
  if (!evidence.has_value() || !key.has_value() || !facility.has_value()) {
    return false;
  }
  auto done = plane.bootstrap(lease, facility.value(), pcp::OperatingMode::normal, evidence.value(),
                              key.value());
  return done.has_value() && pcp::decision_committed(done.value().outcome);
}

/// One more publication: a cleared advisory interlock with this name.
[[nodiscard]] inline pcp::Result<pcp::AuthorizationDecision> record(pcp::ControlPlane& plane,
                                                                   const pcp::WriterLease& lease,
                                                                   const std::string& name,
                                                                   const std::string& text = "test") {
  auto state = plane.snapshot();
  if (!state.has_value()) {
    return state.error();
  }
  pcp::Interlock interlock;
  interlock.id = pcp::InterlockId::parse(name).value();
  interlock.source = pcp::EvidenceSourceId::parse("safety-system").value();
  interlock.severity = pcp::InterlockSeverity::advisory;
  interlock.state = pcp::InterlockState::cleared;
  interlock.explanation = text;
  interlock.declared_generation = state.value().generation();
  pcp::MutationRequest request;
  request.planned.generation = state.value().generation();
  request.planned.revision = state.value().revision();
  request.planned.policy_revision = state.value().policy_revision();
  request.planned.evidence_digest = state.value().evidence().digest();
  request.key = pcp::IdempotencyKey::derive("contract/" + name).value();
  return plane.record_interlock(lease, interlock, request);
}

[[nodiscard]] inline bool publish(pcp::ControlPlane& plane, const pcp::WriterLease& lease,
                                  const std::string& name) {
  auto done = record(plane, lease, name);
  return done.has_value() && pcp::decision_committed(done.value().outcome);
}

/// A closed store whose head has this revision.
[[nodiscard]] inline bool make_store(const std::string& root, std::uint64_t revision,
                                     pcp::EngineOptions options = {}) {
  auto plane = open_plane(root, pcp::StoreOpenMode::read_write, options);
  if (!plane.has_value()) {
    return false;
  }
  auto lease = plane.value().acquire_writer();
  if (!lease.has_value() || !found(plane.value(), lease.value())) {
    return false;
  }
  for (std::uint64_t next = 2; next <= revision; ++next) {
    if (!publish(plane.value(), lease.value(), "step-" + std::to_string(next))) {
      return false;
    }
  }
  return true;
}

inline void put_number(std::string& bytes, std::size_t offset, std::uint64_t value) {
  for (std::size_t index = 0; index < 8; ++index) {
    bytes[offset + index] = static_cast<char>((value >> (8 * index)) & 0xFFu);
  }
}

[[nodiscard]] inline std::uint64_t number_at(const std::string& bytes, std::size_t offset) {
  std::uint64_t value = 0;
  for (std::size_t index = 0; index < 8; ++index) {
    value |= static_cast<std::uint64_t>(static_cast<unsigned char>(bytes[offset + index]))
             << (8 * index);
  }
  return value;
}

/// Writes the seal of a record again, as its writer would.
inline void seal(std::string& bytes, std::string_view domain) {
  const std::size_t body = bytes.size() - pcp::Digest::kBytes;
  const pcp::Digest sum = pcp::sha256_domain(
      domain, reinterpret_cast<const std::uint8_t*>(bytes.data()), body);
  for (std::size_t index = 0; index < pcp::Digest::kBytes; ++index) {
    bytes[body + index] = static_cast<char>(sum.bytes()[index]);
  }
}

inline constexpr std::string_view kHeadDomain = "pcp/head-record/v1";
inline constexpr std::string_view kAuthorityDomain = "pcp/authority-record/v1";
inline constexpr std::string_view kStateDomain = "pcp/state-record/v1";

[[nodiscard]] inline std::string state_path(const std::string& root, std::uint64_t revision) {
  return root + "/" + pcp::state_file_name(pcp::StateRevision(revision));
}

}  // namespace pcp_test
