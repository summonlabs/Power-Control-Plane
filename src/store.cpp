#include "power_control_plane/store.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "detail/file_io.hpp"
#include "detail/paths.hpp"
#include "detail/process_lock.hpp"
#include "detail/state_editor.hpp"
#include "power_control_plane/version.hpp"

namespace power_control_plane {
namespace {

constexpr std::string_view kLockFileName = "pcp.lock";
constexpr std::string_view kHeadFileName = "pcp-head.bin";
constexpr std::string_view kAuthorityFileName = "pcp-authority.bin";
constexpr std::string_view kStagingDirectoryName = "staging";
constexpr std::string_view kStateFilePrefix = "state-";
constexpr std::string_view kStateFileSuffix = ".bin";

constexpr std::size_t kHeadBodySize = 256;
constexpr std::size_t kAuthorityBodySize = 224;
constexpr std::size_t kStateTrailerSize = 32;

// Offsets inside the fixed-size head record.
constexpr std::size_t kHeadMagicOffset = 0;
constexpr std::size_t kHeadVersionOffset = 8;
constexpr std::size_t kHeadRecordSizeOffset = 12;
constexpr std::size_t kHeadIncarnationOffset = 16;
constexpr std::size_t kHeadGenerationOffset = 32;
constexpr std::size_t kHeadRevisionOffset = 40;
constexpr std::size_t kHeadPayloadBytesOffset = 48;
constexpr std::size_t kHeadPayloadDigestOffset = 56;
constexpr std::size_t kHeadTickOffset = 88;
constexpr std::size_t kHeadNameLengthOffset = 96;
constexpr std::size_t kHeadNameOffset = 100;
constexpr std::size_t kHeadMaxNameBytes = 96;

// Offsets inside the fixed-size authority record.
constexpr std::size_t kAuthorityMagicOffset = 0;
constexpr std::size_t kAuthorityVersionOffset = 8;
constexpr std::size_t kAuthorityRecordSizeOffset = 12;
constexpr std::size_t kAuthorityIncarnationOffset = 16;
constexpr std::size_t kAuthorityEpochOffset = 32;
constexpr std::size_t kAuthorityControllerOffset = 40;
constexpr std::size_t kAuthorityHighRevisionOffset = 56;
constexpr std::size_t kAuthorityHighGenerationOffset = 64;
constexpr std::size_t kAuthorityPidOffset = 72;

// Offsets inside the state-file header.
constexpr std::size_t kStateMagicOffset = 0;
constexpr std::size_t kStateVersionOffset = 8;
constexpr std::size_t kStateRecordSizeOffset = 12;
constexpr std::size_t kStateGenerationOffset = 16;
constexpr std::size_t kStateRevisionOffset = 24;
constexpr std::size_t kStateIncarnationOffset = 32;
constexpr std::size_t kStatePayloadBytesOffset = 48;
constexpr std::size_t kStatePayloadDigestOffset = 56;
constexpr std::size_t kStateTickOffset = 88;

void put_u64(Bytes& buffer, std::size_t offset, std::uint64_t value) {
  for (unsigned index = 0; index < 8; ++index) {
    buffer[offset + index] = static_cast<std::uint8_t>((value >> (8 * index)) & 0xFFu);
  }
}

void put_u32(Bytes& buffer, std::size_t offset, std::uint32_t value) {
  for (unsigned index = 0; index < 4; ++index) {
    buffer[offset + index] = static_cast<std::uint8_t>((value >> (8 * index)) & 0xFFu);
  }
}

void put_magic(Bytes& buffer, std::size_t offset, std::string_view magic) {
  for (std::size_t index = 0; index < magic.size(); ++index) {
    buffer[offset + index] = static_cast<std::uint8_t>(magic[index]);
  }
}

std::uint64_t get_u64(const Bytes& buffer, std::size_t offset) {
  std::uint64_t value = 0;
  for (unsigned index = 0; index < 8; ++index) {
    value |= static_cast<std::uint64_t>(buffer[offset + index]) << (8 * index);
  }
  return value;
}

std::uint32_t get_u32(const Bytes& buffer, std::size_t offset) {
  std::uint32_t value = 0;
  for (unsigned index = 0; index < 4; ++index) {
    value |= static_cast<std::uint32_t>(buffer[offset + index]) << (8 * index);
  }
  return value;
}

Digest read_digest_at(const Bytes& buffer, std::size_t offset) {
  std::array<std::uint8_t, Digest::kBytes> bytes{};
  for (std::size_t index = 0; index < Digest::kBytes; ++index) {
    bytes[index] = buffer[offset + index];
  }
  return Digest::from_array(bytes);
}

bool magic_matches(const Bytes& buffer, std::size_t offset, std::string_view magic) {
  if (buffer.size() < offset + magic.size()) {
    return false;
  }
  for (std::size_t index = 0; index < magic.size(); ++index) {
    if (buffer[offset + index] != static_cast<std::uint8_t>(magic[index])) {
      return false;
    }
  }
  return true;
}

void seal_record(Bytes& record, std::size_t body_size, std::string_view domain) {
  const Digest checksum = sha256_domain(domain, record.data(), body_size);
  std::memcpy(record.data() + body_size, checksum.bytes().data(), Digest::kBytes);
}

Status verify_seal(const Bytes& record, std::size_t body_size, std::string_view domain,
                   std::string_view what) {
  const Digest expected =
      sha256_domain(domain, record.data(), body_size);
  for (std::size_t index = 0; index < Digest::kBytes; ++index) {
    if (record[body_size + index] != expected.bytes()[index]) {
      std::string message = "the ";
      message.append(what);
      message.append(" failed its integrity check");
      return Status::failure(ErrorCode::corrupt_store, std::move(message));
    }
  }
  return Status::success();
}

struct AuthorityMarker {
  StoreIncarnation incarnation;
  ControllerEpoch epoch;
  ControllerIncarnation controller;
  StateRevision highest_revision;
  ControlGeneration highest_generation;
  std::uint64_t process_id = 0;
};

Bytes encode_authority(const AuthorityMarker& marker) {
  Bytes record(kAuthorityRecordSize, 0);
  put_magic(record, kAuthorityMagicOffset, kAuthorityMagic);
  put_u32(record, kAuthorityVersionOffset, kStoreFormatVersion);
  put_u32(record, kAuthorityRecordSizeOffset,
          static_cast<std::uint32_t>(kAuthorityRecordSize));
  put_u64(record, kAuthorityIncarnationOffset, marker.incarnation.high());
  put_u64(record, kAuthorityIncarnationOffset + 8, marker.incarnation.low());
  put_u64(record, kAuthorityEpochOffset, marker.epoch.value());
  put_u64(record, kAuthorityControllerOffset, marker.controller.high());
  put_u64(record, kAuthorityControllerOffset + 8, marker.controller.low());
  put_u64(record, kAuthorityHighRevisionOffset, marker.highest_revision.value());
  put_u64(record, kAuthorityHighGenerationOffset, marker.highest_generation.value());
  put_u64(record, kAuthorityPidOffset, marker.process_id);
  seal_record(record, kAuthorityBodySize, "pcp/authority-record/v1");
  return record;
}

Result<AuthorityMarker> decode_authority(const Bytes& record) {
  if (record.size() != kAuthorityRecordSize) {
    return Error(ErrorCode::corrupt_store,
                 "the authority marker has an unexpected length and was refused");
  }
  if (!magic_matches(record, kAuthorityMagicOffset, kAuthorityMagic)) {
    return Error(ErrorCode::unsupported_format, "the authority marker magic is unknown");
  }
  if (get_u32(record, kAuthorityVersionOffset) != kStoreFormatVersion) {
    return Error(ErrorCode::unsupported_format,
                 "the authority marker format version is not supported");
  }
  if (get_u32(record, kAuthorityRecordSizeOffset) != kAuthorityRecordSize) {
    return Error(ErrorCode::corrupt_store, "the authority marker declares a wrong size");
  }
  PCP_TRY_STATUS(verify_seal(record, kAuthorityBodySize, "pcp/authority-record/v1",
                             "authority marker"));
  AuthorityMarker marker;
  marker.incarnation = StoreIncarnation::from_parts(
      get_u64(record, kAuthorityIncarnationOffset),
      get_u64(record, kAuthorityIncarnationOffset + 8));
  marker.epoch = ControllerEpoch(get_u64(record, kAuthorityEpochOffset));
  marker.controller = ControllerIncarnation::from_parts(
      get_u64(record, kAuthorityControllerOffset),
      get_u64(record, kAuthorityControllerOffset + 8));
  marker.highest_revision = StateRevision(get_u64(record, kAuthorityHighRevisionOffset));
  marker.highest_generation = ControlGeneration(get_u64(record, kAuthorityHighGenerationOffset));
  marker.process_id = get_u64(record, kAuthorityPidOffset);
  return marker;
}

struct HeadRecord {
  StoreIncarnation incarnation;
  ControlGeneration generation;
  StateRevision revision;
  LogicalTick tick;
  Digest payload_digest;
  std::uint64_t payload_bytes = 0;
  std::string state_file;
};

Bytes encode_head(const HeadRecord& head) {
  Bytes record(kHeadRecordSize, 0);
  put_magic(record, kHeadMagicOffset, kHeadMagic);
  put_u32(record, kHeadVersionOffset, kStoreFormatVersion);
  put_u32(record, kHeadRecordSizeOffset, static_cast<std::uint32_t>(kHeadRecordSize));
  put_u64(record, kHeadIncarnationOffset, head.incarnation.high());
  put_u64(record, kHeadIncarnationOffset + 8, head.incarnation.low());
  put_u64(record, kHeadGenerationOffset, head.generation.value());
  put_u64(record, kHeadRevisionOffset, head.revision.value());
  put_u64(record, kHeadPayloadBytesOffset, head.payload_bytes);
  std::memcpy(record.data() + kHeadPayloadDigestOffset, head.payload_digest.bytes().data(),
              Digest::kBytes);
  put_u64(record, kHeadTickOffset, head.tick.value());
  put_u32(record, kHeadNameLengthOffset,
          static_cast<std::uint32_t>(head.state_file.size()));
  std::memcpy(record.data() + kHeadNameOffset, head.state_file.data(),
              head.state_file.size());
  seal_record(record, kHeadBodySize, "pcp/head-record/v1");
  return record;
}

Result<HeadRecord> decode_head(const Bytes& record) {
  if (record.size() != kHeadRecordSize) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker has an unexpected length and was refused");
  }
  if (!magic_matches(record, kHeadMagicOffset, kHeadMagic)) {
    return Error(ErrorCode::unsupported_format, "the head marker magic is unknown");
  }
  if (get_u32(record, kHeadVersionOffset) != kStoreFormatVersion) {
    return Error(ErrorCode::unsupported_format,
                 "the head marker format version is not supported");
  }
  if (get_u32(record, kHeadRecordSizeOffset) != kHeadRecordSize) {
    return Error(ErrorCode::corrupt_store, "the head marker declares a wrong size");
  }
  PCP_TRY_STATUS(
      verify_seal(record, kHeadBodySize, "pcp/head-record/v1", "head marker"));
  const std::uint32_t name_length = get_u32(record, kHeadNameLengthOffset);
  if (name_length == 0 || name_length > kHeadMaxNameBytes) {
    return Error(ErrorCode::corrupt_store, "the head marker names an invalid state file");
  }
  HeadRecord head;
  head.incarnation = StoreIncarnation::from_parts(get_u64(record, kHeadIncarnationOffset),
                                                  get_u64(record, kHeadIncarnationOffset + 8));
  head.generation = ControlGeneration(get_u64(record, kHeadGenerationOffset));
  head.revision = StateRevision(get_u64(record, kHeadRevisionOffset));
  head.payload_bytes = get_u64(record, kHeadPayloadBytesOffset);
  head.payload_digest = read_digest_at(record, kHeadPayloadDigestOffset);
  head.tick = LogicalTick(get_u64(record, kHeadTickOffset));
  head.state_file.assign(reinterpret_cast<const char*>(record.data() + kHeadNameOffset),
                         name_length);
  // Every name is fixed by the library. Retirement goes by the revision in the name, so a head
  // that names any other file would lose the generation it stands for.
  if (head.state_file != state_file_name(head.revision)) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker does not name the state file of its revision");
  }
  return head;
}

}  // namespace

std::string state_file_name(StateRevision revision) {
  char buffer[40] = {};
  std::snprintf(buffer, sizeof(buffer), "state-%020llu.bin",
                static_cast<unsigned long long>(revision.value()));
  return std::string(buffer);
}

Result<StateRevision> parse_state_file_name(std::string_view name) {
  if (name.size() != kStateFilePrefix.size() + 20 + kStateFileSuffix.size()) {
    return Error(ErrorCode::invalid_argument, "not a store state file name");
  }
  if (name.substr(0, kStateFilePrefix.size()) != kStateFilePrefix ||
      name.substr(name.size() - kStateFileSuffix.size()) != kStateFileSuffix) {
    return Error(ErrorCode::invalid_argument, "not a store state file name");
  }
  std::uint64_t value = 0;
  for (std::size_t index = kStateFilePrefix.size();
       index < kStateFilePrefix.size() + 20; ++index) {
    const char digit = name[index];
    if (digit < '0' || digit > '9') {
      return Error(ErrorCode::invalid_argument, "not a store state file name");
    }
    if (value > (0xFFFFFFFFFFFFFFFFull - static_cast<std::uint64_t>(digit - '0')) / 10ull) {
      return Error(ErrorCode::out_of_range, "store state file revision overflows");
    }
    value = value * 10ull + static_cast<std::uint64_t>(digit - '0');
  }
  return StateRevision(value);
}

namespace {

// The generation files in a store root, ascending. Other names are not the store's and are
// passed over: neither their number nor a long retention of an earlier run may close a store.
Result<std::vector<StateRevision>> list_generations(const std::string& root) {
  constexpr std::size_t kMaxGenerationFiles = std::size_t{1} << 20;
  std::vector<StateRevision> found;
  std::error_code error;
  std::filesystem::directory_iterator iterator(
      std::filesystem::path(
          std::u8string(reinterpret_cast<const char8_t*>(root.data()), root.size())),
      error);
  for (; !error && iterator != std::filesystem::directory_iterator(); iterator.increment(error)) {
    const std::u8string name = iterator->path().filename().u8string();
    auto parsed = parse_state_file_name(
        std::string_view(reinterpret_cast<const char*>(name.data()), name.size()));
    if (!parsed.has_value()) {
      continue;
    }
    if (found.size() >= kMaxGenerationFiles) {
      return Error(ErrorCode::limit_exceeded,
                   "a store directory holds more generations than the store can keep");
    }
    found.push_back(parsed.value());
  }
  if (error) {
    return Error(ErrorCode::io_failure, "a store directory could not be listed");
  }
  std::sort(found.begin(), found.end());
  return found;
}

// What one look at the markers and the generation they name has found.
struct Published {
  AuthorityMarker authority;
  std::optional<HeadRecord> head;
  std::shared_ptr<const FacilityState> state;
};

}  // namespace

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

struct DurableStore::Impl {
  std::string root;
  StoreOpenMode mode = StoreOpenMode::read_only;
  StoreOptions options{};
  StoreOpenReport open_report;
  StoreHead head;
  std::shared_ptr<const FacilityState> cached_state;
  detail::ProcessLock lock;
  AuthorityMarker authority;
  WriterLease lease;
  std::uint64_t next_token = 1;
  bool writer_held = false;
  bool lock_contended = false;
  // Fixed when the store is opened, so it is read without a lock.
  StoreIncarnation identity;
  // The thread that is inside a publication. A hook runs on it, and authority_mutex is not
  // recursive.
  std::atomic<std::thread::id> publishing_thread{std::thread::id{}};

  // Lock order: authority_mutex_ is the outer lock and guards the writer state
  // and the whole publication sequence. state_mutex_ is a leaf lock guarding the
  // published head and the cached immutable state. authority_mutex_ is
  // deliberately held across store I/O because the epoch advance and the durable
  // marker update must be atomic against other in-process writers; it is never
  // held across adapter callbacks, user code, or waits. No path takes
  // state_mutex_ and then authority_mutex_.
  std::mutex authority_mutex;
  mutable std::shared_mutex state_mutex;
  // Guarded by state_mutex: what writer_status() reports, so that a reader never waits for a
  // publication.
  WriterStatus writer_view;

  [[nodiscard]] std::string path_of(std::string_view name) const {
    return detail::join_path(root, name);
  }
  [[nodiscard]] std::string staging_path(std::string_view name) const {
    return detail::join_path(detail::join_path(root, kStagingDirectoryName), name);
  }

  void notify(CommitStage stage, const CommitReport& report) {
    if (options.commit_observer == nullptr) {
      return;
    }
    try {
      options.commit_observer->on_commit_stage(stage, report);
    } catch (...) {
      // The hook only observes. What becomes of the publication is decided by the store.
    }
  }

  // True on the thread that is inside a publication: the caller is a hook.
  [[nodiscard]] bool called_from_hook() const {
    return publishing_thread.load() == std::this_thread::get_id();
  }
  [[nodiscard]] static Status reentry_refused() {
    return Status::failure(ErrorCode::conflict,
                           "a publication hook must not re-enter the store");
  }

  // Takes the current writer into what readers see. The caller holds authority_mutex, or is
  // opening the store.
  void show_writer() {
    WriterStatus status;
    status.held_by_this_store = writer_held;
    status.lock_contended = lock_contended;
    // When this process holds no authority the durable authority marker is reported,
    // so an operator can see which epoch the last writer published at instead of a
    // meaningless zero.
    status.epoch = writer_held ? lease.epoch() : authority.epoch;
    status.incarnation = writer_held ? lease.incarnation() : authority.controller;
    status.process_id = authority.process_id;
    status.detail = writer_held ? "writer authority is held by this process"
                                : "no writer authority is held by this process";
    std::unique_lock<std::shared_mutex> guard(state_mutex);
    writer_view = std::move(status);
  }

  // One look at both markers and the generation the head names.
  [[nodiscard]] Result<Published> look_at_published() const;
  // One look at everything verify_integrity() reports.
  [[nodiscard]] StoreIntegrityReport inspect() const;
  // The same without the writer lock: another process may be publishing meanwhile.
  [[nodiscard]] Result<Published> read_published() const;
  // Makes what was read the state of this handle.
  void adopt(const Published& published);
  // Removes what interrupted publications left and generations beyond the retention window.
  // Only for the holder of the writer lock: to anybody else the files of a publication in
  // progress look the same.
  [[nodiscard]] Status retire_residue();
  // True when retire_residue() would have something to do.
  [[nodiscard]] bool has_residue() const;
  void retire_beyond_window(std::vector<StateRevision> published, StateRevision current,
                            std::uint64_t& retired) const;

  // Lease check that assumes authority_mutex is already held. commit() runs the
  // whole publication under that lock, so it must never call the locking public
  // validator: that would be a self-deadlock on a non-recursive mutex.
  [[nodiscard]] Status check_lease(const WriterLease& candidate) const {
    if (!candidate.valid()) {
      return Status::failure(ErrorCode::not_authoritative,
                             "no writer authority was presented");
    }
    if (!writer_held || candidate.token_ != lease.token_) {
      return Status::failure(ErrorCode::stale_epoch,
                             "this writer authority has been superseded by a successor "
                             "incarnation and can no longer publish");
    }
    if (!(candidate.store_incarnation_ == authority.incarnation)) {
      return Status::failure(ErrorCode::stale_incarnation,
                             "the presented authority belongs to a different store incarnation");
    }
    if (!(candidate.epoch_ == authority.epoch) ||
        !(candidate.incarnation_ == authority.controller)) {
      return Status::failure(ErrorCode::stale_epoch,
                             "the presented controller epoch is not the current authority");
    }
    return Status::success();
  }

  [[nodiscard]] Result<FacilityState> load_state_file(const std::string& file_name,
                                                      const HeadRecord& expected) const;
  // Verifies the bytes of a generation file against what is expected of it.
  [[nodiscard]] Result<FacilityState> decode_state_file(const Bytes& file,
                                                        const HeadRecord& expected) const;
};

Result<FacilityState> DurableStore::Impl::load_state_file(const std::string& file_name,
                                                         const HeadRecord& expected) const {
  PCP_TRY_STATUS(detail::validate_child_name(file_name));
  const std::string full = path_of(file_name);
  PCP_TRY_STATUS(detail::reject_substitution(full));
  PCP_TRY_STATUS(detail::reject_directory(full));
  auto bytes = detail::read_file_bounded(
      full, options.limits.max_payload_bytes + kStateHeaderSize + kStateTrailerSize);
  if (!bytes.has_value()) {
    return bytes.error();
  }
  return decode_state_file(bytes.value(), expected);
}

Result<FacilityState> DurableStore::Impl::decode_state_file(const Bytes& file,
                                                           const HeadRecord& expected) const {
  if (file.size() < kStateHeaderSize + kStateTrailerSize) {
    return Error(ErrorCode::corrupt_store, "a state generation is too short to be valid");
  }
  if (!magic_matches(file, kStateMagicOffset, kStateMagic)) {
    return Error(ErrorCode::unsupported_format, "a state generation magic is unknown");
  }
  if (get_u32(file, kStateVersionOffset) != kStoreFormatVersion) {
    return Error(ErrorCode::unsupported_format,
                 "a state generation format version is not supported");
  }
  if (get_u32(file, kStateRecordSizeOffset) != file.size()) {
    return Error(ErrorCode::corrupt_store,
                 "a state generation declares a different length than it has");
  }
  const std::uint64_t payload_bytes = get_u64(file, kStatePayloadBytesOffset);
  if (payload_bytes != file.size() - kStateHeaderSize - kStateTrailerSize) {
    return Error(ErrorCode::corrupt_store,
                 "a state generation declares a different payload length than it has");
  }
  PCP_TRY_STATUS(verify_seal(file, file.size() - kStateTrailerSize, "pcp/state-record/v1",
                             "state generation"));
  const Digest payload_digest =
      sha256_domain(kStateDigestDomain, file.data() + kStateHeaderSize,
                    static_cast<std::size_t>(payload_bytes));
  const Digest declared = read_digest_at(file, kStatePayloadDigestOffset);
  if (!(declared == payload_digest)) {
    return Error(ErrorCode::corrupt_store,
                 "a state generation content does not match its declared digest");
  }
  if (!(declared == expected.payload_digest)) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker and the state generation disagree on the content digest");
  }
  if (get_u64(file, kStateRevisionOffset) != expected.revision.value()) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker and the state generation disagree on the revision");
  }
  if (get_u64(file, kStateGenerationOffset) != expected.generation.value()) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker and the state generation disagree on the generation");
  }
  const StoreIncarnation incarnation = StoreIncarnation::from_parts(
      get_u64(file, kStateIncarnationOffset), get_u64(file, kStateIncarnationOffset + 8));
  if (!(incarnation == expected.incarnation)) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker and the state generation disagree on the store incarnation");
  }
  if (get_u64(file, kStateTickOffset) != expected.tick.value()) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker and the state generation disagree on the logical tick");
  }

  const Bytes payload(file.begin() + static_cast<std::ptrdiff_t>(kStateHeaderSize),
                      file.begin() + static_cast<std::ptrdiff_t>(kStateHeaderSize +
                                                                payload_bytes));
  auto state = FacilityState::decode(payload, options.limits);
  if (!state.has_value()) {
    return state.error();
  }
  if (!(state.value().incarnation() == expected.incarnation)) {
    return Error(ErrorCode::corrupt_store,
                 "the decoded state carries a different store incarnation");
  }
  if (state.value().generation() != expected.generation ||
      state.value().revision() != expected.revision) {
    return Error(ErrorCode::corrupt_store,
                 "the decoded state does not match the revision the head marker names");
  }
  return state;
}

namespace {

// How often a reader without the writer lock looks again.
constexpr int kReaderLooks = 200;
// How often it looks at an unchanged head before it believes that a file is missing. While a
// writer replaces a marker, its name can be free for a moment.
constexpr int kLooksAtUnchangedHead = 20;

// The bytes of the head marker, or nothing when there is none just now.
Bytes head_bytes(const std::string& path) {
  auto bytes = detail::read_file_bounded(path, kHeadRecordSize);
  return bytes.has_value() ? std::move(bytes).value() : Bytes{};
}

// Decides whether a reader that found something wrong looks again.
class ReaderLooks {
 public:
  explicit ReaderLooks(std::string head_path)
      : head_path_(std::move(head_path)), before_(head_bytes(head_path_)) {}

  [[nodiscard]] bool again(bool file_missing) {
    Bytes now = head_bytes(head_path_);
    unchanged_ = now == before_ ? unchanged_ + 1 : 0;
    before_ = std::move(now);
    if (++looks_ > kReaderLooks || unchanged_ >= (file_missing ? kLooksAtUnchangedHead : 1)) {
      return false;
    }
    detail::pause_briefly();
    return true;
  }

 private:
  std::string head_path_;
  Bytes before_;
  int looks_ = 0;
  int unchanged_ = 0;
};

}  // namespace

Result<Published> DurableStore::Impl::look_at_published() const {
  Published found;
  const std::string authority_path = path_of(kAuthorityFileName);
  const std::string head_path = path_of(kHeadFileName);
  if (!detail::path_exists(authority_path)) {
    if (detail::path_exists(head_path)) {
      return Error(ErrorCode::corrupt_store,
                   "the authority marker is missing while a head marker exists; the "
                   "rollback fence cannot be re-established and the store is refused");
    }
    return Error(ErrorCode::not_found, "the store has no authority marker");
  }
  PCP_TRY_STATUS(detail::reject_substitution(authority_path));
  PCP_TRY_STATUS(detail::reject_directory(authority_path));
  // The fence is read before the head: a publication in between only moves the head further.
  auto authority_record = detail::read_file_bounded(authority_path, kAuthorityRecordSize);
  if (!authority_record.has_value()) {
    return authority_record.error();
  }
  auto marker = decode_authority(authority_record.value());
  if (!marker.has_value()) {
    return marker.error();
  }
  found.authority = marker.value();
  if (!detail::path_exists(head_path)) {
    if (found.authority.highest_revision.value() > 0) {
      return Error(ErrorCode::corrupt_store,
                   "the head marker is missing while the authority high-water mark records "
                   "published state; the store is refused rather than silently emptied");
    }
    return found;
  }
  PCP_TRY_STATUS(detail::reject_substitution(head_path));
  PCP_TRY_STATUS(detail::reject_directory(head_path));
  auto head_record = detail::read_file_bounded(head_path, kHeadRecordSize);
  if (!head_record.has_value()) {
    return head_record.error();
  }
  auto record = decode_head(head_record.value());
  if (!record.has_value()) {
    return record.error();
  }
  if (!(record.value().incarnation == found.authority.incarnation)) {
    return Error(ErrorCode::corrupt_store,
                 "the head marker belongs to a different store incarnation");
  }
  if (record.value().revision < found.authority.highest_revision) {
    return Error(ErrorCode::rollback_detected,
                 "the head marker names an older publication than the authority "
                 "high-water mark; the store is refused rather than silently rewound");
  }
  auto state = load_state_file(record.value().state_file, record.value());
  if (!state.has_value()) {
    return state.error();
  }
  found.head = std::move(record).value();
  found.state = std::make_shared<const FacilityState>(std::move(state).value());
  return found;
}

Result<Published> DurableStore::Impl::read_published() const {
  ReaderLooks looks(path_of(kHeadFileName));
  while (true) {
    auto found = look_at_published();
    if (found.has_value()) {
      return found;
    }
    const bool missing = found.code() == ErrorCode::io_failure ||
                         !detail::path_exists(path_of(kHeadFileName));
    if (found.code() == ErrorCode::not_found || !looks.again(missing)) {
      return found;
    }
  }
}

void DurableStore::Impl::adopt(const Published& published) {
  std::unique_lock<std::shared_mutex> guard(state_mutex);
  head = StoreHead{};
  if (published.head.has_value()) {
    head.present = true;
    head.incarnation = published.head->incarnation;
    head.generation = published.head->generation;
    head.revision = published.head->revision;
    head.tick = published.head->tick;
    head.payload_digest = published.head->payload_digest;
    head.payload_bytes = published.head->payload_bytes;
    head.state_file = published.head->state_file;
  }
  cached_state = published.state;
}

void DurableStore::Impl::retire_beyond_window(std::vector<StateRevision> published,
                                              StateRevision current,
                                              std::uint64_t& retired) const {
  std::sort(published.begin(), published.end());
  const std::size_t beyond = published.size() > options.retained_publications
                                 ? published.size() - options.retained_publications
                                 : 0;
  for (std::size_t index = 0; index < beyond; ++index) {
    // An old generation that cannot be removed right now, for example while another process
    // reads it, is left for a later commit or the next open.
    if (published[index] != current &&
        detail::remove_file_if_present(path_of(state_file_name(published[index]))).ok()) {
      ++retired;
    }
  }
}

bool DurableStore::Impl::has_residue() const {
  const std::string staging = path_of(kStagingDirectoryName);
  if (!detail::path_exists(staging)) {
    return true;
  }
  auto staged = detail::list_directory(staging, options.limits);
  auto generations = list_generations(root);
  if (!staged.has_value() || !staged.value().empty() || !generations.has_value() ||
      generations.value().size() > options.retained_publications) {
    return true;
  }
  return !generations.value().empty() &&
         (!head.present || generations.value().back() > head.revision);
}

Status DurableStore::Impl::retire_residue() {
  const std::string staging = path_of(kStagingDirectoryName);
  if (detail::path_exists(staging)) {
    PCP_TRY_STATUS(detail::reject_substitution(staging));
    auto residue = detail::list_directory(staging, options.limits);
    if (!residue.has_value()) {
      return residue.error();
    }
    for (const std::string& name : residue.value()) {
      PCP_TRY_STATUS(detail::validate_child_name(name));
      PCP_TRY_STATUS(detail::remove_file_if_present(detail::join_path(staging, name)));
      ++open_report.retired_staging_files;
    }
  } else {
    PCP_TRY_STATUS(detail::ensure_directory(staging));
  }
  auto generations = list_generations(root);
  if (!generations.has_value()) {
    return generations.error();
  }
  std::vector<StateRevision> published;
  for (const StateRevision revision : generations.value()) {
    const std::string full = path_of(state_file_name(revision));
    PCP_TRY_STATUS(detail::reject_substitution(full));
    if (!head.present || revision > head.revision) {
      // Published but never named by the head marker: an interrupted
      // publication. It is residue and is never adopted.
      PCP_TRY_STATUS(detail::remove_file_if_present(full));
      ++open_report.retired_orphan_states;
      continue;
    }
    published.push_back(revision);
  }
  std::uint64_t retired = 0;
  retire_beyond_window(std::move(published), head.revision, retired);
  open_report.retired_old_publications += static_cast<std::size_t>(retired);
  return Status::success();
}

namespace {

constexpr std::string_view kAuthorityStagingName = "authority.tmp";

// Publishes the authority marker by staging it and renaming it over the old one.
// The staged file is removed again when the publication does not complete.
Status publish_authority_marker(const std::string& staged, const std::string& destination,
                                const AuthorityMarker& marker) {
  const Bytes record = encode_authority(marker);
  PCP_TRY_STATUS(detail::remove_file_if_present(staged));
  Status published = detail::write_new_file_durable(staged, record.data(), record.size());
  if (published.ok()) {
    published = detail::replace_file_atomic(staged, destination);
  }
  if (!published.ok()) {
    static_cast<void>(detail::remove_file_if_present(staged));
  }
  return published;
}

}  // namespace

DurableStore::DurableStore() : impl_(std::make_unique<Impl>()) {}
DurableStore::~DurableStore() = default;
DurableStore::DurableStore(DurableStore&&) noexcept = default;
DurableStore& DurableStore::operator=(DurableStore&&) noexcept = default;

Result<DurableStore> DurableStore::open(const std::string& root, StoreOpenMode mode,
                                        StoreOptions options) {
  if (options.retained_publications < 2) {
    return Error(ErrorCode::invalid_argument,
                 "at least two published generations must be retained so that "
                 "deterministic replay verification always has a predecessor");
  }
  if (options.retained_publications > options.limits.max_retained_generations) {
    return Error(ErrorCode::limit_exceeded,
                 "more published generations are to be retained than "
                 "Limits::max_retained_generations allows");
  }
  DurableStore store;
  Impl& impl = *store.impl_;
  impl.mode = mode;
  impl.options = options;

  auto normalized = detail::normalize_root_path(root, options.limits);
  if (!normalized.has_value()) {
    return normalized.error();
  }
  impl.root = std::move(normalized).value();

  if (mode == StoreOpenMode::read_only) {
    if (!detail::is_directory(impl.root)) {
      return Error(ErrorCode::not_found, "the store root does not exist");
    }
  } else {
    PCP_TRY_STATUS(detail::reject_substitution(impl.root));
    PCP_TRY_STATUS(detail::ensure_directory(impl.root));
  }
  PCP_TRY_STATUS(detail::reject_substitution(impl.root));

  // Store-owned entries must never be substituted.
  for (const std::string_view name : {kHeadFileName, kAuthorityFileName, kLockFileName,
                                      kStagingDirectoryName}) {
    PCP_TRY_STATUS(detail::reject_substitution(impl.path_of(name)));
  }

  // Creating the store and retiring residue belong to the holder of the writer lock: another
  // process may be publishing right now, and its files look like the residue of a dead one. The
  // lock is taken only when there is something to do, so that opening a store that is in order
  // never stands in the way of a writer.
  const std::string authority_path = impl.path_of(kAuthorityFileName);
  const std::string head_path = impl.path_of(kHeadFileName);
  detail::ProcessLock lock;
  if (mode == StoreOpenMode::read_write && !detail::path_exists(authority_path) &&
      !detail::path_exists(head_path)) {
    auto acquired = detail::ProcessLock::try_acquire(impl.path_of(kLockFileName));
    if (acquired.has_value()) {
      lock = std::move(acquired).value();
    } else if (acquired.code() != ErrorCode::lock_unavailable ||
               !detail::path_exists(authority_path)) {
      return acquired.error();
    }
    if (lock.held() && !detail::path_exists(authority_path) && !detail::path_exists(head_path)) {
      AuthorityMarker marker;
      marker.incarnation = StoreIncarnation::generate();
      // The marker is staged and renamed: a creation that is cut off leaves either no marker or
      // a whole one, never one that refuses the store for good.
      PCP_TRY_STATUS(detail::ensure_directory(impl.path_of(kStagingDirectoryName)));
      PCP_TRY_STATUS(publish_authority_marker(impl.staging_path(kAuthorityStagingName),
                                              authority_path, marker));
      impl.open_report.created = true;
    }
  }

  auto published = lock.held() ? impl.look_at_published() : impl.read_published();
  if (!published.has_value()) {
    return published.error();
  }
  impl.adopt(published.value());
  if (mode == StoreOpenMode::read_write) {
    if (!lock.held() && impl.has_residue()) {
      auto acquired = detail::ProcessLock::try_acquire(impl.path_of(kLockFileName));
      if (acquired.has_value()) {
        lock = std::move(acquired).value();
        published = impl.look_at_published();
        if (!published.has_value()) {
          return published.error();
        }
        impl.adopt(published.value());
      } else if (acquired.code() != ErrorCode::lock_unavailable) {
        return acquired.error();
      }
    }
    if (lock.held()) {
      PCP_TRY_STATUS(impl.retire_residue());
    }
  }
  impl.authority = published.value().authority;
  impl.identity = impl.authority.incarnation;
  if (impl.head.present) {
    impl.open_report.recovered = true;
    impl.open_report.detail = "the authoritative generation was verified and adopted";
  } else {
    impl.open_report.detail = "the store holds no authoritative generation yet";
  }
  impl.show_writer();
  return store;
}

const std::string& DurableStore::root() const noexcept { return impl_->root; }
StoreOpenMode DurableStore::mode() const noexcept { return impl_->mode; }

StoreHead DurableStore::head() const {
  std::shared_lock<std::shared_mutex> guard(impl_->state_mutex);
  return impl_->head;
}

StoreIncarnation DurableStore::incarnation() const { return impl_->identity; }

const StoreOpenReport& DurableStore::open_report() const noexcept {
  return impl_->open_report;
}

const Limits& DurableStore::limits() const noexcept { return impl_->options.limits; }

WriterStatus DurableStore::writer_status() const {
  std::shared_lock<std::shared_mutex> guard(impl_->state_mutex);
  return impl_->writer_view;
}

Result<FacilityState> DurableStore::load_state() const {
  std::shared_lock<std::shared_mutex> guard(impl_->state_mutex);
  if (!impl_->cached_state) {
    return Error(ErrorCode::not_found, "the store holds no authoritative generation");
  }
  return *impl_->cached_state;
}

std::shared_ptr<const FacilityState> DurableStore::state_pointer() const {
  std::shared_lock<std::shared_mutex> guard(impl_->state_mutex);
  return impl_->cached_state;
}

std::vector<StateRevision> DurableStore::retained_publications() const {
  auto generations = list_generations(impl_->root);
  if (!generations.has_value()) {
    return {};
  }
  std::vector<StateRevision> published = std::move(generations).value();
  // A generation newer than the head is residue of an interrupted publication. The head on
  // disk decides: another process may have published since this handle was opened.
  StateRevision newest = head().revision;
  auto record = decode_head(head_bytes(impl_->path_of(kHeadFileName)));
  if (record.has_value() && record.value().revision > newest) {
    newest = record.value().revision;
  }
  while (!published.empty() && published.back() > newest) {
    published.pop_back();
  }
  // An old generation that could not be removed when its turn came stands before a gap. It is
  // no longer part of the retained run.
  std::size_t first = published.empty() ? 0 : published.size() - 1;
  while (first > 0 && published[first - 1].value() + 1 == published[first].value()) {
    --first;
  }
  published.erase(published.begin(), published.begin() + static_cast<std::ptrdiff_t>(first));
  return published;
}

Result<FacilityState> DurableStore::load_publication(StateRevision revision) const {
  const std::string name = state_file_name(revision);
  const std::string full = impl_->path_of(name);
  PCP_TRY_STATUS(detail::reject_substitution(full));
  PCP_TRY_STATUS(detail::reject_directory(full));
  auto bytes = detail::read_file_bounded(
      full, impl_->options.limits.max_payload_bytes + kStateHeaderSize + kStateTrailerSize);
  if (!bytes.has_value()) {
    return bytes.error();
  }
  // The header says which generation, tick and content the file claims; everything it claims is
  // then checked like a generation the head names.
  if (bytes.value().size() < kStateHeaderSize + kStateTrailerSize) {
    return Error(ErrorCode::corrupt_store, "a state generation is not readable");
  }
  HeadRecord expected;
  expected.incarnation = impl_->identity;
  expected.revision = revision;
  expected.generation = ControlGeneration(get_u64(bytes.value(), kStateGenerationOffset));
  expected.tick = LogicalTick(get_u64(bytes.value(), kStateTickOffset));
  expected.payload_digest = read_digest_at(bytes.value(), kStatePayloadDigestOffset);
  expected.payload_bytes = get_u64(bytes.value(), kStatePayloadBytesOffset);
  expected.state_file = name;
  return impl_->decode_state_file(bytes.value(), expected);
}

Result<WriterLease> DurableStore::acquire_writer() {
  if (impl_->called_from_hook()) {
    return Impl::reentry_refused();
  }
  std::lock_guard<std::mutex> guard(impl_->authority_mutex);
  if (impl_->mode != StoreOpenMode::read_write) {
    return Error(ErrorCode::not_authoritative,
                 "the store was opened read-only and cannot take writer authority");
  }
  if (impl_->writer_held) {
    return impl_->lease;
  }
  auto lock = detail::ProcessLock::try_acquire(impl_->path_of(kLockFileName));
  if (!lock.has_value()) {
    impl_->lock_contended = true;
    impl_->show_writer();
    return lock.error();
  }
  impl_->lock_contended = false;
  impl_->show_writer();

  // Everything another process may have published since this handle was opened is read again
  // under the operating-system lock: the epoch this writer takes is the one the previous writer
  // left behind, and its first publication follows the newest generation, never an older one.
  // Until the end `lock` owns the operating-system lock, so every refusal gives it back.
  auto published = impl_->look_at_published();
  if (!published.has_value()) {
    return published.error();
  }
  if (!(published.value().authority.incarnation == impl_->identity)) {
    return Error(ErrorCode::stale_incarnation,
                 "the store root holds another store than the one this handle was opened on");
  }
  auto next_epoch = published.value().authority.epoch.next();
  if (!next_epoch.has_value()) {
    return next_epoch.error();
  }
  if (impl_->head.present && (!published.value().head.has_value() ||
                              published.value().head->revision < impl_->head.revision)) {
    return Error(ErrorCode::rollback_detected,
                 "the store root holds an older publication than this handle has seen; the "
                 "store is refused rather than silently rewound");
  }
  impl_->adopt(published.value());
  // What cannot be removed right now stands in nobody's way: the next publication writes over it
  // or refuses.
  static_cast<void>(impl_->retire_residue());
  const std::string authority_path = impl_->path_of(kAuthorityFileName);
  AuthorityMarker updated = published.value().authority;
  if (published.value().head.has_value()) {
    // A writer that died between the head and the fence left the fence behind.
    updated.highest_revision = published.value().head->revision;
    if (published.value().head->generation > updated.highest_generation) {
      updated.highest_generation = published.value().head->generation;
    }
  }
  updated.epoch = next_epoch.value();
  updated.controller = ControllerIncarnation::generate();
  updated.process_id = static_cast<std::uint64_t>(
#if defined(_WIN32)
      ::GetCurrentProcessId()
#else
      ::getpid()
#endif
  );
  // The marker is the rollback fence, and it is rewritten every time a writer
  // takes authority. Rewriting it in place left a window in which a crash kept a
  // truncated marker, and a store whose marker does not decode is refused for
  // good. It is staged and renamed over the old one, like every other marker
  // update, and the operating-system lock is given back when that fails.
  const Status marked = publish_authority_marker(impl_->staging_path(kAuthorityStagingName),
                                                 authority_path, updated);
  if (!marked.ok()) {
    return marked.error();
  }
  impl_->lock = std::move(lock).value();
  impl_->authority = updated;
  impl_->writer_held = true;
  impl_->lease = WriterLease{};
  impl_->lease.epoch_ = updated.epoch;
  impl_->lease.incarnation_ = updated.controller;
  impl_->lease.store_incarnation_ = updated.incarnation;
  impl_->lease.token_ = impl_->next_token++;
  impl_->show_writer();
  return impl_->lease;
}

Status DurableStore::validate_writer(const WriterLease& lease) const {
  if (impl_->called_from_hook()) {
    return Impl::reentry_refused();
  }
  std::lock_guard<std::mutex> guard(impl_->authority_mutex);
  return impl_->check_lease(lease);
}

Status DurableStore::release_writer(const WriterLease& lease) {
  if (impl_->called_from_hook()) {
    return Impl::reentry_refused();
  }
  std::lock_guard<std::mutex> guard(impl_->authority_mutex);
  if (!impl_->writer_held) {
    return Status::success();
  }
  // Only the current authority gives itself back: neither an empty lease nor one of an earlier
  // epoch or another store can end it.
  PCP_TRY_STATUS(impl_->check_lease(lease));
  impl_->lock.release();
  impl_->writer_held = false;
  impl_->lease = WriterLease{};
  impl_->show_writer();
  return Status::success();
}

Result<CommitReport> DurableStore::commit(const WriterLease& lease,
                                          const FacilityState& next,
                                          const TransitionRecord& record) {
  if (impl_->called_from_hook()) {
    return Impl::reentry_refused();
  }
  std::lock_guard<std::mutex> guard(impl_->authority_mutex);
  struct Publishing {
    std::atomic<std::thread::id>& thread;
    explicit Publishing(std::atomic<std::thread::id>& slot) : thread(slot) {
      thread.store(std::this_thread::get_id());
    }
    ~Publishing() { thread.store(std::thread::id{}); }
    Publishing(const Publishing&) = delete;
    Publishing& operator=(const Publishing&) = delete;
  } publishing{impl_->publishing_thread};
  PCP_TRY_STATUS(impl_->check_lease(lease));

  FacilityState previous;
  {
    std::shared_lock<std::shared_mutex> state_guard(impl_->state_mutex);
    if (impl_->cached_state) {
      previous = *impl_->cached_state;
    }
  }
  if (!impl_->head.present) {
    previous = FacilityState::vacant(next.facility(), next.incarnation());
  }

  // The publication must be exactly the result of applying the logged transition
  // to the previously published generation. Any disagreement is a programming
  // error and is refused rather than published.
  const bool bootstrap = record.kind == TransitionKind::facility_bootstrap;
  auto expected_revision = checked_increment(previous.revision().value());
  if (!expected_revision.has_value()) {
    return expected_revision.error();
  }
  if (next.revision().value() != expected_revision.value()) {
    return Error(ErrorCode::stale_revision,
                 "the candidate state does not advance the publication revision by one");
  }
  std::uint64_t expected_generation = previous.generation().value();
  if (transition_changes_control_generation(record.kind)) {
    auto advanced = checked_increment(expected_generation);
    if (!advanced.has_value()) {
      return advanced.error();
    }
    expected_generation = advanced.value();
  }
  if (next.generation().value() != expected_generation) {
    return Error(ErrorCode::stale_generation,
                 "the candidate state does not carry the generation this transition produces");
  }
  if (!bootstrap && !impl_->head.present) {
    return Error(ErrorCode::invalid_transition,
                 "the first publication of a store must be the facility bootstrap");
  }
  if (bootstrap && impl_->head.present) {
    return Error(ErrorCode::invalid_transition,
                 "a facility bootstrap is only valid on an empty store");
  }

  FacilityState derived = previous;
  PCP_TRY_STATUS(apply_transition(derived, record, impl_->options.limits));
  if (!(derived.canonical_digest() == next.canonical_digest())) {
    return Error(ErrorCode::internal_failure,
                 "the candidate state is not the result of applying the transition to the "
                 "previous authoritative generation");
  }

  const Bytes payload = next.encode(impl_->options.limits);
  if (payload.empty()) {
    return Error(ErrorCode::limit_exceeded,
                 "the candidate state could not be encoded within the configured bounds");
  }
  // The bounds of the next open apply before the publication. A generation this store would
  // refuse to read back must never become the authoritative one.
  constexpr std::uint64_t kMaxRecord = 0xFFFFFFFFull - kStateHeaderSize - kStateTrailerSize;
  if (payload.size() > impl_->options.limits.max_payload_bytes || payload.size() > kMaxRecord) {
    return Error(ErrorCode::limit_exceeded,
                 "the candidate state exceeds the configured payload bound");
  }
  auto readable = FacilityState::decode(payload, impl_->options.limits);
  if (!readable.has_value()) {
    return Error(readable.code() == ErrorCode::corrupt_store ? ErrorCode::internal_failure
                                                             : readable.code(),
                 "the candidate state could not be read back: " + readable.error().message());
  }

  CommitReport report;
  report.generation = next.generation();
  report.revision = next.revision();
  report.tick = next.tick();
  report.payload_bytes = payload.size();
  report.payload_digest = sha256_domain(kStateDigestDomain, payload.data(), payload.size());
  report.published_file = state_file_name(next.revision());
  report.staging_file = report.published_file + ".tmp";

  const std::string staging_path = impl_->staging_path(report.staging_file);
  const std::string published_path = impl_->path_of(report.published_file);
  const std::string head_staging = impl_->staging_path("head.tmp");

  // A publication that stops part-way must not leave its staging files behind.
  // Each is created exclusively, so a survivor made every later commit on this
  // handle fail with a conflict until the store was reopened.
  // The same holds for a generation that was published and never named by the head marker.
  struct StagingResidue {
    std::string state;
    std::string head;
    std::string orphan;
    ~StagingResidue() {
      static_cast<void>(detail::remove_file_if_present(state));
      static_cast<void>(detail::remove_file_if_present(head));
      if (!orphan.empty()) {
        static_cast<void>(detail::remove_file_if_present(orphan));
      }
    }
  } staging_residue{staging_path, head_staging, std::string()};

  Bytes image(kStateHeaderSize + payload.size() + kStateTrailerSize, 0);
  put_magic(image, kStateMagicOffset, kStateMagic);
  put_u32(image, kStateVersionOffset, kStoreFormatVersion);
  put_u32(image, kStateRecordSizeOffset, static_cast<std::uint32_t>(image.size()));
  put_u64(image, kStateGenerationOffset, next.generation().value());
  put_u64(image, kStateRevisionOffset, next.revision().value());
  put_u64(image, kStateIncarnationOffset, next.incarnation().high());
  put_u64(image, kStateIncarnationOffset + 8, next.incarnation().low());
  put_u64(image, kStatePayloadBytesOffset, payload.size());
  std::memcpy(image.data() + kStatePayloadDigestOffset, report.payload_digest.bytes().data(),
              Digest::kBytes);
  put_u64(image, kStateTickOffset, next.tick().value());
  std::memcpy(image.data() + kStateHeaderSize, payload.data(), payload.size());
  seal_record(image, image.size() - kStateTrailerSize, "pcp/state-record/v1");

  // Stage 1: write staging and flush durable content.
  PCP_TRY_STATUS(
      detail::write_new_file_durable(staging_path, image.data(), image.size()));
  PCP_TRY_STATUS(detail::flush_directory(impl_->path_of(kStagingDirectoryName)));
  report.reached = CommitStage::staging_written;
  impl_->notify(CommitStage::staging_written, report);
  report.reached = CommitStage::staging_flushed;
  impl_->notify(CommitStage::staging_flushed, report);

  // Stage 2: read the staging file back and verify it byte for byte.
  auto read_back = detail::read_file_bounded(staging_path, image.size());
  if (!read_back.has_value()) {
    return read_back.error();
  }
  if (read_back.value() != image) {
    return Error(ErrorCode::io_failure,
                 "the staged generation did not read back identical to what was written");
  }
  report.read_back_verified = true;
  report.reached = CommitStage::staging_read_back_verified;
  impl_->notify(CommitStage::staging_read_back_verified, report);

  // Stage 3: atomically publish the generation file.
  PCP_TRY_STATUS(detail::replace_file_atomic(staging_path, published_path));
  staging_residue.orphan = published_path;
  PCP_TRY_STATUS(detail::flush_directory(impl_->root));
  report.reached = CommitStage::generation_published;
  impl_->notify(CommitStage::generation_published, report);

  // Stage 4: commit the authoritative head marker. This is the commit point. What this handle
  // adopts afterwards is made ready before it, so that nothing can fail in between.
  auto successor = std::make_shared<const FacilityState>(next);
  HeadRecord head_record;
  head_record.incarnation = next.incarnation();
  head_record.generation = next.generation();
  head_record.revision = next.revision();
  head_record.tick = next.tick();
  head_record.payload_digest = report.payload_digest;
  head_record.payload_bytes = payload.size();
  head_record.state_file = report.published_file;
  const Bytes head_image = encode_head(head_record);
  PCP_TRY_STATUS(detail::write_new_file_durable(head_staging, head_image.data(),
                                                head_image.size()));
  auto head_read_back = detail::read_file_bounded(head_staging, kHeadRecordSize);
  if (!head_read_back.has_value()) {
    return head_read_back.error();
  }
  if (head_read_back.value() != head_image) {
    return Error(ErrorCode::io_failure, "the staged head marker did not read back identical");
  }
  PCP_TRY_STATUS(detail::replace_file_atomic(head_staging, impl_->path_of(kHeadFileName)));
  staging_residue.orphan.clear();
  static_cast<void>(detail::flush_directory(impl_->root));
  report.head_committed = true;
  report.reached = CommitStage::head_committed;

  // The head marker names the new generation: the publication has happened and
  // this handle adopts it now. Advancing the fence and retiring old generations
  // come after the commit point, so a failure in either is not a failed commit.
  // Returning one left this handle on the previous state while the store on disk
  // had moved on, and told the caller that a published transition had not
  // happened.
  Published adopted;
  adopted.head = head_record;
  adopted.state = std::move(successor);
  impl_->adopt(adopted);
  impl_->notify(CommitStage::head_committed, report);

  // Stage 5: advance the rollback fence. If it cannot be advanced now, the next
  // commit advances it past this revision as well.
  AuthorityMarker marker = impl_->authority;
  if (next.revision() > marker.highest_revision) {
    marker.highest_revision = next.revision();
  }
  if (next.generation() > marker.highest_generation) {
    marker.highest_generation = next.generation();
  }
  const bool fence_advanced =
      publish_authority_marker(impl_->staging_path(kAuthorityStagingName),
                               impl_->path_of(kAuthorityFileName), marker)
          .ok();
  if (fence_advanced) {
    impl_->authority = marker;
    report.reached = CommitStage::authority_marked;
    impl_->notify(CommitStage::authority_marked, report);
  }

  // Stage 6: retire safe residue. A generation that cannot be removed right now,
  // for example while another process is reading it, is left for a later commit
  // or the next open.
  ++report.retired_residue;
  auto generations = list_generations(impl_->root);
  if (generations.has_value()) {
    std::vector<StateRevision> retained;
    for (const StateRevision revision : generations.value()) {
      if (revision <= next.revision()) {
        retained.push_back(revision);
      }
    }
    impl_->retire_beyond_window(std::move(retained), next.revision(), report.retired_residue);
  }
  if (fence_advanced) {
    report.reached = CommitStage::residue_retired;
    impl_->notify(CommitStage::residue_retired, report);
  }
  return report;
}

StoreIntegrityReport DurableStore::Impl::inspect() const {
  StoreIntegrityReport report;
  std::optional<AuthorityMarker> marker;
  const std::string authority_path = path_of(kAuthorityFileName);
  report.authority_present = detail::path_exists(authority_path);
  if (report.authority_present) {
    auto bytes = detail::read_file_bounded(authority_path, kAuthorityRecordSize);
    if (bytes.has_value()) {
      auto decoded = decode_authority(bytes.value());
      if (decoded.has_value()) {
        report.authority_checksum_ok = true;
        marker = decoded.value();
      }
    }
  }

  const std::string head_path = path_of(kHeadFileName);
  report.head_present = detail::path_exists(head_path);
  std::optional<HeadRecord> head_record;
  if (report.head_present) {
    auto decoded = decode_head(head_bytes(head_path));
    if (decoded.has_value()) {
      report.head_checksum_ok = true;
      head_record = decoded.value();
    }
  }

  if (head_record.has_value()) {
    const std::string full = path_of(head_record->state_file);
    report.payload_present = detail::path_exists(full);
    if (report.payload_present && detail::reject_substitution(full).ok()) {
      auto bytes = detail::read_file_bounded(
          full, options.limits.max_payload_bytes + kStateHeaderSize + kStateTrailerSize);
      if (bytes.has_value()) {
        const Bytes& file = bytes.value();
        report.payload_checksum_ok =
            file.size() >= kStateHeaderSize + kStateTrailerSize &&
            verify_seal(file, file.size() - kStateTrailerSize, "pcp/state-record/v1",
                        "state generation")
                .ok();
        // Everything an open checks: a store that reports itself whole can be opened.
        report.head_matches_payload =
            report.payload_checksum_ok && decode_state_file(file, *head_record).has_value();
      }
    }
  }
  const bool emptied = !report.head_present && marker.has_value() &&
                       marker->highest_revision.value() > 0;
  if (marker.has_value()) {
    report.incarnation_matches =
        marker->incarnation == identity &&
        (!head_record.has_value() || head_record->incarnation == marker->incarnation);
    report.rollback_detected =
        head_record.has_value() && head_record->revision < marker->highest_revision;
  }

  auto generations = list_generations(root);
  if (generations.has_value()) {
    report.retained_generations = generations.value();
    for (const StateRevision revision : generations.value()) {
      if (head_record.has_value() ? revision > head_record->revision : !report.head_present) {
        report.orphan_generation_files.push_back(state_file_name(revision));
      }
    }
  }
  const std::string staging = path_of(kStagingDirectoryName);
  if (detail::is_directory(staging)) {
    auto residue = detail::list_directory(staging, options.limits);
    if (residue.has_value()) {
      report.staging_residue = residue.value();
    }
  }

  report.ok = (!report.head_present || (report.head_checksum_ok && report.payload_present &&
                                        report.payload_checksum_ok &&
                                        report.head_matches_payload)) &&
              !emptied && report.authority_present && report.authority_checksum_ok &&
              !report.rollback_detected && report.incarnation_matches &&
              generations.has_value() && report.orphan_generation_files.empty() &&
              report.staging_residue.empty();
  if (emptied) {
    report.detail = "the head marker is missing while the authority fence records published state";
  } else if (!report.ok) {
    report.detail = "at least one integrity check failed";
  } else if (!report.head_present) {
    report.detail = "the store holds no authoritative generation";
  } else {
    report.detail = "the head marker, the state generation, and the authority fence agree";
  }
  return report;
}

Result<StoreIntegrityReport> DurableStore::verify_integrity() const {
  // Beside a writer the staging file, the unnamed generation and the replaced marker of a
  // publication in progress are no damage. A finding counts when it stays.
  ReaderLooks looks(impl_->path_of(kHeadFileName));
  while (true) {
    StoreIntegrityReport report = impl_->inspect();
    if (report.ok || !looks.again(true)) {
      return report;
    }
  }
}

namespace {

Result<ReplayReport> replay_retained(const DurableStore& store, const Limits& limits);

}  // namespace

Result<ReplayReport> DurableStore::verify_deterministic_replay() const {
  // Beside a writer a generation may be retired after it was listed. Then the retained run is
  // another one, and it is stepped again.
  ReaderLooks looks(impl_->path_of(kHeadFileName));
  while (true) {
    auto report = replay_retained(*this, impl_->options.limits);
    if ((report.has_value() && report.value().ok) || !looks.again(!report.has_value())) {
      return report;
    }
  }
}

namespace {

Result<ReplayReport> replay_retained(const DurableStore& store, const Limits& limits) {
  ReplayReport report;
  const std::vector<StateRevision> published = store.retained_publications();
  if (published.size() < 2) {
    report.ok = true;
    report.detail = "fewer than two publications are retained; replay cannot be stepped";
    return report;
  }
  for (std::size_t index = 0; index + 1 < published.size(); ++index) {
    auto older = store.load_publication(published[index]);
    if (!older.has_value()) {
      return older.error();
    }
    auto newer = store.load_publication(published[index + 1]);
    if (!newer.has_value()) {
      return newer.error();
    }
    ReplayStepReport step;
    step.from_revision = published[index];
    step.to_revision = published[index + 1];
    step.from_generation = older.value().generation();
    step.to_generation = newer.value().generation();
    step.expected_digest = newer.value().canonical_digest();
    if (!(newer.value().revision() == published[index + 1])) {
      report.ok = false;
      report.detail = "a retained publication does not carry the revision its name declares";
      return report;
    }
    const std::vector<TransitionLogEntry>& log = newer.value().transition_log();
    const TransitionLogEntry* entry = nullptr;
    for (auto candidate = log.rbegin(); candidate != log.rend(); ++candidate) {
      if (candidate->revision == published[index + 1]) {
        entry = &(*candidate);
        break;
      }
    }
    if (entry == nullptr) {
      step.matched = false;
      step.actual_digest = Digest::zero();
      report.steps.push_back(step);
      report.ok = false;
      report.detail =
          "a retained publication has no transition log entry, so replay cannot be verified";
      return report;
    }
    step.kind = entry->kind;
    // Version 1.0.0 took the digest of nothing for a predecessor that did not fit the default
    // limits. Such an entry says nothing about its predecessor.
    const bool predecessor_unnamed =
        entry->previous_state_digest == sha256_domain(kStateDigestDomain, nullptr, 0) &&
        older.value().encode(Limits::defaults()).empty();
    if (!predecessor_unnamed &&
        !(older.value().canonical_digest() == entry->previous_state_digest)) {
      step.matched = false;
      step.actual_digest = older.value().canonical_digest();
      report.steps.push_back(step);
      report.ok = false;
      report.detail =
          "a transition log entry names a predecessor digest that does not match the "
          "previous publication";
      return report;
    }
    TransitionRecord record;
    record.kind = entry->kind;
    record.key = entry->key;
    record.payload = entry->payload;
    FacilityState replayed = older.value();
    // Released stores hold transitions this version would refuse, and bounds that were set to
    // another value since. What is stepped is the log as it was committed.
    const Status applied = detail::replay_transition(replayed, record, newer.value(), limits);
    if (!applied.ok()) {
      step.matched = false;
      step.actual_digest = Digest::zero();
      report.steps.push_back(step);
      report.ok = false;
      report.detail = std::string("replay refused: ") + applied.describe();
      return report;
    }
    if (predecessor_unnamed && !detail::StateEditor(replayed).transition_log().empty()) {
      detail::StateEditor(replayed).transition_log().back().previous_state_digest =
          entry->previous_state_digest;
    }
    step.actual_digest = replayed.canonical_digest();
    step.matched = step.actual_digest == step.expected_digest;
    report.steps.push_back(step);
    if (!step.matched) {
      report.ok = false;
      report.detail =
          "deterministic replay produced a different state than the published one";
      return report;
    }
    ++report.steps_checked;
  }
  report.ok = true;
  report.detail = "deterministic replay reproduced every retained publication";
  return report;
}

}  // namespace

void DurableStore::close() {
  if (impl_->called_from_hook()) {
    // The publication this hook observes still needs the writer lock.
    return;
  }
  std::lock_guard<std::mutex> guard(impl_->authority_mutex);
  if (impl_->writer_held) {
    impl_->lock.release();
    impl_->writer_held = false;
    impl_->lease = WriterLease{};
    impl_->show_writer();
  }
}

}  // namespace power_control_plane
