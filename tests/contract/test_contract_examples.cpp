// The examples and the benchmark as a user starts them: what they show, where they work, and
// what they leave alone.

#include <filesystem>
#include <string>
#include <vector>

#include "contract/run_program.hpp"
#include "contract/scratch.hpp"
#include "test_harness.hpp"

namespace {

using pcp_test::Finished;
using pcp_test::Program;
using pcp_test::Scratch;

using Words = std::vector<std::string>;

[[maybe_unused]] bool says(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

// The part of the output between a heading and the next one.
[[maybe_unused]] std::string section(const std::string& text, const std::string& heading) {
  const std::size_t start = text.find("== " + heading + " ==");
  if (start == std::string::npos) {
    return std::string();
  }
  const std::size_t end = text.find("== ", start + heading.size() + 6);
  return text.substr(start, end == std::string::npos ? end : end - start);
}

}  // namespace

#ifdef PROGRAM_PCP_EXAMPLE_ADAPTER_SIMULATION
PCP_TEST(the_adapter_example_records_an_independent_verification) {
  Scratch scratch;
  const Finished shown = Program(scratch, PROGRAM_PCP_EXAMPLE_ADAPTER_SIMULATION,
                                 {scratch.file("store")}, scratch.file("."))
                             .finish();
  PCP_CHECK_MSG(shown.code == 0, shown.out + shown.err);
  const std::string success = section(shown.out, "full success");
  PCP_CHECK_MSG(says(success, "final attempt state: verified"), success);
  PCP_CHECK_MSG(says(success, "verification recorded: yes"), success);
  const std::string contradiction = section(shown.out, "effect contradicts the intent");
  PCP_CHECK_MSG(says(contradiction, "verification recorded: yes"), contradiction);
  PCP_CHECK_MSG(says(contradiction, "verified: no"), contradiction);
  PCP_CHECK(says(section(shown.out, "acknowledgement without effect"), "observed effect recorded: no"));
}
#endif

#if defined(PROGRAM_PCP_EXAMPLE_LIFECYCLE) && defined(PROGRAM_PCP_EXAMPLE_STALE_AUTHORITY) && \
    defined(PROGRAM_PCP_EXAMPLE_CRASH_RECOVERY)
PCP_TEST(the_examples_work_in_the_folder_they_are_given) {
  // A letter the code page of the host may hold as another byte than UTF-8 does.
  for (const std::string program :
       {PROGRAM_PCP_EXAMPLE_LIFECYCLE, PROGRAM_PCP_EXAMPLE_STALE_AUTHORITY,
        PROGRAM_PCP_EXAMPLE_CRASH_RECOVERY}) {
    Scratch scratch;
    const Finished shown =
        Program(scratch, program, {scratch.file("Ablage \xC3\xBC")}, scratch.file(".")).finish();
    PCP_CHECK_MSG(shown.code == 0, program + shown.out + shown.err);
    PCP_CHECK_MSG(says(shown.out, "store integrity ok: yes"), shown.out);
    PCP_CHECK_MSG(says(shown.out, "deterministic replay ok: yes"), shown.out);
  }
}

PCP_TEST(the_crash_example_uses_the_folder_it_is_given_and_no_other) {
  Scratch scratch;
  const std::string other = scratch.file("example-crash-recovery-store");
  std::filesystem::create_directories(pcp_test::from_utf8(other));
  PCP_CHECK(pcp_test::write_bytes(other + "/mine.txt", "mine"));
  const Finished shown = Program(scratch, PROGRAM_PCP_EXAMPLE_CRASH_RECOVERY,
                                 {scratch.file("given")}, scratch.file("."))
                             .finish();
  PCP_CHECK_MSG(shown.code == 0, shown.out + shown.err);
  PCP_CHECK_MSG(says(shown.out, "child exit status: 70"), shown.out);
  PCP_CHECK_EQ(pcp_test::read_bytes(other + "/mine.txt"), std::string("mine"));
}
#endif

#ifdef PROGRAM_PCP_BENCH
PCP_TEST(the_benchmark_refuses_what_it_does_not_understand) {
  Scratch scratch;
  for (const Words& words : std::vector<Words>{{"--scale", "ten"},
                                               {"--scale", "-1"},
                                               {"--scale"},
                                               {"--root", scratch.file("store"), "--scales", "1"}}) {
    const Finished shown = Program(scratch, PROGRAM_PCP_BENCH, words, scratch.file(".")).finish();
    PCP_CHECK_MSG(shown.code == 1, words.back() + " " + shown.out + shown.err);
  }
}

PCP_TEST(the_benchmark_removes_only_a_store_root) {
  Scratch scratch;
  const std::string mine = scratch.file("mine");
  std::filesystem::create_directories(pcp_test::from_utf8(mine));
  PCP_CHECK(pcp_test::write_bytes(mine + "/notes.txt", "mine"));
  const Finished shown =
      Program(scratch, PROGRAM_PCP_BENCH, {"--root", mine}, scratch.file(".")).finish();
  PCP_CHECK_MSG(shown.code == 1, shown.out + shown.err);
  PCP_CHECK_EQ(pcp_test::read_bytes(mine + "/notes.txt"), std::string("mine"));
}
#endif

PCP_TEST_MAIN("test_contract_examples")
