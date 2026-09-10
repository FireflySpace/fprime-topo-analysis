// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef ASSERT_TAINT_AC_HPP
#define ASSERT_TAINT_AC_HPP

// FW_ASSERT is a macro in F'; define a no-op so the fixture parses cleanly. The
// extractor recovers the condition from the pre-preprocessing source text, so
// the expansion here does not matter - only that the literal FW_ASSERT(...)
// stays in the .cpp source.
#define FW_ASSERT(...) ((void)0)

namespace RegTest {

// Stands in for Fw::Buffer: a byte-stream/buffer parameter a deframed-data
// handler receives. Referencing it in an assert is byte-stream taint.
class Buffer {
  public:
    unsigned getSize() const;
};

class AssertTaintComponentBase {
  protected:
    // A command handler: opCode/cmdSeq are framework args, monitorId is the
    // command argument (external, operator-supplied).
    virtual void RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) = 0;
    // A byte-stream data handler receiving a buffer.
    virtual void dataIn_handler(int portNum, Buffer& recvBuffer) = 0;
    // A rate-group handler with no external input in its condition.
    virtual void schedIn_handler(int portNum) = 0;
    int m_limit;
};

}  // namespace RegTest
#endif
