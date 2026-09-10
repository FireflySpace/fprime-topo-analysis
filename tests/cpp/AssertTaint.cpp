#include "AssertTaintComponentBaseStub.hpp"

namespace RegTest {

class AssertTaint : public AssertTaintComponentBase {
  protected:
    void RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) override;
    void dataIn_handler(int portNum, Buffer& recvBuffer) override;
    void schedIn_handler(int portNum) override;
};

// Input-tainted: the condition references a command argument, so an operator-
// supplied value can trip the assert and reset the FSW. The extra macro args
// (a printf-style value) must not be mistaken for part of the condition.
void AssertTaint::RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) {
    FW_ASSERT(monitorId < m_limit, monitorId);
    this->m_limit = monitorId;
}

// Input-tainted through a byte-stream buffer parameter, referenced directly.
// getSize()'s own parens must not end the condition early.
void AssertTaint::dataIn_handler(int portNum, Buffer& recvBuffer) {
    FW_ASSERT(recvBuffer.getSize() > 0);
}

// NOT tainted: the first condition references only a member; the second names
// portNum, which is the framework-supplied port index (bounded by wiring), not
// external input. Neither should be recorded.
void AssertTaint::schedIn_handler(int portNum) {
    FW_ASSERT(m_limit >= 0);
    FW_ASSERT(portNum < 8);
}

}  // namespace RegTest
