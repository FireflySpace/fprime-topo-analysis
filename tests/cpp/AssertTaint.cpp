#include "AssertTaintComponentBaseStub.hpp"

namespace RegTest {

class AssertTaint : public AssertTaintComponentBase {
  protected:
    void RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) override;
    void PRIORITIZE_cmdHandler(int opCode, int cmdSeq, int index) override;
    void dataIn_handler(int portNum, Buffer& recvBuffer) override;
    void frameIn_handler(int portNum, Buffer& frame) override;
    void configIn_handler(int portNum) override;
    void schedIn_handler(int portNum) override;
};

// (e) Command-argument taint: an operator-supplied value can trip the assert.
// The extra printf-style macro value must not be mistaken for the condition.
void AssertTaint::RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) {
    FW_ASSERT(monitorId < m_limit, monitorId);
    this->m_limit = monitorId;
}

// (c) Name collision: `.index` is Slot::index, a struct field that shares the
// name of the command argument `index`; the subscript is the local `prioIndex`.
// A source-token matcher flags this as tainted by `index`; decl-based taint must
// NOT, because the field and the local are different cursors from the parameter.
void AssertTaint::PRIORITIZE_cmdHandler(int opCode, int cmdSeq, int index) {
    for (int prioIndex = 0; prioIndex < NUM_SLOTS; prioIndex++) {
        FW_ASSERT(m_slots[prioIndex].index >= 0 && m_slots[prioIndex].index < NUM_SLOTS,
                  static_cast<FwAssertArgType>(m_slots[prioIndex].index));
    }
}

// (a) Metadata, NOT payload: getData()/getSize() return the buffer's own pointer
// and length (FSW-set), never the attacker-controlled bytes. None of these is
// input taint - a crafted frame cannot falsify them.
void AssertTaint::dataIn_handler(int portNum, Buffer& recvBuffer) {
    FW_ASSERT(recvBuffer.getData() != nullptr);
    FW_ASSERT(recvBuffer.getSize() > 0);
    FW_ASSERT_NO_OVERFLOW(recvBuffer.getSize(), size_t);
}

// (b) Payload taint: indexing getData() dereferences the bytes, and deserialize
// reads bytes into a local. Both are attacker-controlled - byte-stream taint.
void AssertTaint::frameIn_handler(int portNum, Buffer& frame) {
    FW_ASSERT(frame.getData()[0] == START_BYTE);
    int header = 0;
    frame.deserialize(header);
    FW_ASSERT(header > 0);
}

// (d) Parameter taint: a value read from paramGet_<NAME>, directly and via a
// local. The parameter is ground-set (authenticated), so it is SOURCE_PARAM.
void AssertTaint::configIn_handler(int portNum) {
    int valid = 0;
    int gain = paramGet_GAIN(valid);
    FW_ASSERT(gain >= 0);
    FW_ASSERT(paramGet_LIMIT(valid) < 1000);
}

// NOT tainted: the first condition references only a member; the second names
// portNum, the framework-supplied port index (bounded by wiring), not input.
void AssertTaint::schedIn_handler(int portNum) {
    FW_ASSERT(m_limit >= 0);
    FW_ASSERT(portNum < 8);
}

}  // namespace RegTest
