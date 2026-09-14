#include "PortGuardComponentBaseStub.hpp"

namespace RegTest {

class PortGuard : public PortGuardComponentBase {
  protected:
    void gIn_handler(int portNum) override;
};

// alwaysOut runs on every call; maybeOut only inside a branch; guardedOut is
// isConnected-guarded (a real guard). assertedOut is isConnected-*asserted*: the
// FW_ASSERT is the reboot trigger, not a guard, so an unconnected assertedOut is
// still a defect. Only alwaysOut and assertedOut are unconditional invocations.
void PortGuard::gIn_handler(int portNum) {
    this->alwaysOut_out(portNum);
    if (portNum > 0) {
        this->maybeOut_out(portNum);
    }
    if (this->isConnected_guardedOut_OutputPort(portNum)) {
        this->guardedOut_out(portNum);
    }
    // isConnected in a FW_ASSERT is NOT a guard - it FATALs when unconnected.
    FW_ASSERT(this->isConnected_assertedOut_OutputPort(portNum));
    this->assertedOut_out(portNum);
}

}  // namespace RegTest
