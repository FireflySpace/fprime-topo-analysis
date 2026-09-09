#include "TrampolineComponentBaseStub.hpp"

namespace RegTest {

class Trampoline : public TrampolineComponentBase {
  protected:
    void cycleIn_handler(int portNum) override;
    void cycleInInternal_internalInterfaceHandler() override;
    void execute(int portNum);
};

void Trampoline::execute(int portNum) {
    this->out_out(portNum);
}

// Sync entry: hand the work to the internal queued port (async mode) or run it
// directly (sync mode) - never both.
void Trampoline::cycleIn_handler(int portNum) {
    if (portNum > 0) {
        this->cycleInInternal_internalInterfaceInvoke();
    } else {
        this->execute(portNum);
    }
}

void Trampoline::cycleInInternal_internalInterfaceHandler() {
    this->execute(0);
}

}  // namespace RegTest
