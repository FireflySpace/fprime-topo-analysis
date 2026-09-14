#include "DeadHandlerComponentBaseStub.hpp"

namespace RegTest {

class Biquad : public BiquadComponentBase {
  protected:
    void pushIn_handler(int portNum) override;
    void getFilteredSignal_handler(int portNum) override;
};

// Both handlers unconditionally call the unconnected getSourceSignal_out. pushIn
// is driven (reachable) -> a real crash; getFilteredSignal is wired nowhere
// (dead) -> the call never runs, so it must not be reported.
void Biquad::pushIn_handler(int portNum) {
    this->getSourceSignal_out(portNum);
}

void Biquad::getFilteredSignal_handler(int portNum) {
    this->getSourceSignal_out(portNum);
}

}  // namespace RegTest
