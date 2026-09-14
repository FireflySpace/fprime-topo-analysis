#include "AsyncQueueBurstComponentBaseStub.hpp"

namespace RegTest {

class Burster : public BursterComponentBase {
  protected:
    void tick_handler(int portNum) override;
};
// Drives burstOut inside a loop: one tick bursts many messages onto the queue,
// so it can sustain a rate above the drain -> WARNING.
void Burster::tick_handler(int portNum) {
    for (int i = 0; i < 4; ++i) {
        this->burstOut_out(i);
    }
}

class Steady : public SteadyComponentBase {
  protected:
    void tick_handler(int portNum) override;
};
// One emit per tick: self-paced, cannot outrun the drain by fan-out -> a bare
// priority ordering, INFO.
void Steady::tick_handler(int portNum) {
    this->steadyOut_out(portNum);
}

class Relay : public RelayComponentBase {
  protected:
    void relayIn_handler(int portNum) override;
};
// A passive forwarder: its emit runs on its DRIVER's thread, not a thread of its
// own. The analyzer records its own (passive) thread as priority None; the real
// driver priority must be recovered via threads_reaching.
void Relay::relayIn_handler(int portNum) {
    this->relayOut_out(portNum);
}

}  // namespace RegTest
