#include "ParamLockCycleComponentBaseStub.hpp"

namespace RegTest {

class RateDriver : public RateDriverComponentBase {
  protected:
    void wake_handler(int portNum) override;
};

class ParamLoop : public ParamLoopComponentBase {
  protected:
    void schedIn_handler(int portNum) override;
    void applyIn_handler(int portNum) override;
    void parameterUpdated(FwPrmIdType id) override;
    void parametersLoaded() override;
};

void RateDriver::wake_handler(int portNum) {
    this->sched_out(portNum);
}

// The guarded scheduler reads a parameter: it takes m_paramLock (via paramGet)
// while holding the component (guarded-port) mutex -> guarded then param lock.
void ParamLoop::schedIn_handler(int portNum) {
    U32 valid;
    (void)this->paramGet_RATE(valid);
}

void ParamLoop::applyIn_handler(int portNum) {}

// parameterUpdated runs under m_paramLock and calls a guarded output port that is
// wired back into the component's own guarded input -> param lock then guarded.
// The two orders close a cycle two threads (the scheduler and the command
// dispatch) can drive against each other.
void ParamLoop::parameterUpdated(FwPrmIdType id) {
    this->loopOut_out(0);
}

void ParamLoop::parametersLoaded() {}

}  // namespace RegTest
