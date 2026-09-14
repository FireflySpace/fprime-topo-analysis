#include "UnconnAsyncComponentBaseStub.hpp"

namespace RegTest {

class Mgr : public MgrComponentBase {
  protected:
    void liveIn_handler(int portNum) override;
    void deadIn_handler(int portNum) override;
};

// The live handler drives only the CONNECTED aliveOut - not a hazard.
void Mgr::liveIn_handler(int portNum) {
    this->aliveOut_out(portNum);
}

// deadIn is unconnected, so this handler never runs; it unconditionally invokes
// the (also unconnected) deadOut. Before the seeding fix, the own thread was
// seeded onto deadIn regardless of connectivity, so this looked reachable and
// asserted a false unconnected-port ERROR on deadOut.
void Mgr::deadIn_handler(int portNum) {
    this->deadOut_out(portNum);
}

}  // namespace RegTest
