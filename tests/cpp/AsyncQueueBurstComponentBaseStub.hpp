// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name and records a
// <port>_out invoked inside a loop in looped_ports (the burst signal).
#ifndef ASYNC_QUEUE_BURST_AC_HPP
#define ASYNC_QUEUE_BURST_AC_HPP

namespace RegTest {

class BursterComponentBase {
  protected:
    virtual void tick_handler(int portNum) = 0;
    void burstOut_out(int portNum);
};

class SteadyComponentBase {
  protected:
    virtual void tick_handler(int portNum) = 0;
    void steadyOut_out(int portNum);
};

class RelayComponentBase {
  protected:
    virtual void relayIn_handler(int portNum) = 0;
    void relayOut_out(int portNum);
};

}  // namespace RegTest
#endif
