// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef UNCONN_ASYNC_AC_HPP
#define UNCONN_ASYNC_AC_HPP

namespace RegTest {

class MgrComponentBase {
  protected:
    virtual void liveIn_handler(int portNum) = 0;
    virtual void deadIn_handler(int portNum) = 0;
    void aliveOut_out(int portNum);
    void deadOut_out(int portNum);
};

}  // namespace RegTest
#endif
