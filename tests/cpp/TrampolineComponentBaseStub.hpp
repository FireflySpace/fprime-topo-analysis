// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef TRAMPOLINE_AC_HPP
#define TRAMPOLINE_AC_HPP

namespace RegTest {

// A rate-group-style component: a sync input either runs the body directly or
// hands it to an internal queued port (the generated _internalInterfaceInvoke)
// so it runs on the component's own thread. The two are mode-exclusive.
class TrampolineComponentBase {
  protected:
    virtual void cycleIn_handler(int portNum) = 0;
    virtual void cycleInInternal_internalInterfaceHandler() = 0;
    void cycleInInternal_internalInterfaceInvoke();  // generated queued dispatch
    void out_out(int portNum);
};

}  // namespace RegTest
#endif
