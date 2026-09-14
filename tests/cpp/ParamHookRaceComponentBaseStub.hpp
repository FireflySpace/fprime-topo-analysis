// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
// A guarded port and the parameterUpdated hook both touch a plain
// (unsynchronized) member.
#ifndef PARAM_HOOK_RACE_AC_HPP
#define PARAM_HOOK_RACE_AC_HPP

namespace RegTest {

typedef unsigned int U32;
typedef unsigned int FwPrmIdType;

// A plain, unsynchronized member type (like Fw::DpContainer): a non-const method
// mutates it, so touching it from two threads without a common lock is a race.
class Container {
  public:
    void setPriority(U32 p);   // non-const: mutates the container
    U32 getPriority() const;
};

class TeeComponentBase {
  protected:
    // Guarded input port: runs under the component (guarded-port) mutex.
    virtual void comRead_handler(U32 portNum, U32 data) = 0;
    // Framework parameter hooks: not typed input ports. parameterUpdated is
    // reached from the SET_<PARAM> command path and runs under m_paramLock.
    virtual void parameterUpdated(FwPrmIdType id);
    virtual void parametersLoaded();
    U32 paramGet_DP_PRIORITY(U32& valid);
};

}  // namespace RegTest
#endif
