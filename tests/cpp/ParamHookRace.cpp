#include "ParamHookRaceComponentBaseStub.hpp"

namespace RegTest {

class Tee : public TeeComponentBase {
  protected:
    void comRead_handler(U32 portNum, U32 data) override;
    void parameterUpdated(FwPrmIdType id) override;
    void parametersLoaded() override;

    Container m_container;  // plain member, no mutex/atomic - a race field
};

// The guarded com-read path mutates the container under the component mutex.
void Tee::comRead_handler(U32 portNum, U32 data) {
    m_container.setPriority(data);
}

// The parameter hook mutates the same container, but under m_paramLock (a
// different lock) on the command-dispatch thread - so it is not excluded by the
// guarded-port mutex the com-read path holds.
void Tee::parameterUpdated(FwPrmIdType id) {
    U32 valid;
    m_container.setPriority(this->paramGet_DP_PRIORITY(valid));
}

void Tee::parametersLoaded() {
    this->parameterUpdated(0);
}

}  // namespace RegTest
