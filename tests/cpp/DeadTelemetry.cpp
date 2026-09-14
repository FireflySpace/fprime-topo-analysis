#include "DeadTelemetryComponentBaseStub.hpp"

namespace RegTest {

// A delegate/helper class holding a back-pointer to the component (the CFDP
// TransactionRx -> m_cfdpManager pattern). It emits a channel and an event that
// the component itself never writes/logs directly. The emit's lexical class is
// DeadHelper, which is owned by no component, so the whole-component aggregate
// misses it - unless the emit is attributed to the DECLARING component resolved
// from the tlmWrite_/log_ member's semantic_parent (DeadTelemetryComponentBase).
class DeadHelper {
  public:
    void report(DeadTelemetryComponentBase* parent);
};

void DeadHelper::report(DeadTelemetryComponentBase* parent) {
    parent->tlmWrite_ViaDelegate(0);
    parent->log_WARNING_LO_DelegateEvent(0);
}

class DeadTelemetry : public DeadTelemetryComponentBase {
  protected:
    void updateIn_handler(int portNum) override;
    // A lifecycle hook, not a port handler: the FPP model generates the call to
    // it, so it is never reached from any input-port handler. Telemetry it emits
    // still counts as written for the whole component.
    void parametersLoaded();

  private:
    void report();
    // Registers per-channel writers in a function-pointer table, then would call
    // them indirectly - the Svc::SystemResources pattern. The channel is never
    // named at a call site, only via &...::tlmWrite_ViaPointer.
    typedef void (DeadTelemetry::*TlmFn)(int);
    void setup();
    TlmFn m_tlm_functions[1];
};

void DeadTelemetry::setup() {
    this->m_tlm_functions[0] = &DeadTelemetry::tlmWrite_ViaPointer;
}

// Emits a channel and an event no port handler ever reaches. The dead-telemetry
// check must count these via the component-level aggregate, not per handler.
void DeadTelemetry::parametersLoaded() {
    this->tlmWrite_FromLifecycle(0);
    this->log_ACTIVITY_HI_LifecycleEvent(0);
}

// A channel written only through a helper must still count as written: the
// extractor unions tlm_writes across the whole call closure, like ports.
void DeadTelemetry::report() {
    this->tlmWrite_ViaHelper(1);
}

// Writes Alive directly and ViaHelper transitively, and fires the Fired event.
// Leaves the declared Dead channel and NeverFires event untouched - those are
// the dead ones the check should flag.
void DeadTelemetry::updateIn_handler(int portNum) {
    this->tlmWrite_Alive(portNum);
    this->report();
    this->log_WARNING_HI_Fired(portNum);
}

}  // namespace RegTest
