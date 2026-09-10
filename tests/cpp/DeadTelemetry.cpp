#include "DeadTelemetryComponentBaseStub.hpp"

namespace RegTest {

class DeadTelemetry : public DeadTelemetryComponentBase {
  protected:
    void updateIn_handler(int portNum) override;
    // A lifecycle hook, not a port handler: the FPP model generates the call to
    // it, so it is never reached from any input-port handler. Telemetry it emits
    // still counts as written for the whole component.
    void parametersLoaded();

  private:
    void report();
};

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
