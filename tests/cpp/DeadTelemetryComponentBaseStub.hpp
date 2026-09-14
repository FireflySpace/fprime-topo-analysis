// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
// Only the shapes the extractor recognizes matter: tlmWrite_<Channel> and
// log_<SEVERITY>_<Event> helpers, which name the channel/event they populate.
#ifndef DEAD_TELEMETRY_AC_HPP
#define DEAD_TELEMETRY_AC_HPP

namespace RegTest {

class DeadTelemetryComponentBase {
  protected:
    virtual void updateIn_handler(int portNum) = 0;

    // Generated telemetry writers. The extractor records the channel name from
    // the helper spelling; a declared channel with no writer is dead telemetry.
    void tlmWrite_Alive(int value);
    void tlmWrite_ViaHelper(int value);
    void tlmWrite_FromLifecycle(int value);  // written only in a lifecycle hook
    void tlmWrite_Dead(int value);  // declared, deliberately never called
    // Written only indirectly, through a member-function-pointer table (the
    // Svc::SystemResources per-core pattern): never called by name, so it is
    // dead unless the address-of reference counts as a write.
    void tlmWrite_ViaPointer(int value);

    // Generated event loggers. WARNING_HI must be recognized as the severity so
    // the event name is "Fired", not "HI_Fired" (a greedy split would misname it).
    void log_WARNING_HI_Fired(int code);
    void log_ACTIVITY_HI_LifecycleEvent(int code);  // emitted only in a hook
    void log_ACTIVITY_LO_NeverFires(int code);  // declared, never called

  public:
    // Emitted ONLY through a delegate/helper class that holds a back-pointer to
    // this component (the Svc::Ccsds::Cfdp TransactionRx -> m_cfdpManager pattern).
    // Public so the helper can reach them, as the real generated code exposes for
    // Engine/Transaction access. The emit's lexical class is the helper, so it is
    // credited to the wrong owner unless resolved through semantic_parent.
    void tlmWrite_ViaDelegate(int value);
    void log_WARNING_LO_DelegateEvent(int code);
};

}  // namespace RegTest
#endif
