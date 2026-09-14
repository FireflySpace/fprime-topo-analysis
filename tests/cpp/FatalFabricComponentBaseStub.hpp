// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name and recognizes
// generated helper shapes by name: <port>_out invokers, log_<SEVERITY>_<Event>
// event loggers (the source of event_severities).
#ifndef FATAL_FABRIC_AC_HPP
#define FATAL_FABRIC_AC_HPP

namespace RegTest {

// Emits a FATAL event, then sends it out its Fw.Log port. Its event_severities
// therefore includes FATAL, which the stack-depth check uses to decide the chain
// may extend through EventMgr's FatalAnnounce, and the fatal-path check uses to
// trace the report along the com fabric.
class FatalEmitterComponentBase {
  protected:
    virtual void schedIn_handler(int portNum) = 0;
    void logOut_out(int portNum);
    void log_FATAL_CriticalFault(int code);
};

// Emits only a non-FATAL event. Its chain must NOT be extended through
// FatalAnnounce, and it is not a fatal-path emitter.
class InfoEmitterComponentBase {
  protected:
    virtual void schedIn_handler(int portNum) = 0;
    void logOut_out(int portNum);
    void log_ACTIVITY_HI_Heartbeat(int code);
};

// The event sink (like Svc.EventManager): receives events on a SYNC Log port,
// announces FATALs on a Svc.FatalEvent out-port, and forwards every event as an
// Fw.Com packet toward the downlink.
class EventMgrComponentBase {
  protected:
    virtual void LogRecv_handler(int portNum) = 0;
    void fatalOut_out(int portNum);
    void comOut_out(int portNum);
};

class FatalHandlerComponentBase {
  protected:
    virtual void fatalReceive_handler(int portNum) = 0;
    void nextOut_out(int portNum);
};

class Sink1ComponentBase {
  protected:
    virtual void dataIn_handler(int portNum) = 0;
    void out_out(int portNum);
};

class Sink2ComponentBase {
  protected:
    virtual void dataIn_handler(int portNum) = 0;
};

class RelayComponentBase {
  protected:
    virtual void comIn_handler(int portNum) = 0;
    void comOut2_out(int portNum);
};

class PacketQueueComponentBase {
  protected:
    virtual void comPacketQueueIn_handler(int portNum) = 0;
};

}  // namespace RegTest
#endif
