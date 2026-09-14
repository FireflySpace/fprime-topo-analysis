#include "FatalFabricComponentBaseStub.hpp"

namespace RegTest {

class FatalEmitter : public FatalEmitterComponentBase {
  protected:
    void schedIn_handler(int portNum) override;
};
// Emits a FATAL event (event_severities -> {FATAL}) and sends it out the Log
// port. The FATAL provenance is what lets the stack-depth walk follow
// EventMgr's FatalAnnounce and the fatal-path check trace the com fabric.
void FatalEmitter::schedIn_handler(int portNum) {
    this->log_FATAL_CriticalFault(portNum);
    this->logOut_out(portNum);
}

class InfoEmitter : public InfoEmitterComponentBase {
  protected:
    void schedIn_handler(int portNum) override;
};
// Emits only ACTIVITY_HI - never FATAL - so its chain must stop at EventMgr's
// sync LogRecv, not splice on the fatalHandler frame.
void InfoEmitter::schedIn_handler(int portNum) {
    this->log_ACTIVITY_HI_Heartbeat(portNum);
    this->logOut_out(portNum);
}

class EventMgr : public EventMgrComponentBase {
  protected:
    void LogRecv_handler(int portNum) override;
};
// Announces the FATAL (sync) and forwards the event as an Fw.Com packet.
void EventMgr::LogRecv_handler(int portNum) {
    this->fatalOut_out(portNum);
    this->comOut_out(portNum);
}

class FatalHandler : public FatalHandlerComponentBase {
  protected:
    void fatalReceive_handler(int portNum) override;
};
void FatalHandler::fatalReceive_handler(int portNum) {
    this->nextOut_out(portNum);
}

class Sink1 : public Sink1ComponentBase {
  protected:
    void dataIn_handler(int portNum) override;
};
void Sink1::dataIn_handler(int portNum) {
    this->out_out(portNum);
}

class Sink2 : public Sink2ComponentBase {
  protected:
    void dataIn_handler(int portNum) override;
};
void Sink2::dataIn_handler(int) {}

class Relay : public RelayComponentBase {
  protected:
    void comIn_handler(int portNum) override;
};
void Relay::comIn_handler(int portNum) {
    this->comOut2_out(portNum);
}

class PacketQueue : public PacketQueueComponentBase {
  protected:
    void comPacketQueueIn_handler(int) override;
};
void PacketQueue::comPacketQueueIn_handler(int) {}

}  // namespace RegTest
