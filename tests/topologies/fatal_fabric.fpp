# The FATAL event fabric, exercising two checks against FatalFabric.cpp:
#
#  * fatal-path (transitive, FN fix): the FATAL emitter's Log dest is the SYNC
#    eventMgr, so the immediate-dest check sees no hazard. eventMgr forwards the
#    event as an Fw.Com packet (eventMgr -> relay -> pktQueue), and pktQueue's
#    comPacketQueueIn is async `drop`: the report can be discarded several hops
#    downstream. Only the FATAL emitter (fatalEmitter) triggers it; infoEmitter
#    (no FATAL) does not.
#
#  * stack-depth (FATAL severity gate, FP fix): eventMgr's fatalOut
#    (Svc.FatalEvent) is followed only for a FATAL-carrying chain. fatalEmitter's
#    chain extends through fatalHandler (depth 5); infoEmitter's is gated off
#    there, so it never reaches MIN_DEPTH and is not reported.
module RegTest {
  port P

  active component FatalEmitter {
    async input port schedIn: Svc.Sched
    output port logOut: Fw.Log
  }

  active component InfoEmitter {
    async input port schedIn: Svc.Sched
    output port logOut: Fw.Log
  }

  passive component EventMgr {
    sync input port LogRecv: Fw.Log
    output port fatalOut: Svc.FatalEvent
    output port comOut: Fw.Com
  }

  passive component FatalHandler {
    sync input port fatalReceive: Svc.FatalEvent
    output port nextOut: P
  }

  passive component Sink1 {
    sync input port dataIn: P
    output port out: P
  }

  passive component Sink2 {
    sync input port dataIn: P
  }

  passive component Relay {
    sync input port comIn: Fw.Com
    output port comOut2: Fw.Com
  }

  active component PacketQueue {
    async input port comPacketQueueIn: Fw.Com drop
  }

  instance fatalEmitter: FatalEmitter base id 0x100 queue size 10 stack size 1024 priority 50
  instance infoEmitter: InfoEmitter base id 0x200 queue size 10 stack size 1024 priority 50
  instance eventMgr: EventMgr base id 0x300
  instance fatalHandler: FatalHandler base id 0x400
  instance sink1: Sink1 base id 0x500
  instance sink2: Sink2 base id 0x600
  instance relay: Relay base id 0x700
  instance pktQueue: PacketQueue base id 0x800 queue size 10 stack size 1024 priority 40

  topology FatalFabric {
    instance fatalEmitter
    instance infoEmitter
    instance eventMgr
    instance fatalHandler
    instance sink1
    instance sink2
    instance relay
    instance pktQueue

    connections C {
      fatalEmitter.logOut -> eventMgr.LogRecv
      infoEmitter.logOut -> eventMgr.LogRecv
      eventMgr.fatalOut -> fatalHandler.fatalReceive
      eventMgr.comOut -> relay.comIn
      fatalHandler.nextOut -> sink1.dataIn
      sink1.out -> sink2.dataIn
      relay.comOut2 -> pktQueue.comPacketQueueIn
    }
  }
}
