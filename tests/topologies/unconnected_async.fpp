# An active component with one CONNECTED async input (liveIn) and one UNCONNECTED
# async input (deadIn). deadIn's handler unconditionally invokes an unconnected
# output (deadOut). Because the component's thread is anchored at the connected
# liveIn, deadIn must NOT be seeded with the own thread - its handler never runs
# (nothing enqueues to it), so it is a disconnected-instance (INFO), not a false
# unconnected-port ERROR (the unconnected response-port audit case).
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  active component Mgr {
    async input port liveIn: P
    async input port deadIn: P
    output port aliveOut: P
    output port deadOut: P
  }

  passive component Sink {
    sync input port gIn: P
  }

  instance driver: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance mgr: Mgr base id 0x200 queue size 10 stack size 1024 priority 40
  instance sink: Sink base id 0x300

  topology UnconnAsync {
    instance driver
    instance mgr
    instance sink

    connections C {
      driver.out -> mgr.liveIn      # anchors mgr's thread at a live input
      mgr.aliveOut -> sink.gIn      # liveIn's handler drives a CONNECTED output
      # mgr.deadIn is unconnected; mgr.deadOut is unconnected
    }
  }
}
