# Exercises the input-tainted assert analyzer end to end against the C++ flow
# map built from tests/cpp/AssertTaint.cpp. Each handler is a different taint
# case: a command arg (cmd), a buffer payload read (byte-stream), a paramGet
# value (param), a buffer metadata accessor (NOT tainted), a name-collision
# field (NOT tainted), and a rate-group/framework assert (NOT tainted).
module RegTest {
  port P

  passive component AssertTaint {
    command recv port cmdIn
    command reg port cmdRegOut
    command resp port cmdResponseOut

    sync command RESET_MONITOR
    sync command PRIORITIZE

    sync input port dataIn: P
    sync input port frameIn: P
    sync input port configIn: P
    sync input port schedIn: P
  }

  passive component CommandSource {
    output port cmdOut: Fw.Cmd
  }

  instance assertTaint: AssertTaint base id 0x100
  instance cmdSource: CommandSource base id 0x200

  topology AssertTaintTopo {
    instance assertTaint
    instance cmdSource

    connections C {
      cmdSource.cmdOut -> assertTaint.cmdIn
    }
  }
}
