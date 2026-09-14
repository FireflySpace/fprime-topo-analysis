# Exercises the merged unconnected-port check against test/cpp/PortGuard.cpp.
#
# portGuard.gIn_handler invokes four output ports, all left unconnected here:
#   alwaysOut   - called at the top level          -> asserts every call (ERROR)
#   maybeOut    - called only inside an if branch   -> reachable, not guaranteed (WARNING)
#   guardedOut  - called under isConnected_guardedOut_OutputPort -> correctly guarded
#   assertedOut - FW_ASSERT(isConnected_assertedOut...) then called -> the assert is
#                 the reboot trigger, not a guard, so unconnected is a defect (ERROR)
#
# The one unconnected-port check reports alwaysOut, assertedOut (ERROR) and maybeOut
# (WARNING); only guardedOut is excluded. gIn is reached by driver's thread.
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  passive component PortGuard {
    sync input port gIn: P
    output port alwaysOut: P
    output port maybeOut: P
    output port guardedOut: P
    output port assertedOut: P
  }

  instance driver: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance portGuard: PortGuard base id 0x200

  topology PortGuardTopo {
    instance driver
    instance portGuard

    connections C {
      driver.out -> portGuard.gIn
    }
  }
}
