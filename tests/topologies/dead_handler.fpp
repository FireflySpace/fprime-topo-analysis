# Regression for the dead-handler gate on the unconnected-port checks
# (test/cpp/DeadHandler.cpp).
#
# Both biquad handlers unconditionally call the unconnected getSourceSignal_out:
#   pushIn            - driven by driver.out (reachable)   -> a real crash, reported
#   getFilteredSignal - wired nowhere (dead handler)       -> never runs, NOT reported
#
# Models a filter component whose getFilteredSignal handler calls an unconnected
# port but is only ever driven through the push port. The gate is per-input-port,
# so only the reachable pushIn path is reported.
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  passive component Biquad {
    sync input port pushIn: P
    sync input port getFilteredSignal: P
    output port getSourceSignal: P
  }

  instance driver: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance biquad: Biquad base id 0x200

  topology DeadHandlerTopo {
    instance driver
    instance biquad

    connections C {
      driver.out -> biquad.pushIn
    }
  }
}
