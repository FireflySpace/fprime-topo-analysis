# A low-priority drain (sink, priority 10) fed by three producers that all
# outrank it, exercising the async-queue rework:
#
#  * burster (priority 90) drives its emit in a LOOP -> can sustain a burst above
#    the drain -> WARNING.
#  * steady (priority 80) emits once per message -> a bare priority ordering with
#    no sustained-rate evidence -> INFO (the FP the old check flagged WARNING).
#  * relay (passive) forwards driver's work (driver priority 70). Its own thread
#    is None, so the old check missed it; resolving the real enqueue thread
#    (driver, 70) surfaces the inversion at INFO -> the FN fix.
module RegTest {
  port D

  active component Sink {
    async input port dataIn: D
  }

  active component Burster {
    async input port tick: Svc.Sched
    output port burstOut: D
  }

  active component Steady {
    async input port tick: Svc.Sched
    output port steadyOut: D
  }

  active component Driver {
    async input port wake: Svc.Sched
    output port out: D
  }

  passive component Relay {
    sync input port relayIn: D
    output port relayOut: D
  }

  instance sink: Sink base id 0x100 queue size 10 stack size 1024 priority 10
  instance burster: Burster base id 0x200 queue size 10 stack size 1024 priority 90
  instance steady: Steady base id 0x300 queue size 10 stack size 1024 priority 80
  instance driver: Driver base id 0x400 queue size 10 stack size 1024 priority 70
  instance relay: Relay base id 0x500

  topology AsyncQueueBurst {
    instance sink
    instance burster
    instance steady
    instance driver
    instance relay

    connections C {
      burster.burstOut -> sink.dataIn
      steady.steadyOut -> sink.dataIn
      driver.out -> relay.relayIn
      relay.relayOut -> sink.dataIn
    }
  }
}
