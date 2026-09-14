# A rate group whose member is scheduled through a GUARDED port, so the cycle
# takes that member's mutex, and a second thread takes the same mutex through
# another guarded port. That member (shared) is a rate-group-mutexes finding;
# the member reached only by the rate group (lonely) is silent.
module T {
  port Work

  passive component Timer {
    output port cycleOut: Svc.Cycle
  }

  # Scheduled through a guarded port; a second thread also takes its mutex.
  passive component SharedMember {
    guarded input port schedIn: Svc.Sched
    guarded input port poke: Work
  }

  # Scheduled through a guarded port, but reached by nothing else -> silent.
  passive component LonelyMember {
    guarded input port schedIn: Svc.Sched
  }

  # A second thread that pokes SharedMember's guarded port.
  active component Poker {
    async input port wake: Work
    output port pokeOut: Work
  }

  instance timer: Timer base id 0x100
  instance driver: Svc.RateGroupDriver base id 0x200
  instance rateGroup: Svc.ActiveRateGroup base id 0x300 \
    queue size 10 \
    stack size 1024 \
    priority 30
  instance shared: SharedMember base id 0x400
  instance lonely: LonelyMember base id 0x500
  instance poker: Poker base id 0x600 \
    queue size 10 \
    stack size 1024 \
    priority 40

  topology RateGroupMutex {
    instance timer
    instance driver
    instance rateGroup
    instance shared
    instance lonely
    instance poker

    connections C {
      timer.cycleOut -> driver.CycleIn
      driver.CycleOut[0] -> rateGroup.CycleIn
      rateGroup.RateGroupMemberOut[0] -> shared.schedIn
      rateGroup.RateGroupMemberOut[1] -> lonely.schedIn
      poker.pokeOut -> shared.poke
    }
  }
}
