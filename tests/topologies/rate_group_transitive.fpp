# A guarded member reached TRANSITIVELY from the rate-group thread (rateGroup ->
# relay [sync] -> deep [guarded]), not as a direct Svc.Sched destination. The
# member-side of the rate-group-mutexes check must be transitive (symmetric with
# the already-transitive sharer side) to see it: the direct-only walk saw only
# relay (sync, not guarded) and missed deep entirely. deep's mutex is also taken
# by a second thread (poker), so it is a finding. Analyzed permissively.
module RGT {
  port Work

  passive component Timer { output port cycleOut: Svc.Cycle }

  # Scheduled directly by the rate group, but SYNC (takes no mutex); it forwards
  # into the guarded component, carrying the rate-group thread transitively.
  passive component Relay {
    sync input port schedIn: Svc.Sched
    output port workOut: Work
  }

  # Guarded, reached only two hops down - never a direct Svc.Sched destination.
  passive component Deep {
    guarded input port work: Work
    guarded input port poke: Work
  }

  # A second thread that also takes Deep's mutex.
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
  instance relay: Relay base id 0x400
  instance deep: Deep base id 0x500
  instance poker: Poker base id 0x600 \
    queue size 10 \
    stack size 1024 \
    priority 40

  topology RateGroupTransitive {
    instance timer
    instance driver
    instance rateGroup
    instance relay
    instance deep
    instance poker

    connections C {
      timer.cycleOut -> driver.CycleIn
      driver.CycleOut[0] -> rateGroup.CycleIn
      rateGroup.RateGroupMemberOut[0] -> relay.schedIn
      relay.workOut -> deep.work
      poker.pokeOut -> deep.poke
    }
  }
}
