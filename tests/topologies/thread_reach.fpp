# A driver thread reaching through one guarded component into a second, so a
# single thread of control acquires two guarded-port mutexes, nested.
#
# Expected: <thread:TR.drv> reaches guardA.gIn and guardB.gIn, and acquires the
# guardA and guardB mutexes.
module TR {
  port P
  active component Driver {
    async input port wake: P
    output port out: P
  }
  passive component GuardA {
    guarded input port gIn: P
    output port out: P
  }
  passive component GuardB {
    guarded input port gIn: P
  }
  instance drv: Driver base id 0x100 \
    queue size 10 \
    stack size 1024 \
    priority 50
  instance guardA: GuardA base id 0x200
  instance guardB: GuardB base id 0x300
  topology Test {
    instance drv
    instance guardA
    instance guardB
    connections C {
      drv.out -> guardA.gIn
      guardA.out -> guardB.gIn
    }
  }
}
