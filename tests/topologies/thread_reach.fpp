# A driver thread reaching through one guarded component into a second, so a
# single thread of control acquires two guarded-port mutexes, nested.
#
# Expected: <thread:TR.drv> reaches alpha.gIn and beta.gIn, and acquires the
# alpha and beta mutexes.
module TR {
  port P
  active component Driver {
    async input port wake: P
    output port out: P
  }
  passive component Alpha {
    guarded input port gIn: P
    output port out: P
  }
  passive component Beta {
    guarded input port gIn: P
  }
  instance drv: Driver base id 0x100 \
    queue size 10 \
    stack size 1024 \
    priority 50
  instance alpha: Alpha base id 0x200
  instance beta: Beta base id 0x300
  topology Test {
    instance drv
    instance alpha
    instance beta
    connections C {
      drv.out -> alpha.gIn
      alpha.out -> beta.gIn
    }
  }
}
