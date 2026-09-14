# A call made through a mutex-backed Utils::Atomic handle that reaches a guarded
# port (tests/cpp/AtomicHandle.cpp): the atomic's mutex is held while the guarded
# mutex is taken, so there is a lock-order edge from the atomic to the guard.
#
#   driver -> caller.run : holds m_state's mutex (the handle) across
#             caller.toGuard -> guardInst.gIn (guarded)   (atomic -> guarded)
#
# Expected: a lock-order edge whose holder is caller's Utils::Atomic mutex.
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  passive component AtomicCaller {
    sync input port run: P
    output port toGuard: P
  }

  passive component Guard {
    guarded input port gIn: P
  }

  instance driver: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance caller: AtomicCaller base id 0x200
  instance guardInst: Guard base id 0x300

  topology Test {
    instance driver
    instance caller
    instance guardInst

    connections C {
      driver.out -> caller.run
      caller.toGuard -> guardInst.gIn
    }
  }
}
