# A single full-expression that double-locks one mutex-backed Utils::Atomic
# (tests/cpp/AtomicReentrant.cpp). The second locked handle re-locks a
# non-recursive Os::Mutex the first still holds, so it self-deadlocks whenever
# the handler runs - no second thread required.
#
# Expected: an atomic re-lock self-deadlock on reent's m_state.
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  passive component Reent {
    sync input port run: P
  }

  instance driver: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance reent: Reent base id 0x200

  topology Test {
    instance driver
    instance reent

    connections C {
      driver.out -> reent.run
    }
  }
}
