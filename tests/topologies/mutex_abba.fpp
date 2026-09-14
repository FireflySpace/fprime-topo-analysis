# An ABBA deadlock through an explicit Os::Mutex and a guarded-port mutex
# (tests/cpp/MutexAbba.cpp). Two threads drive it in opposite orders:
#
#   d1 -> a.gIn (guarded)  -> a.toB -> b.sIn : holds a's guarded mutex, then
#                                              takes b's explicit m_lock
#   d2 -> b.tIn            -> b.toA -> a.gIn2 : holds b's explicit m_lock, then
#                                              takes a's guarded mutex
#
# Expected: a lock-order ABBA between a's guarded mutex and b's m_lock.
module RegTest {
  port P

  active component Driver {
    async input port wake: P
    output port out: P
  }

  passive component MutexA {
    guarded input port gIn: P
    guarded input port gIn2: P
    output port toB: P
  }

  passive component MutexB {
    sync input port sIn: P
    sync input port tIn: P
    output port toA: P
  }

  instance d1: Driver base id 0x100 queue size 10 stack size 1024 priority 50
  instance d2: Driver base id 0x200 queue size 10 stack size 1024 priority 50
  instance a: MutexA base id 0x300
  instance b: MutexB base id 0x400

  topology Test {
    instance d1
    instance d2
    instance a
    instance b

    connections C {
      d1.out -> a.gIn
      d2.out -> b.tIn
      a.toB -> b.sIn
      b.toA -> a.gIn2
    }
  }
}
