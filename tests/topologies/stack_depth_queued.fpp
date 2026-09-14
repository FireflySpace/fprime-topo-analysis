# A queued component pumped by a rate group, whose async handler runs a deep
# synchronous chain (pump -> a -> b -> c -> d) inline on the pump thread's stack.
#
# The old stack-depth check rooted only at ACTIVE components, so this chain (5
# components) was invisible. Rooting at every origin - here the queued pump -
# surfaces it. The active rate group's own chain stops at the async hop into the
# pump, so only SD.pump is deep enough to report.
module SD {
  port P
  active component Rg {
    async input port wake: P
    output port sched: P
  }
  queued component Pump {
    async input port work: P
    output port out: P
  }
  passive component A {
    sync input port sin: P
    output port out: P
  }
  passive component B {
    sync input port sin: P
    output port out: P
  }
  passive component C {
    sync input port sin: P
    output port out: P
  }
  passive component D {
    sync input port sin: P
  }
  instance rg: Rg base id 0x100 \
    queue size 10 \
    stack size 4096 \
    priority 50
  instance pump: Pump base id 0x200 queue size 10
  instance a: A base id 0x300
  instance b: B base id 0x400
  instance c: C base id 0x500
  instance d: D base id 0x600
  topology Test {
    instance rg
    instance pump
    instance a
    instance b
    instance c
    instance d
    connections C {
      rg.sched -> pump.work
      pump.out -> a.sin
      a.out -> b.sin
      b.out -> c.sin
      c.out -> d.sin
    }
  }
}
