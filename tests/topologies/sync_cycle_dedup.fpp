# One real sync loop reached through several acyclic lead-ins must be reported
# ONCE, not once per lead-in. a<->b is the loop; c and d are lead-ins into it
# (d -> c -> a, c -> a). A second, independent loop e<->f proves distinct loops
# are NOT collapsed together. Analyzed permissively (every sync handler reaches
# its one output), so no C++ is needed.
module SC {
  port P

  passive component A {
    sync input port aIn: P
    output port aOut: P
  }
  passive component B {
    sync input port bIn: P
    output port bOut: P
  }
  passive component C {
    sync input port cIn: P
    output port cOut: P
  }
  passive component D {
    sync input port dIn: P
    output port dOut: P
  }
  passive component E {
    sync input port eIn: P
    output port eOut: P
  }
  passive component F {
    sync input port fIn: P
    output port fOut: P
  }

  instance a: A base id 0x100
  instance b: B base id 0x200
  instance c: C base id 0x300
  instance d: D base id 0x400
  instance e: E base id 0x500
  instance f: F base id 0x600

  topology SyncCycleDedup {
    instance a
    instance b
    instance c
    instance d
    instance e
    instance f

    connections Loops {
      a.aOut -> b.bIn      # loop a <-> b
      b.bOut -> a.aIn
      c.cOut -> a.aIn      # lead-in: c -> (loop)
      d.dOut -> c.cIn      # deeper lead-in: d -> c -> (loop)
      e.eOut -> f.fIn      # independent loop e <-> f
      f.fOut -> e.eIn
    }
  }
}
