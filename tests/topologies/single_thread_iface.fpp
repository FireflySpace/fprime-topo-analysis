# A single-caller contract declared on an INTERFACE port with a plain-# directive
# the fpp compiler ignores (only fprime-lint reads it). DataFramer imports Framer
# and so inherits the marked dataIn; two producer threads reach framer.dataIn,
# violating the contract -> ERROR. This mirrors Svc.Framer.dataIn, where marking
# the interface port must flag the importing framer.
module ST {
  port Data
  interface Framer {
    # fprime-lint single-thread
    sync input port dataIn: Data
  }
  active component Producer {
    async input port kick: Data
    output port out: Data
  }
  passive component DataFramer {
    import Framer
  }
  instance prodA: Producer base id 0x100 queue size 10 stack size 1024 priority 50
  instance prodB: Producer base id 0x200 queue size 10 stack size 1024 priority 60
  instance framer: DataFramer base id 0x300
  topology Test {
    instance prodA
    instance prodB
    instance framer
    connections C {
      prodA.out -> framer.dataIn
      prodB.out -> framer.dataIn
    }
  }
}
