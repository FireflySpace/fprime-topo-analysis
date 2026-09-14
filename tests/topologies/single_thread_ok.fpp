# The same interface-marked single-thread contract as single_thread_iface.fpp,
# but only ONE producer thread reaches framer.dataIn, so the contract holds and the
# check is silent. Same source, different wiring - a contract can hold in one
# deployment and be violated in another.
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
  instance framer: DataFramer base id 0x300
  topology Test {
    instance prodA
    instance framer
    connections C {
      prodA.out -> framer.dataIn
    }
  }
}
