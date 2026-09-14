# Regression for the parameter-hook data race the port model alone misses
# (tests/cpp/ParamHookRace.cpp). A guarded port and the parameterUpdated hook
# both touch one plain member (m_container) under different locks:
#
#   comRead (guarded input port)  - mutates m_container under the guarded-port
#                                   mutex, on the com-source thread
#   parameterUpdated (SET_DP_PRIORITY command -> hook) - mutates m_container
#                                   under m_paramLock, on the command thread
#
# Two threads, two different locks, one plain member -> a race. parameterUpdated
# is a framework hook, not a typed input port, so it is only seen once it is
# modeled as reached from the parameter-set command path.
module RegTest {
  port Data

  passive component ComSource {
    output port out: Data
  }

  passive component CmdSource {
    output port cmdOut: Fw.Cmd
  }

  passive component Tee {
    guarded input port comRead: Data

    command recv port CmdIn
    command reg port CmdReg
    command resp port CmdResp

    param get port prmGetOut
    param set port prmSetOut

    param DP_PRIORITY: U32 default 10
  }

  instance comSrc: ComSource base id 0x100
  instance cmdSrc: CmdSource base id 0x200
  instance tee: Tee base id 0x300

  topology Test {
    instance comSrc
    instance cmdSrc
    instance tee

    connections C {
      comSrc.out -> tee.comRead
      cmdSrc.cmdOut -> tee.CmdIn
    }
  }
}
