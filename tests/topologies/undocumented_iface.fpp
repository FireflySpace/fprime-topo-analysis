# A topology whose Widget component has a deliberate mix of documented and
# undocumented interface elements across all four kinds (param, command,
# telemetry, event). Widget is instantiated twice to prove the finding is
# reported per component TYPE, not multiplied by instance count. CleanWidget is
# fully documented, so the check must stay silent on it.
module UDoc {
  port Data

  @ A component whose interface is only partly documented.
  active component Widget {
    command recv port cmdIn
    command reg port cmdRegOut
    command resp port cmdResponseOut
    telemetry port tlmOut
    event port eventOut
    text event port textEventOut
    time get port timeGetOut
    param get port prmGetOut
    param set port prmSetOut

    async input port kick: Data

    @ A well-documented gain parameter
    param DOCUMENTED_GAIN: U32

    param UNDOCUMENTED_OFFSET: U32

    @ Command the operator runs to reset the widget
    async command RESET

    async command RECALIBRATE

    @ Number of packets processed since boot
    telemetry packetsProcessed: U32

    telemetry droppedFrames: U32

    @ Emitted when the widget faults
    event WidgetFaulted(code: U32) severity warning high format "fault {}"

    event WidgetRecovered severity activity high format "recovered"
  }

  @ A fully documented component - the check must stay silent on it.
  passive component CleanWidget {
    telemetry port tlmOut
    time get port timeGetOut

    @ Health status word
    telemetry status: U32
  }

  instance widgetA: Widget base id 0x100 \
    queue size 10 stack size 1024 priority 50
  instance widgetB: Widget base id 0x200 \
    queue size 10 stack size 1024 priority 60
  instance clean: CleanWidget base id 0x300

  topology UndocumentedIface {
    instance widgetA
    instance widgetB
    instance clean
  }
}
