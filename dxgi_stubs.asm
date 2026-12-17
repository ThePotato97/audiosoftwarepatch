; Forwarding stubs: each export tail-jumps to the real System32 dxgi.dll function.
; Pointers are filled in by load_real_dxgi() in proxy.cpp.

EXPORT_STUB MACRO name
    EXTERN p_&name:QWORD
    PUBLIC stub_&name
stub_&name PROC
    jmp qword ptr [p_&name]
stub_&name ENDP
ENDM

.code
EXPORT_STUB ApplyCompatResolutionQuirking
EXPORT_STUB CompatString
EXPORT_STUB CompatValue
EXPORT_STUB DXGIDumpJournal
EXPORT_STUB PIXBeginCapture
EXPORT_STUB PIXEndCapture
EXPORT_STUB PIXGetCaptureState
EXPORT_STUB SetAppCompatStringPointer
EXPORT_STUB UpdateHMDEmulationStatus
EXPORT_STUB CreateDXGIFactory
EXPORT_STUB CreateDXGIFactory1
EXPORT_STUB CreateDXGIFactory2
EXPORT_STUB DXGID3D10CreateDevice
EXPORT_STUB DXGID3D10CreateLayeredDevice
EXPORT_STUB DXGID3D10GetLayeredDeviceSize
EXPORT_STUB DXGID3D10RegisterLayers
EXPORT_STUB DXGIDeclareAdapterRemovalSupport
EXPORT_STUB DXGIDisableVBlankVirtualization
EXPORT_STUB DXGIGetDebugInterface1
EXPORT_STUB DXGIReportAdapterConfiguration
END
