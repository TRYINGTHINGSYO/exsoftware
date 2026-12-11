"""Read-only WFP access check for the ordinary Windows test token."""
import ctypes as c
from ctypes import wintypes as w
import json

api=c.WinDLL("fwpuclnt")
methods = {
    "FwpmEngineOpen0": (w.LPCWSTR, w.DWORD, c.c_void_p, c.c_void_p, c.POINTER(w.HANDLE)),
    "FwpmEngineClose0": (w.HANDLE,),
    "FwpmNetEventCreateEnumHandle0": (w.HANDLE, c.c_void_p, c.POINTER(w.HANDLE)),
    "FwpmNetEventDestroyEnumHandle0": (w.HANDLE, w.HANDLE),
    "FwpmNetEventSubscribe0": (w.HANDLE, c.c_void_p, c.c_void_p, c.c_void_p, c.POINTER(w.HANDLE)),
    "FwpmNetEventUnsubscribe0": (w.HANDLE, w.HANDLE),
}
for name, args in methods.items():
    f=getattr(api,name)
    f.argtypes=args
    f.restype=w.DWORD
out={"is_user_admin": bool(c.WinDLL("shell32").IsUserAnAdmin())}
engine=w.HANDLE()
out["open"]=api.FwpmEngineOpen0(None,10,None,None,c.byref(engine))
if out["open"]==0:
    enum=w.HANDLE()
    out["enum"]=api.FwpmNetEventCreateEnumHandle0(engine,None,c.byref(enum))
    if out["enum"]==0:
        api.FwpmNetEventDestroyEnumHandle0(engine,enum)
    # A zero-filled subscription uses no template, flags or session key.
    class Subscription(c.Structure):
        _fields_=[("template",c.c_void_p),("flags",w.DWORD),("session_key",c.c_ubyte*16)]
    callback=c.WINFUNCTYPE(None,c.c_void_p,c.c_void_p)(lambda *_: None)
    subscription=w.HANDLE()
    out["subscribe"]=api.FwpmNetEventSubscribe0(engine,c.byref(Subscription()),callback,None,c.byref(subscription))
    if out["subscribe"]==0:
        api.FwpmNetEventUnsubscribe0(engine,subscription)
    api.FwpmEngineClose0(engine)
print(json.dumps(out))
