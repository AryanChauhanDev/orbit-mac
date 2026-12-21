"""Read selected numeric IORegistry properties without spawning ioreg."""
import ctypes as C
from functools import lru_cache


class Devices:
    def __init__(self):
        io = C.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        cf = C.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        ptr, port = C.c_void_p, C.c_uint32

        def bind(fn, result, *inputs):
            fn.restype, fn.argtypes = result, inputs
            return fn

        self.match = bind(io.IOServiceMatching, ptr, C.c_char_p)
        self.services = bind(io.IOServiceGetMatchingServices, C.c_int, port, ptr, C.POINTER(port))
        self.next = bind(io.IOIteratorNext, port, port)
        self.release = bind(io.IOObjectRelease, C.c_int, port)
        self.property = bind(io.IORegistryEntryCreateCFProperty, ptr, port, ptr, ptr, port)
        self.drop = bind(cf.CFRelease, None, ptr)
        self.string = bind(cf.CFStringCreateWithCString, ptr, ptr, C.c_char_p, port)
        self.type = bind(cf.CFGetTypeID, C.c_ulong, ptr)
        self.dictionary = bind(cf.CFDictionaryGetTypeID, C.c_ulong)()
        self.number = bind(cf.CFNumberGetTypeID, C.c_ulong)()
        self.boolean = bind(cf.CFBooleanGetTypeID, C.c_ulong)()
        self.item = bind(cf.CFDictionaryGetValue, ptr, ptr, ptr)
        self.get_number = bind(cf.CFNumberGetValue, C.c_ubyte, ptr, C.c_long, ptr)
        self.get_bool = bind(cf.CFBooleanGetValue, C.c_ubyte, ptr)

    def read(self, device, key, field):
        name = self.string(None, key, 0x08000100)
        if not name:
            return None
        try:
            root = self.property(device, name, None, 0)
        finally:
            self.drop(name)
        if not root:
            return None
        try:
            obj = root
            if field:
                if self.type(root) != self.dictionary:
                    return None
                subkey = self.string(None, field, 0x08000100)
                if not subkey:
                    return None
                try:
                    obj = self.item(root, subkey)
                finally:
                    self.drop(subkey)
            if obj and self.type(obj) == self.boolean:
                return bool(self.get_bool(obj))
            if obj and self.type(obj) == self.number:
                value = C.c_int64()
                if self.get_number(obj, 4, C.byref(value)):  # kCFNumberSInt64Type
                    return value.value
        finally:
            self.drop(root)
        return None

    def rows(self, name, fields):
        iterator = C.c_uint32()
        match = self.match(name)
        if not match or self.services(0, match, C.byref(iterator)):
            return []
        rows = []
        try:
            while True:
                device = self.next(iterator)
                if not device:
                    break
                try:
                    rows.append({k:self.read(device, *pair) for k,pair in fields.items()})
                finally:
                    self.release(device)
        finally:
            self.release(iterator)
        return rows


@lru_cache(maxsize=1)
def registry():
    return Devices()


def sample():
    devices = registry()
    gpu = devices.rows(b"IOAccelerator", {"gpu":(b"PerformanceStatistics", b"Device Utilization %")})
    battery = devices.rows(b"AppleSmartBattery", {
        "battery":(b"CurrentCapacity", None), "external":(b"ExternalConnected", None),
        "mw":(b"PowerTelemetryData", b"SystemLoad")})
    disks = devices.rows(b"IOBlockStorageDriver", {
        "read":(b"Statistics", b"Bytes (Read)"), "write":(b"Statistics", b"Bytes (Write)")})
    result = {}
    for name, rows in (("gpu",gpu), ("battery",battery)):
        if len(rows) == 1:
            pct = rows[0][name]
            if type(pct) is int and 0 <= pct <= 100:
                result[name] = pct
    if len(battery) == 1:
        result["external"] = battery[0]["external"]
        watts = battery[0]["mw"]
        if type(watts) is int and 0 < watts < 1000000:
            result["system_w"] = watts / 1000
    for field in ("read","write"):
        if disks and all(type(d[field]) is int and d[field] >= 0 for d in disks):
            result[field] = sum(d[field] for d in disks)
    result["drivers"] = len(disks)
    return result
