"""Explicit local C ABI example. Pass the built DLL/.so/.dylib path as argv[1]."""
import ctypes
import json
import sys

library = ctypes.CDLL(sys.argv[1])
library.mitnc_check_local.argtypes = [ctypes.c_uint32]
library.mitnc_check_local.restype = ctypes.c_int32
library.mitnc_last_decision_json.argtypes = []
library.mitnc_last_decision_json.restype = ctypes.c_char_p
result = library.mitnc_check_local(0)
print(json.loads(library.mitnc_last_decision_json()))
raise SystemExit(0 if result == 0 else (77 if result == 77 else 1))

