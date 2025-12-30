#!/usr/bin/env python3
"""
CLR Hosting Interfaces for DCOM

This module defines the COM interfaces needed for CLR hosting:
- ICLRMetaHost
- ICLRRuntimeInfo  
- ICorRuntimeHost
- _AppDomain
- _Assembly
- _MethodInfo

These are used to load and execute .NET assemblies in memory via DCOM.
"""

import struct
from impacket import uuid
from impacket.dcerpc.v5.ndr import NDRSTRUCT, NDRPOINTER, NDRUNION, NDRUniConformantArray
from impacket.dcerpc.v5.dtypes import LPWSTR, ULONG, LONG, GUID, DWORD, WSTR
from impacket.dcerpc.v5.dcomrt import INTERFACE, PMInterfacePointer, OBJREF_CUSTOM
from impacket.dcerpc.v5.dcom.oaut import IDispatch, DISPPARAMS, VARIANT, BSTR

# =============================================================================
# GUIDs
# =============================================================================

CLSID_CLRMetaHost = uuid.string_to_bin('9280188D-0E8E-4867-B30C-7FA83884E8DE')
CLSID_CorRuntimeHost = uuid.string_to_bin('CB2F6723-AB3A-11D2-9C40-00C04FA30A3E')

IID_ICLRMetaHost = uuid.string_to_bin('D332DB9E-B9B3-4125-8207-A14884F53216')
IID_ICLRRuntimeInfo = uuid.string_to_bin('BD39D1D2-BA2F-486A-89B0-B4B0CB466891')
IID_ICorRuntimeHost = uuid.string_to_bin('CB2F6722-AB3A-11D2-9C40-00C04FA30A3E')

IID_IUnknown = uuid.string_to_bin('00000000-0000-0000-C000-000000000046')
IID_IDispatch = uuid.string_to_bin('00020400-0000-0000-C000-000000000046')

# mscorlib interfaces
IID_AppDomain = uuid.string_to_bin('05F696DC-2B29-3663-AD8B-C4389CF2A713')
IID_Assembly = uuid.string_to_bin('17156360-2F1A-384A-BC52-FDE93C215C5B')  
IID_Type = uuid.string_to_bin('BCA8B44D-AAD6-3A86-8AB7-03349F4F2DA2')
IID_MethodInfo = uuid.string_to_bin('FFCC1B5D-ECB8-38DD-9B01-3DC8ABC2AA5F')
IID_Object = uuid.string_to_bin('65074F7F-63C0-304E-AF0A-D51741CB4A8D')

# =============================================================================
# VARIANT Types
# =============================================================================

VT_EMPTY = 0
VT_NULL = 1
VT_I2 = 2
VT_I4 = 3
VT_R4 = 4
VT_R8 = 5
VT_CY = 6
VT_DATE = 7
VT_BSTR = 8
VT_DISPATCH = 9
VT_ERROR = 10
VT_BOOL = 11
VT_VARIANT = 12
VT_UNKNOWN = 13
VT_DECIMAL = 14
VT_I1 = 16
VT_UI1 = 17
VT_UI2 = 18
VT_UI4 = 19
VT_I8 = 20
VT_UI8 = 21
VT_INT = 22
VT_UINT = 23
VT_VOID = 24
VT_HRESULT = 25
VT_PTR = 26
VT_SAFEARRAY = 27
VT_CARRAY = 28
VT_USERDEFINED = 29
VT_LPSTR = 30
VT_LPWSTR = 31
VT_RECORD = 36
VT_INT_PTR = 37
VT_UINT_PTR = 38
VT_ARRAY = 0x2000
VT_BYREF = 0x4000

# =============================================================================
# SAFEARRAY Structures
# =============================================================================

class SAFEARRAYBOUND(NDRSTRUCT):
    structure = (
        ('cElements', ULONG),
        ('lLbound', LONG),
    )

class SAFEARRAY(NDRSTRUCT):
    structure = (
        ('cDims', '<H'),
        ('fFeatures', '<H'),
        ('cbElements', '<L'),
        ('cLocks', '<L'),
        ('pvData', ':'),
    )

# SAFEARRAY Features
FADF_AUTO = 0x0001
FADF_STATIC = 0x0002
FADF_EMBEDDED = 0x0004
FADF_FIXEDSIZE = 0x0010
FADF_RECORD = 0x0020
FADF_HAVEIID = 0x0040
FADF_HAVEVARTYPE = 0x0080
FADF_BSTR = 0x0100
FADF_UNKNOWN = 0x0200
FADF_DISPATCH = 0x0400
FADF_VARIANT = 0x0800

# =============================================================================
# Helper Functions
# =============================================================================

def create_safearray_bytes(data: bytes) -> bytes:
    """
    Create SAFEARRAY containing byte array for NDR marshaling
    
    Structure (for 1-dimensional byte array):
    - cDims: USHORT = 1
    - fFeatures: USHORT = FADF_HAVEVARTYPE (0x80)
    - cbElements: ULONG = 1 (byte size)
    - cLocks: ULONG = 0
    - rgsabound[0].cElements: ULONG = data length
    - rgsabound[0].lLbound: LONG = 0
    - pvData: raw bytes
    """
    result = b''
    result += struct.pack('<H', 1)              # cDims
    result += struct.pack('<H', FADF_HAVEVARTYPE)  # fFeatures
    result += struct.pack('<L', 1)              # cbElements
    result += struct.pack('<L', 0)              # cLocks
    result += struct.pack('<L', len(data))      # rgsabound[0].cElements
    result += struct.pack('<l', 0)              # rgsabound[0].lLbound
    result += data                               # pvData
    return result


def create_variant(vt: int, value) -> bytes:
    """
    Create VARIANT structure
    
    Structure:
    - vt: VARTYPE (USHORT)
    - wReserved1-3: USHORT (padding)
    - data: depends on vt
    """
    result = b''
    result += struct.pack('<H', vt)
    result += struct.pack('<H', 0)  # wReserved1
    result += struct.pack('<H', 0)  # wReserved2
    result += struct.pack('<H', 0)  # wReserved3
    
    if vt == VT_NULL or vt == VT_EMPTY:
        result += b'\x00' * 8
    elif vt == VT_I4:
        result += struct.pack('<l', value)
        result += b'\x00' * 4
    elif vt == VT_BSTR:
        bstr = create_bstr(value)
        result += struct.pack('<Q', 0)  # pointer placeholder
        # BSTR data follows in separate buffer
    elif vt == VT_UNKNOWN or vt == VT_DISPATCH:
        result += struct.pack('<Q', 0)  # interface pointer
    elif vt == (VT_ARRAY | VT_UI1):
        # SAFEARRAY pointer
        result += struct.pack('<Q', 0)  # pointer placeholder
    else:
        result += b'\x00' * 8
        
    return result


def create_variant_null() -> bytes:
    """Create VT_NULL variant"""
    return create_variant(VT_NULL, None)


def create_variant_empty() -> bytes:
    """Create VT_EMPTY variant"""
    return create_variant(VT_EMPTY, None)


def create_bstr(s: str) -> bytes:
    """
    Create BSTR (Basic String)
    
    Structure:
    - Length prefix (4 bytes, in bytes not chars)
    - Unicode string data
    - Null terminator (2 bytes)
    """
    encoded = s.encode('utf-16-le')
    return struct.pack('<L', len(encoded)) + encoded + b'\x00\x00'


def parse_variant(data: bytes) -> tuple:
    """
    Parse VARIANT from bytes
    Returns (vt, value)
    """
    if len(data) < 16:
        return (VT_EMPTY, None)
        
    vt = struct.unpack('<H', data[0:2])[0]
    
    if vt == VT_NULL or vt == VT_EMPTY:
        return (vt, None)
    elif vt == VT_I4:
        value = struct.unpack('<l', data[8:12])[0]
        return (vt, value)
    elif vt == VT_BOOL:
        value = struct.unpack('<h', data[8:10])[0]
        return (vt, value != 0)
    else:
        return (vt, data[8:])


# =============================================================================
# ICLRMetaHost Interface
# =============================================================================

class ICLRMetaHost(INTERFACE):
    """
    ICLRMetaHost interface for CLR hosting
    
    VTable:
    0: QueryInterface
    1: AddRef
    2: Release
    3: GetRuntime
    4: GetVersionFromFile
    5: EnumerateInstalledRuntimes
    6: EnumerateLoadedRuntimes
    7: RequestRuntimeLoadedNotification
    8: QueryLegacyV2RuntimeBinding
    9: ExitProcess
    """
    _iid_ = IID_ICLRMetaHost
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_ICLRMetaHost


class ICLRRuntimeInfo(INTERFACE):
    """
    ICLRRuntimeInfo interface
    
    VTable:
    0: QueryInterface
    1: AddRef
    2: Release
    3: GetVersionString
    4: GetRuntimeDirectory
    5: IsLoaded
    6: LoadErrorString
    7: LoadLibrary
    8: GetProcAddress
    9: GetInterface  <-- We need this
    10: IsLoadable
    11: SetDefaultStartupFlags
    12: GetDefaultStartupFlags
    13: BindAsLegacyV2Runtime
    14: IsStarted
    """
    _iid_ = IID_ICLRRuntimeInfo
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_ICLRRuntimeInfo


class ICorRuntimeHost(INTERFACE):
    """
    ICorRuntimeHost interface
    
    VTable:
    0: QueryInterface
    1: AddRef
    2: Release
    3: CreateLogicalThreadState
    4: DeleteLogicalThreadState
    5: SwitchInLogicalThreadState
    6: SwitchOutLogicalThreadState
    7: LocksHeldByLogicalThread
    8: MapFile
    9: GetConfiguration
    10: Start  <-- We need this
    11: Stop
    12: CreateDomain
    13: GetDefaultDomain  <-- We need this
    14: EnumDomains
    15: NextDomain
    16: CloseEnum
    17: CreateDomainEx
    18: CreateDomainSetup
    19: CreateEvidence
    20: UnloadDomain
    21: CurrentDomain
    """
    _iid_ = IID_ICorRuntimeHost
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_ICorRuntimeHost


# =============================================================================
# _AppDomain Interface (mscorlib)
# =============================================================================

class AppDomain(INTERFACE):
    """
    _AppDomain interface from mscorlib
    
    This is the main interface for loading assemblies.
    Key methods:
    - Load_3(byte[]) -> _Assembly  (method 43)
    - Load(string) -> _Assembly
    
    Uses IDispatch-based calls via Invoke()
    """
    _iid_ = IID_AppDomain
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_AppDomain
        
    # DISPIDs for _AppDomain methods
    DISPID_LOAD_3 = 43  # Load_3(byte[])
    DISPID_GET_EVIDENCE = 8
    DISPID_FRIENDLYNAME = 1
    DISPID_BASEDIRECTORY = 2
    DISPID_DYNAMICDIRECTORY = 3


# =============================================================================
# _Assembly Interface (mscorlib)
# =============================================================================

class Assembly(INTERFACE):
    """
    _Assembly interface from mscorlib
    
    Key methods:
    - get_EntryPoint() -> _MethodInfo (property 17)
    - GetType(string) -> Type
    """
    _iid_ = IID_Assembly
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_Assembly
        
    # DISPIDs
    DISPID_ENTRYPOINT = 17
    DISPID_LOCATION = 5
    DISPID_FULLNAME = 7


# =============================================================================
# _MethodInfo Interface (mscorlib)
# =============================================================================

class MethodInfo(INTERFACE):
    """
    _MethodInfo interface from mscorlib
    
    Key methods:
    - Invoke_3(object, object[]) -> object (method 42)
    """
    _iid_ = IID_MethodInfo
    
    def __init__(self, interface):
        INTERFACE.__init__(self, interface)
        self._iid = IID_MethodInfo
        
    # DISPIDs
    DISPID_INVOKE_3 = 42
    DISPID_NAME = 1


# =============================================================================
# DCOM Request Builders
# =============================================================================

def build_QueryInterface_request(iid: bytes) -> bytes:
    """Build IUnknown::QueryInterface request"""
    return iid


def build_pakage_activation_request(clsid: bytes, iid: bytes) -> bytes:
    """Build request for remote DCOM activation"""
    request = b''
    # ORPCThis
    request += struct.pack('<L', 0)  # Version
    request += struct.pack('<L', 0)  # Flags
    request += struct.pack('<L', 0)  # Reserved1
    request += b'\x00' * 16  # CID (GUID)
    # Extensions
    request += struct.pack('<L', 0)  # Extensions count
    
    # Clsid
    request += clsid
    
    # IID
    request += iid
    
    return request


# =============================================================================
# High-Level CLR Operations
# =============================================================================

def create_assembly_load_params(assembly_bytes: bytes) -> bytes:
    """
    Create parameters for _AppDomain::Load_3 call
    
    This builds the NDR-encoded SAFEARRAY containing the assembly bytes
    wrapped in proper DISPPARAMS structure for IDispatch::Invoke
    """
    # Create SAFEARRAY for byte array
    sa = create_safearray_bytes(assembly_bytes)
    
    # Wrap in VARIANT
    variant = b''
    variant += struct.pack('<H', VT_ARRAY | VT_UI1)  # vt
    variant += struct.pack('<H', 0)  # wReserved1
    variant += struct.pack('<H', 0)  # wReserved2  
    variant += struct.pack('<H', 0)  # wReserved3
    
    # For SAFEARRAY, we need to include length prefix
    variant += struct.pack('<L', len(sa))
    variant += sa
    
    return variant


def create_invoke_params(obj_variant: bytes = None, args_variant: bytes = None) -> bytes:
    """
    Create parameters for _MethodInfo::Invoke_3 call
    
    Parameters:
    - obj: the object to invoke on (null for static)
    - args: object[] array of arguments
    """
    params = b''
    
    # Object (this) - VT_NULL for static methods
    if obj_variant is None:
        params += create_variant_null()
    else:
        params += obj_variant
        
    # Args array - empty for no-arg methods
    if args_variant is None:
        params += create_variant_null()
    else:
        params += args_variant
        
    return params
