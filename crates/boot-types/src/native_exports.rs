//! Explicit ABI-reviewed native exports. Ordinals match the supplied NT 6.1.7601
//! x64 reference. Non-x64 builds expose the same API through their platform ABI;
//! this is not a claim that Windows 7 shipped binaries for those architectures.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportTarget {
    Function(&'static str),
    Data(&'static str),
    Forwarder(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct NativeExport {
    pub name: &'static str,
    pub ordinal: u16,
    pub target: ExportTarget,
}

pub const NTOS_EXPORTS: &[NativeExport] = &[
    NativeExport {
        name: "KeAcquireInStackQueuedSpinLock",
        ordinal: 689,
        target: ExportTarget::Function("nt61_export_KeAcquireInStackQueuedSpinLock"),
    },
    NativeExport {
        name: "KeAcquireInStackQueuedSpinLockAtDpcLevel",
        ordinal: 690,
        target: ExportTarget::Function("nt61_export_KeAcquireInStackQueuedSpinLockAtDpcLevel"),
    },
    NativeExport {
        name: "KeAcquireSpinLockAtDpcLevel",
        ordinal: 696,
        target: ExportTarget::Function("nt61_export_KeAcquireSpinLockAtDpcLevel"),
    },
    NativeExport {
        name: "KeAcquireSpinLockRaiseToDpc",
        ordinal: 698,
        target: ExportTarget::Function("nt61_export_KeAcquireSpinLockRaiseToDpc"),
    },
    NativeExport {
        name: "KeBugCheck",
        ordinal: 712,
        target: ExportTarget::Function("nt61_export_KeBugCheck"),
    },
    NativeExport {
        name: "KeBugCheckEx",
        ordinal: 713,
        target: ExportTarget::Function("nt61_export_KeBugCheckEx"),
    },
    NativeExport {
        name: "KeQueryTimeIncrement",
        ordinal: 817,
        target: ExportTarget::Function("nt61_export_KeQueryTimeIncrement"),
    },
    NativeExport {
        name: "KeReleaseInStackQueuedSpinLock",
        ordinal: 833,
        target: ExportTarget::Function("nt61_export_KeReleaseInStackQueuedSpinLock"),
    },
    NativeExport {
        name: "KeReleaseInStackQueuedSpinLockFromDpcLevel",
        ordinal: 835,
        target: ExportTarget::Function("nt61_export_KeReleaseInStackQueuedSpinLockFromDpcLevel"),
    },
    NativeExport {
        name: "KeReleaseSpinLock",
        ordinal: 841,
        target: ExportTarget::Function("nt61_export_KeReleaseSpinLock"),
    },
    NativeExport {
        name: "KeReleaseSpinLockFromDpcLevel",
        ordinal: 843,
        target: ExportTarget::Function("nt61_export_KeReleaseSpinLockFromDpcLevel"),
    },
    NativeExport {
        name: "KeTryToAcquireSpinLockAtDpcLevel",
        ordinal: 897,
        target: ExportTarget::Function("nt61_export_KeTryToAcquireSpinLockAtDpcLevel"),
    },
    NativeExport {
        name: "MmGetPhysicalAddress",
        ordinal: 958,
        target: ExportTarget::Function("nt61_export_MmGetPhysicalAddress"),
    },
    NativeExport {
        name: "MmGetSystemRoutineAddress",
        ordinal: 960,
        target: ExportTarget::Function("nt61_export_MmGetSystemRoutineAddress"),
    },
    NativeExport {
        name: "PsGetCurrentProcessId",
        ordinal: 1222,
        target: ExportTarget::Function("nt61_export_PsGetCurrentProcessId"),
    },
    NativeExport {
        name: "PsGetCurrentThreadId",
        ordinal: 1227,
        target: ExportTarget::Function("nt61_export_PsGetCurrentThreadId"),
    },
    NativeExport {
        name: "PsGetVersion",
        ordinal: 1265,
        target: ExportTarget::Function("nt61_export_PsGetVersion"),
    },
    NativeExport {
        name: "RtlAddAccessAllowedAce",
        ordinal: 1316,
        target: ExportTarget::Function("nt61_export_RtlAddAccessAllowedAce"),
    },
    NativeExport {
        name: "RtlAppendStringToString",
        ordinal: 1326,
        target: ExportTarget::Function("nt61_export_RtlAppendStringToString"),
    },
    NativeExport {
        name: "RtlAppendUnicodeStringToString",
        ordinal: 1327,
        target: ExportTarget::Function("nt61_export_RtlAppendUnicodeStringToString"),
    },
    NativeExport {
        name: "RtlAppendUnicodeToString",
        ordinal: 1328,
        target: ExportTarget::Function("nt61_export_RtlAppendUnicodeToString"),
    },
    NativeExport {
        name: "RtlAreBitsClear",
        ordinal: 1331,
        target: ExportTarget::Function("nt61_export_RtlAreBitsClear"),
    },
    NativeExport {
        name: "RtlAreBitsSet",
        ordinal: 1332,
        target: ExportTarget::Function("nt61_export_RtlAreBitsSet"),
    },
    NativeExport {
        name: "RtlCharToInteger",
        ordinal: 1336,
        target: ExportTarget::Function("nt61_export_RtlCharToInteger"),
    },
    NativeExport {
        name: "RtlClearAllBits",
        ordinal: 1338,
        target: ExportTarget::Function("nt61_export_RtlClearAllBits"),
    },
    NativeExport {
        name: "RtlClearBit",
        ordinal: 1339,
        target: ExportTarget::Function("nt61_export_RtlClearBit"),
    },
    NativeExport {
        name: "RtlClearBits",
        ordinal: 1340,
        target: ExportTarget::Function("nt61_export_RtlClearBits"),
    },
    NativeExport {
        name: "RtlCompareMemory",
        ordinal: 1344,
        target: ExportTarget::Function("nt61_export_RtlCompareMemory"),
    },
    NativeExport {
        name: "RtlCompareMemoryUlong",
        ordinal: 1345,
        target: ExportTarget::Function("nt61_export_RtlCompareMemoryUlong"),
    },
    NativeExport {
        name: "RtlCompareString",
        ordinal: 1346,
        target: ExportTarget::Function("nt61_export_RtlCompareString"),
    },
    NativeExport {
        name: "RtlCompareUnicodeString",
        ordinal: 1347,
        target: ExportTarget::Function("nt61_export_RtlCompareUnicodeString"),
    },
    NativeExport {
        name: "RtlComputeCrc32",
        ordinal: 1351,
        target: ExportTarget::Function("nt61_export_RtlComputeCrc32"),
    },
    NativeExport {
        name: "RtlCopyMemory",
        ordinal: 1356,
        target: ExportTarget::Function("nt61_export_RtlCopyMemory"),
    },
    NativeExport {
        name: "RtlCopyString",
        ordinal: 1361,
        target: ExportTarget::Function("nt61_export_RtlCopyString"),
    },
    NativeExport {
        name: "RtlCopyUnicodeString",
        ordinal: 1362,
        target: ExportTarget::Function("nt61_export_RtlCopyUnicodeString"),
    },
    NativeExport {
        name: "RtlCreateAcl",
        ordinal: 1363,
        target: ExportTarget::Function("nt61_export_RtlCreateAcl"),
    },
    NativeExport {
        name: "RtlCreateSecurityDescriptor",
        ordinal: 1368,
        target: ExportTarget::Function("nt61_export_RtlCreateSecurityDescriptor"),
    },
    NativeExport {
        name: "RtlEqualString",
        ordinal: 1402,
        target: ExportTarget::Function("nt61_export_RtlEqualString"),
    },
    NativeExport {
        name: "RtlEqualUnicodeString",
        ordinal: 1403,
        target: ExportTarget::Function("nt61_export_RtlEqualUnicodeString"),
    },
    NativeExport {
        name: "RtlFillMemory",
        ordinal: 1409,
        target: ExportTarget::Function("nt61_export_RtlFillMemory"),
    },
    NativeExport {
        name: "RtlFindClearBits",
        ordinal: 1411,
        target: ExportTarget::Function("nt61_export_RtlFindClearBits"),
    },
    NativeExport {
        name: "RtlFindClearBitsAndSet",
        ordinal: 1412,
        target: ExportTarget::Function("nt61_export_RtlFindClearBitsAndSet"),
    },
    NativeExport {
        name: "RtlFindClearRuns",
        ordinal: 1413,
        target: ExportTarget::Function("nt61_export_RtlFindClearRuns"),
    },
    NativeExport {
        name: "RtlFindFirstRunClear",
        ordinal: 1415,
        target: ExportTarget::Function("nt61_export_RtlFindFirstRunClear"),
    },
    NativeExport {
        name: "RtlFindLastBackwardRunClear",
        ordinal: 1416,
        target: ExportTarget::Function("nt61_export_RtlFindLastBackwardRunClear"),
    },
    NativeExport {
        name: "RtlFindLeastSignificantBit",
        ordinal: 1417,
        target: ExportTarget::Function("nt61_export_RtlFindLeastSignificantBit"),
    },
    NativeExport {
        name: "RtlFindLongestRunClear",
        ordinal: 1418,
        target: ExportTarget::Function("nt61_export_RtlFindLongestRunClear"),
    },
    NativeExport {
        name: "RtlFindMostSignificantBit",
        ordinal: 1420,
        target: ExportTarget::Function("nt61_export_RtlFindMostSignificantBit"),
    },
    NativeExport {
        name: "RtlFindNextForwardRunClear",
        ordinal: 1421,
        target: ExportTarget::Function("nt61_export_RtlFindNextForwardRunClear"),
    },
    NativeExport {
        name: "RtlFindSetBits",
        ordinal: 1423,
        target: ExportTarget::Function("nt61_export_RtlFindSetBits"),
    },
    NativeExport {
        name: "RtlFindSetBitsAndClear",
        ordinal: 1424,
        target: ExportTarget::Function("nt61_export_RtlFindSetBitsAndClear"),
    },
    NativeExport {
        name: "RtlGUIDFromString",
        ordinal: 1433,
        target: ExportTarget::Function("nt61_export_RtlGUIDFromString"),
    },
    NativeExport {
        name: "RtlGetDaclSecurityDescriptor",
        ordinal: 1438,
        target: ExportTarget::Function("nt61_export_RtlGetDaclSecurityDescriptor"),
    },
    NativeExport {
        name: "RtlGetVersion",
        ordinal: 1455,
        target: ExportTarget::Function("nt61_export_RtlGetVersion"),
    },
    NativeExport {
        name: "RtlInitAnsiString",
        ordinal: 1462,
        target: ExportTarget::Function("nt61_export_RtlInitAnsiString"),
    },
    NativeExport {
        name: "RtlInitString",
        ordinal: 1466,
        target: ExportTarget::Function("nt61_export_RtlInitString"),
    },
    NativeExport {
        name: "RtlInitUnicodeString",
        ordinal: 1467,
        target: ExportTarget::Function("nt61_export_RtlInitUnicodeString"),
    },
    NativeExport {
        name: "RtlInitUnicodeStringEx",
        ordinal: 1468,
        target: ExportTarget::Function("nt61_export_RtlInitUnicodeStringEx"),
    },
    NativeExport {
        name: "RtlInitializeBitMap",
        ordinal: 1470,
        target: ExportTarget::Function("nt61_export_RtlInitializeBitMap"),
    },
    NativeExport {
        name: "RtlInitializeSid",
        ordinal: 1474,
        target: ExportTarget::Function("nt61_export_RtlInitializeSid"),
    },
    NativeExport {
        name: "RtlIntegerToChar",
        ordinal: 1483,
        target: ExportTarget::Function("nt61_export_RtlIntegerToChar"),
    },
    NativeExport {
        name: "RtlIntegerToUnicode",
        ordinal: 1484,
        target: ExportTarget::Function("nt61_export_RtlIntegerToUnicode"),
    },
    NativeExport {
        name: "RtlIntegerToUnicodeString",
        ordinal: 1485,
        target: ExportTarget::Function("nt61_export_RtlIntegerToUnicodeString"),
    },
    NativeExport {
        name: "RtlLengthSid",
        ordinal: 1516,
        target: ExportTarget::Function("nt61_export_RtlLengthSid"),
    },
    NativeExport {
        name: "RtlMoveMemory",
        ordinal: 1531,
        target: ExportTarget::Function("nt61_export_RtlMoveMemory"),
    },
    NativeExport {
        name: "RtlNumberOfClearBits",
        ordinal: 1540,
        target: ExportTarget::Function("nt61_export_RtlNumberOfClearBits"),
    },
    NativeExport {
        name: "RtlNumberOfSetBits",
        ordinal: 1541,
        target: ExportTarget::Function("nt61_export_RtlNumberOfSetBits"),
    },
    NativeExport {
        name: "RtlNumberOfSetBitsUlongPtr",
        ordinal: 1542,
        target: ExportTarget::Function("nt61_export_RtlNumberOfSetBitsUlongPtr"),
    },
    NativeExport {
        name: "RtlPrefixString",
        ordinal: 1551,
        target: ExportTarget::Function("nt61_export_RtlPrefixString"),
    },
    NativeExport {
        name: "RtlSecondsSince1970ToTime",
        ordinal: 1573,
        target: ExportTarget::Function("nt61_export_RtlSecondsSince1970ToTime"),
    },
    NativeExport {
        name: "RtlSecondsSince1980ToTime",
        ordinal: 1574,
        target: ExportTarget::Function("nt61_export_RtlSecondsSince1980ToTime"),
    },
    NativeExport {
        name: "RtlSetAllBits",
        ordinal: 1577,
        target: ExportTarget::Function("nt61_export_RtlSetAllBits"),
    },
    NativeExport {
        name: "RtlSetBit",
        ordinal: 1578,
        target: ExportTarget::Function("nt61_export_RtlSetBit"),
    },
    NativeExport {
        name: "RtlSetBits",
        ordinal: 1579,
        target: ExportTarget::Function("nt61_export_RtlSetBits"),
    },
    NativeExport {
        name: "RtlSetDaclSecurityDescriptor",
        ordinal: 1580,
        target: ExportTarget::Function("nt61_export_RtlSetDaclSecurityDescriptor"),
    },
    NativeExport {
        name: "RtlSubAuthoritySid",
        ordinal: 1592,
        target: ExportTarget::Function("nt61_export_RtlSubAuthoritySid"),
    },
    NativeExport {
        name: "RtlTestBit",
        ordinal: 1596,
        target: ExportTarget::Function("nt61_export_RtlTestBit"),
    },
    NativeExport {
        name: "RtlTimeToSecondsSince1970",
        ordinal: 1599,
        target: ExportTarget::Function("nt61_export_RtlTimeToSecondsSince1970"),
    },
    NativeExport {
        name: "RtlTimeToSecondsSince1980",
        ordinal: 1600,
        target: ExportTarget::Function("nt61_export_RtlTimeToSecondsSince1980"),
    },
    NativeExport {
        name: "RtlTimeToTimeFields",
        ordinal: 1601,
        target: ExportTarget::Function("nt61_export_RtlTimeToTimeFields"),
    },
    NativeExport {
        name: "RtlUnicodeStringToInteger",
        ordinal: 1614,
        target: ExportTarget::Function("nt61_export_RtlUnicodeStringToInteger"),
    },
    NativeExport {
        name: "RtlValidateUnicodeString",
        ordinal: 1638,
        target: ExportTarget::Function("nt61_export_RtlValidateUnicodeString"),
    },
    NativeExport {
        name: "RtlZeroMemory",
        ordinal: 1646,
        target: ExportTarget::Function("nt61_export_RtlZeroMemory"),
    },
    NativeExport {
        name: "_strnicmp",
        ordinal: 2008,
        target: ExportTarget::Function("nt61_export__strnicmp"),
    },
    NativeExport {
        name: "_wcsnicmp",
        ordinal: 2028,
        target: ExportTarget::Function("nt61_export__wcsnicmp"),
    },
    NativeExport {
        name: "strcat",
        ordinal: 2064,
        target: ExportTarget::Function("nt61_export_strcat"),
    },
    NativeExport {
        name: "strchr",
        ordinal: 2066,
        target: ExportTarget::Function("nt61_export_strchr"),
    },
    NativeExport {
        name: "strcmp",
        ordinal: 2067,
        target: ExportTarget::Function("nt61_export_strcmp"),
    },
    NativeExport {
        name: "strcpy",
        ordinal: 2068,
        target: ExportTarget::Function("nt61_export_strcpy"),
    },
    NativeExport {
        name: "strlen",
        ordinal: 2070,
        target: ExportTarget::Function("nt61_export_strlen"),
    },
    NativeExport {
        name: "strncat",
        ordinal: 2071,
        target: ExportTarget::Function("nt61_export_strncat"),
    },
    NativeExport {
        name: "strncmp",
        ordinal: 2073,
        target: ExportTarget::Function("nt61_export_strncmp"),
    },
    NativeExport {
        name: "strncpy",
        ordinal: 2074,
        target: ExportTarget::Function("nt61_export_strncpy"),
    },
    NativeExport {
        name: "strstr",
        ordinal: 2079,
        target: ExportTarget::Function("nt61_export_strstr"),
    },
    NativeExport {
        name: "tolower",
        ordinal: 2084,
        target: ExportTarget::Function("nt61_export_tolower"),
    },
    NativeExport {
        name: "wcschr",
        ordinal: 2095,
        target: ExportTarget::Function("nt61_export_wcschr"),
    },
    NativeExport {
        name: "wcsncpy",
        ordinal: 2104,
        target: ExportTarget::Function("nt61_export_wcsncpy"),
    },
    NativeExport {
        name: "wcsrchr",
        ordinal: 2107,
        target: ExportTarget::Function("nt61_export_wcsrchr"),
    },
    NativeExport {
        name: "wcsstr",
        ordinal: 2109,
        target: ExportTarget::Function("nt61_export_wcsstr"),
    },
];

pub const HAL_EXPORTS: &[NativeExport] = &[
    NativeExport {
        name: "HalGetBusDataByOffset",
        ordinal: 23,
        target: ExportTarget::Function("nt61_export_HalGetBusDataByOffset"),
    },
    NativeExport {
        name: "HalQueryRealTimeClock",
        ordinal: 46,
        target: ExportTarget::Function("nt61_export_HalQueryRealTimeClock"),
    },
    NativeExport {
        name: "HalSetBusDataByOffset",
        ordinal: 59,
        target: ExportTarget::Function("nt61_export_HalSetBusDataByOffset"),
    },
    NativeExport {
        name: "KeQueryPerformanceCounter",
        ordinal: 81,
        target: ExportTarget::Function("nt61_export_KeQueryPerformanceCounter"),
    },
    NativeExport {
        name: "KeStallExecutionProcessor",
        ordinal: 82,
        target: ExportTarget::Function("nt61_export_KeStallExecutionProcessor"),
    },
];
