#ifndef WINDGIRD_FILE_GUARD_H
#define WINDGIRD_FILE_GUARD_H

#include <fltKernel.h>
#include "WindGirdKernelIoctl.h"

NTSTATUS WgFileGuardRegister(_In_ PDRIVER_OBJECT DriverObject, _Out_ PFLT_FILTER *Filter);
VOID WgFileGuardCleanup(VOID);
VOID WgFileGuardInitialize(VOID);
NTSTATUS WgFileGuardSetConfig(_In_reads_bytes_(InputLength) PVOID Buffer, _In_ ULONG InputLength);
NTSTATUS WgFileGuardResolve(_In_reads_bytes_(InputLength) PVOID Buffer, _In_ ULONG InputLength);
VOID WgFileGuardFillStats(_Inout_ PWG_STATS Stats);

#endif /* WINDGIRD_FILE_GUARD_H */
