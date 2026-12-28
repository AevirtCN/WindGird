/*
 * WindGird 内核文件删除拦截（Minifilter）
 *
 * 挂接 IRP_MJ_SET_INFORMATION，在 FileDispositionInformation / FileDispositionInformationEx
 * 真正删除文件之前分析路径与进程：
 *   - 只处理用户态下发的受保护目录（NT 设备路径前缀）；
 *   - 普通资源管理器单文件删除直接放行；
 *   - 非资源管理器程序删除受保护目录中的文件，或任意进程在 1 秒内删除达到阈值，
 *     先阻塞该 IRP，把请求通过事件队列交用户态弹窗询问；用户点允许才放行，超时或拒绝则返回 ACCESS_DENIED。
 *
 * 所有请求等待都有超时上限，用户态未运行时不会永久卡住系统调用。
 */

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "WindGirdFileGuard.h"

/* PsGetProcessImageFileName 由 ntoskrnl 导出，但 WDK 头文件未公开声明。 */
PCHAR PsGetProcessImageFileName(_In_ PEPROCESS Process);

#define WG_PENDING_MAX       16
#define WG_PROC_MAX          128
#define WG_WAIT_MAX_MS       30000
#define WG_ALLOW_TTL_MAX_MS  30000
#define WG_DENY_TTL_MAX_MS   30000

/* WindGirdKernel.c 中共享的环形事件队列与卸载清理入口。 */
VOID WgPushEvent(_In_ ULONG Type, _In_ ULONG ProcessId, _In_ ULONG ParentProcessId,
                 _In_opt_ PCUNICODE_STRING ImageName, _In_ ULONG Reserved);
VOID WgKernelCleanup(VOID);

typedef struct _WG_PROC_TRACK {
    ULONG Pid;
    BOOLEAN Used;
    BOOLEAN PromptPending;
    ULONGLONG WindowStart;
    ULONG Count;
    ULONGLONG AllowUntil;
    ULONGLONG DenyUntil;
    ULONGLONG LastSeen;
} WG_PROC_TRACK;

typedef struct _WG_PENDING_SLOT {
    KEVENT Done;
    volatile LONG InUse;
    ULONG Id;
    volatile LONG Allow;
    ULONG Pid;
    ULONGLONG Created;
} WG_PENDING_SLOT;

typedef struct _WG_POLICY_SNAPSHOT {
    ULONG Enabled;
    ULONG BurstThreshold;
    ULONG WindowMs;
    ULONG WaitTimeoutMs;
    ULONG AllowTtlMs;
    ULONG DenyTtlMs;
    ULONG AllowedPid;
} WG_POLICY_SNAPSHOT;

static WG_GUARD_CONFIG g_Config;
static KSPIN_LOCK g_ConfigLock;
static volatile LONG g_Enabled = 0;

static KSPIN_LOCK g_ProcLock;
static WG_PROC_TRACK g_Procs[WG_PROC_MAX];

static KSPIN_LOCK g_PendingLock;
static WG_PENDING_SLOT g_Pending[WG_PENDING_MAX];
static volatile LONG g_NextRequestId = 1;

static volatile LONG g_Checks = 0;
static volatile LONG g_Prompts = 0;
static volatile LONG g_Allowed = 0;
static volatile LONG g_Blocked = 0;

static PFLT_FILTER g_Filter = NULL;
static BOOLEAN g_FilterStarted = FALSE;
static BOOLEAN g_Initialized = FALSE;

static FORCEINLINE ULONGLONG WgNow(VOID)
{
    return (ULONGLONG)KeQueryInterruptTime();
}

static BOOLEAN WgNameEqualsProcess(_In_opt_ PCHAR Name, _In_z_ const CHAR *Target)
{
    ULONG i;
    if (Name == NULL) {
        return FALSE;
    }
    for (i = 0; Target[i] != 0; i++) {
        CHAR c = Name[i];
        if (c >= 'A' && c <= 'Z') {
            c = (CHAR)(c + ('a' - 'A'));
        }
        if (c != Target[i]) {
            return FALSE;
        }
    }
    return Name[i] == 0;
}

static BOOLEAN WgPathStartsWith(_In_ const UNICODE_STRING *Path, _In_z_ const WCHAR *Root)
{
    ULONG rootLen = 0;
    ULONG pathLen;
    ULONG i;

    if (Path == NULL || Path->Buffer == NULL || Root == NULL || Root[0] == 0) {
        return FALSE;
    }
    while (Root[rootLen] != 0) {
        rootLen++;
    }
    pathLen = Path->Length / sizeof(WCHAR);
    if (pathLen < rootLen) {
        return FALSE;
    }
    for (i = 0; i < rootLen; i++) {
        WCHAR a = Path->Buffer[i];
        WCHAR b = Root[i];
        if (a >= L'a' && a <= L'z') a = (WCHAR)(a - ('a' - 'A'));
        if (b >= L'a' && b <= L'z') b = (WCHAR)(b - ('a' - 'A'));
        if (a != b) {
            return FALSE;
        }
    }
    if (pathLen == rootLen) {
        return TRUE;
    }
    if (Root[rootLen - 1] == L'\\') {
        return TRUE;
    }
    return Path->Buffer[rootLen] == L'\\';
}

static BOOLEAN WgMatchProtectedPathLocked(_In_ const UNICODE_STRING *Path)
{
    ULONG i;
    for (i = 0; i < g_Config.RootCount && i < WG_GUARD_MAX_ROOTS; i++) {
        if (g_Config.Roots[i][0] != 0 && WgPathStartsWith(Path, g_Config.Roots[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN WgSnapshotPolicyForPath(_In_ const UNICODE_STRING *Path, _Out_ WG_POLICY_SNAPSHOT *Policy)
{
    KIRQL oldIrql;
    BOOLEAN match = FALSE;

    RtlZeroMemory(Policy, sizeof(*Policy));
    KeAcquireSpinLock(&g_ConfigLock, &oldIrql);
    Policy->Enabled = g_Config.Enabled;
    Policy->BurstThreshold = g_Config.BurstThreshold;
    Policy->WindowMs = g_Config.WindowMs;
    Policy->WaitTimeoutMs = g_Config.WaitTimeoutMs;
    Policy->AllowTtlMs = g_Config.AllowTtlMs;
    Policy->DenyTtlMs = g_Config.DenyTtlMs;
    Policy->AllowedPid = g_Config.AllowedPid;
    if (Policy->Enabled != 0) {
        match = WgMatchProtectedPathLocked(Path);
    }
    KeReleaseSpinLock(&g_ConfigLock, oldIrql);
    return match;
}

static WG_PROC_TRACK *WgFindProcTrackLocked(_In_ ULONG Pid, _In_ ULONGLONG Now, _In_ BOOLEAN Create)
{
    ULONG i;
    WG_PROC_TRACK *freeSlot = NULL;
    WG_PROC_TRACK *oldest = NULL;

    for (i = 0; i < WG_PROC_MAX; i++) {
        WG_PROC_TRACK *t = &g_Procs[i];
        if (t->Used && t->Pid == Pid) {
            return t;
        }
        if (!t->Used && freeSlot == NULL) {
            freeSlot = t;
        }
        if (t->Used && (oldest == NULL || t->LastSeen < oldest->LastSeen)) {
            oldest = t;
        }
    }
    if (!Create) {
        return NULL;
    }
    if (freeSlot == NULL) {
        freeSlot = oldest;
    }
    if (freeSlot == NULL) {
        return NULL;
    }
    RtlZeroMemory(freeSlot, sizeof(*freeSlot));
    freeSlot->Used = TRUE;
    freeSlot->Pid = Pid;
    freeSlot->WindowStart = Now;
    freeSlot->LastSeen = Now;
    return freeSlot;
}

static VOID WgResetProcTracking(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProcLock, &oldIrql);
    RtlZeroMemory(g_Procs, sizeof(g_Procs));
    KeReleaseSpinLock(&g_ProcLock, oldIrql);
}

static VOID WgSignalAllPending(_In_ LONG Allow)
{
    KIRQL oldIrql;
    ULONG i;
    KeAcquireSpinLock(&g_PendingLock, &oldIrql);
    for (i = 0; i < WG_PENDING_MAX; i++) {
        if (InterlockedCompareExchange(&g_Pending[i].InUse, 1, 1) != 0) {
            InterlockedExchange(&g_Pending[i].Allow, Allow);
            KeSetEvent(&g_Pending[i].Done, IO_NO_INCREMENT, FALSE);
        }
    }
    KeReleaseSpinLock(&g_PendingLock, oldIrql);
}

VOID WgFileGuardInitialize(VOID)
{
    ULONG i;
    if (g_Initialized) {
        return;
    }
    KeInitializeSpinLock(&g_ConfigLock);
    KeInitializeSpinLock(&g_ProcLock);
    KeInitializeSpinLock(&g_PendingLock);
    RtlZeroMemory(&g_Config, sizeof(g_Config));
    RtlZeroMemory(g_Procs, sizeof(g_Procs));
    RtlZeroMemory(g_Pending, sizeof(g_Pending));
    for (i = 0; i < WG_PENDING_MAX; i++) {
        KeInitializeEvent(&g_Pending[i].Done, NotificationEvent, FALSE);
        g_Pending[i].InUse = 0;
        g_Pending[i].Allow = -1;
    }
    g_Initialized = TRUE;
}

VOID WgFileGuardCleanup(VOID)
{
    if (!g_Initialized) {
        return;
    }
    InterlockedExchange(&g_Enabled, 0);
    WgSignalAllPending(0);
    WgResetProcTracking();
}

NTSTATUS WgFileGuardSetConfig(_In_reads_bytes_(InputLength) PVOID Buffer, _In_ ULONG InputLength)
{
    PWG_GUARD_CONFIG in = (PWG_GUARD_CONFIG)Buffer;
    WG_GUARD_CONFIG tmp;
    KIRQL oldIrql;
    ULONG i;

    if (!g_Initialized) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (Buffer == NULL || InputLength < sizeof(WG_GUARD_CONFIG)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (in->Size != sizeof(WG_GUARD_CONFIG) || in->RootCount > WG_GUARD_MAX_ROOTS) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&tmp, sizeof(tmp));
    RtlCopyMemory(&tmp, in, sizeof(tmp));
    tmp.Enabled = tmp.Enabled ? 1 : 0;
    if (tmp.BurstThreshold == 0 || tmp.BurstThreshold > 1000) tmp.BurstThreshold = 20;
    if (tmp.WindowMs < 100 || tmp.WindowMs > 10000) tmp.WindowMs = 1000;
    if (tmp.WaitTimeoutMs < 1000 || tmp.WaitTimeoutMs > WG_WAIT_MAX_MS) tmp.WaitTimeoutMs = 18000;
    if (tmp.AllowTtlMs > WG_ALLOW_TTL_MAX_MS) tmp.AllowTtlMs = WG_ALLOW_TTL_MAX_MS;
    if (tmp.DenyTtlMs > WG_DENY_TTL_MAX_MS) tmp.DenyTtlMs = WG_DENY_TTL_MAX_MS;
    for (i = 0; i < WG_GUARD_MAX_ROOTS; i++) {
        tmp.Roots[i][WG_MAX_PATH - 1] = 0;
    }

    KeAcquireSpinLock(&g_ConfigLock, &oldIrql);
    RtlCopyMemory(&g_Config, &tmp, sizeof(g_Config));
    InterlockedExchange(&g_Enabled, (LONG)tmp.Enabled);
    KeReleaseSpinLock(&g_ConfigLock, oldIrql);

    WgResetProcTracking();
    if (!tmp.Enabled) {
        WgSignalAllPending(0);
    }
    DbgPrint("WindGirdKernel: file guard config enabled=%u roots=%u burst=%u wait=%u\n",
             tmp.Enabled, tmp.RootCount, tmp.BurstThreshold, tmp.WaitTimeoutMs);
    return STATUS_SUCCESS;
}

NTSTATUS WgFileGuardResolve(_In_reads_bytes_(InputLength) PVOID Buffer, _In_ ULONG InputLength)
{
    PWG_DELETE_DECISION decision = (PWG_DELETE_DECISION)Buffer;
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN found = FALSE;

    if (!g_Initialized) {
        return STATUS_DEVICE_NOT_READY;
    }
    if (Buffer == NULL || InputLength < sizeof(WG_DELETE_DECISION)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (decision->Size != sizeof(WG_DELETE_DECISION) || decision->RequestId == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&g_PendingLock, &oldIrql);
    for (i = 0; i < WG_PENDING_MAX; i++) {
        WG_PENDING_SLOT *slot = &g_Pending[i];
        if (InterlockedCompareExchange(&slot->InUse, 1, 1) != 0 && slot->Id == decision->RequestId) {
            InterlockedExchange(&slot->Allow, decision->Allow ? 1 : 0);
            KeSetEvent(&slot->Done, IO_NO_INCREMENT, FALSE);
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_PendingLock, oldIrql);
    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

VOID WgFileGuardFillStats(_Inout_ PWG_STATS Stats)
{
    if (Stats == NULL) {
        return;
    }
    Stats->GuardEnabled = (ULONG)InterlockedCompareExchange(&g_Enabled, 0, 0);
    Stats->DeleteChecks = (ULONG)InterlockedCompareExchange(&g_Checks, 0, 0);
    Stats->DeletePrompts = (ULONG)InterlockedCompareExchange(&g_Prompts, 0, 0);
    Stats->DeleteAllowed = (ULONG)InterlockedCompareExchange(&g_Allowed, 0, 0);
    Stats->DeleteBlocked = (ULONG)InterlockedCompareExchange(&g_Blocked, 0, 0);
}

static FLT_PREOP_CALLBACK_STATUS
WgFileGuardPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass = FileDispositionInformation;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    WG_POLICY_SNAPSHOT policy;
    ULONG pid;
    PCHAR imageName;
    BOOLEAN isExplorer;
    ULONGLONG now;
    KIRQL oldIrql;
    WG_PROC_TRACK *track = NULL;
    BOOLEAN mustPrompt = FALSE;
    BOOLEAN denyNow = FALSE;
    BOOLEAN allowNow = FALSE;
    ULONG burstCount = 0;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (!g_Initialized || InterlockedCompareExchange(&g_Enabled, 0, 0) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data == NULL || Data->Iopb == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (Data->Iopb->MajorFunction == IRP_MJ_CREATE) {
        if ((Data->Iopb->Parameters.Create.Options & FILE_DELETE_ON_CLOSE) == 0) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    } else if (Data->Iopb->MajorFunction == IRP_MJ_SET_INFORMATION) {
        infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
        if (infoClass != FileDispositionInformation && (ULONG)infoClass != 64) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    } else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!WgSnapshotPolicyForPath(&nameInfo->Name, &policy)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    imageName = PsGetProcessImageFileName(PsGetCurrentProcess());

    /* 系统进程与 WindGird 自身直接放行。 */
    if (pid <= 4 || pid == policy.AllowedPid || WgNameEqualsProcess(imageName, "windgird.exe")) {
        InterlockedIncrement(&g_Checks);
        InterlockedIncrement(&g_Allowed);
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    isExplorer = WgNameEqualsProcess(imageName, "explorer.exe");
    now = WgNow();

    KeAcquireSpinLock(&g_ProcLock, &oldIrql);
    track = WgFindProcTrackLocked(pid, now, TRUE);
    if (track != NULL) {
        ULONGLONG windowUnits = (ULONGLONG)policy.WindowMs * 10000ULL;
        if (track->WindowStart == 0 || now - track->WindowStart >= windowUnits) {
            track->WindowStart = now;
            track->Count = 0;
        }
        if (track->Count < 0xFFFFFFFFu) {
            track->Count++;
        }
        track->LastSeen = now;
        burstCount = track->Count;

        if (now < track->DenyUntil) {
            denyNow = TRUE;
        } else if (now < track->AllowUntil) {
            allowNow = TRUE;
        } else if (track->PromptPending) {
            /* 同一进程已有另一个删除请求在等待用户确认：先挡住并发的后续删除。 */
            denyNow = TRUE;
        } else if (track->Count >= policy.BurstThreshold || !isExplorer) {
            track->PromptPending = TRUE;
            mustPrompt = TRUE;
        } else {
            allowNow = TRUE;
        }
    } else {
        /* 跟踪表耗尽时保持保守：直接拒绝并计数。 */
        denyNow = TRUE;
    }
    KeReleaseSpinLock(&g_ProcLock, oldIrql);

    InterlockedIncrement(&g_Checks);

    if (denyNow) {
        InterlockedIncrement(&g_Blocked);
        FltReleaseFileNameInformation(nameInfo);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    if (allowNow) {
        InterlockedIncrement(&g_Allowed);
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (mustPrompt) {
        WG_PENDING_SLOT *slot = NULL;
        ULONG requestId;
        ULONG i;
        LARGE_INTEGER timeout;
        NTSTATUS waitStatus;
        LONG allowDecision;
        BOOLEAN permitted = FALSE;

        KeAcquireSpinLock(&g_PendingLock, &oldIrql);
        for (i = 0; i < WG_PENDING_MAX; i++) {
            if (InterlockedCompareExchange(&g_Pending[i].InUse, 1, 0) == 0) {
                slot = &g_Pending[i];
                break;
            }
        }
        if (slot != NULL) {
            requestId = (ULONG)InterlockedIncrement(&g_NextRequestId);
            if (requestId == 0) {
                requestId = (ULONG)InterlockedIncrement(&g_NextRequestId);
            }
            KeInitializeEvent(&slot->Done, NotificationEvent, FALSE);
            slot->Id = requestId;
            InterlockedExchange(&slot->Allow, -1);
            slot->Pid = pid;
            slot->Created = now;
        }
        KeReleaseSpinLock(&g_PendingLock, oldIrql);
        if (slot == NULL) {
            KeAcquireSpinLock(&g_ProcLock, &oldIrql);
            track = WgFindProcTrackLocked(pid, now, FALSE);
            if (track != NULL) track->PromptPending = FALSE;
            KeReleaseSpinLock(&g_ProcLock, oldIrql);
            InterlockedIncrement(&g_Blocked);
            FltReleaseFileNameInformation(nameInfo);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }

        InterlockedIncrement(&g_Prompts);
        WgPushEvent(WG_EVENT_DELETE_QUERY, pid, burstCount, &nameInfo->Name, requestId);

        timeout.QuadPart = -(LONGLONG)(policy.WaitTimeoutMs > 0 ? policy.WaitTimeoutMs : 18000) * 10000LL;
        waitStatus = KeWaitForSingleObject(&slot->Done, Executive, KernelMode, FALSE, &timeout);
        allowDecision = (LONG)InterlockedCompareExchange(&slot->Allow, 0, 0);
        KeAcquireSpinLock(&g_PendingLock, &oldIrql);
        slot->Id = 0;
        InterlockedExchange(&slot->InUse, 0);
        KeReleaseSpinLock(&g_PendingLock, oldIrql);
        permitted = (waitStatus == STATUS_WAIT_0 && allowDecision == 1);

        KeAcquireSpinLock(&g_ProcLock, &oldIrql);
        track = WgFindProcTrackLocked(pid, WgNow(), FALSE);
        if (track != NULL) {
            track->PromptPending = FALSE;
            track->LastSeen = WgNow();
            if (permitted) {
                track->AllowUntil = WgNow() + (ULONGLONG)policy.AllowTtlMs * 10000ULL;
            } else {
                track->DenyUntil = WgNow() + (ULONGLONG)policy.DenyTtlMs * 10000ULL;
            }
        }
        KeReleaseSpinLock(&g_ProcLock, oldIrql);

        FltReleaseFileNameInformation(nameInfo);

        if (permitted) {
            InterlockedIncrement(&g_Allowed);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        InterlockedIncrement(&g_Blocked);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    /* 理论上不会走到这里：按放行处理。 */
    InterlockedIncrement(&g_Allowed);
    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION g_FileGuardOperations[] = {
    { IRP_MJ_CREATE, 0, WgFileGuardPreSetInformation, NULL },
    { IRP_MJ_SET_INFORMATION, 0, WgFileGuardPreSetInformation, NULL },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS
WgFileGuardUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    /* FilterUnloadCallback 由过滤管理器在卸载流程中调用；
     * 这里不能再次调用 FltUnregisterFilter，否则会重入卸载流程。 */
    g_Filter = NULL;
    WgFileGuardCleanup();
    if (g_FilterStarted) {
        g_FilterStarted = FALSE;
        WgKernelCleanup();
    }
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION g_FileGuardRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_FileGuardOperations,
    WgFileGuardUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS WgFileGuardRegister(_In_ PDRIVER_OBJECT DriverObject, _Out_opt_ PVOID *Filter)
{
    NTSTATUS status;

    if (Filter != NULL) {
        *Filter = NULL;
    }
    WgFileGuardInitialize();

    status = FltRegisterFilter(DriverObject, &g_FileGuardRegistration, &g_Filter);
    if (!NT_SUCCESS(status)) {
        DbgPrint("WindGirdKernel: FltRegisterFilter failed 0x%08X\n", status);
        g_Filter = NULL;
        return status;
    }

    status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) {
        PFLT_FILTER filter = g_Filter;
        g_Filter = NULL;
        FltUnregisterFilter(filter);
        WgFileGuardCleanup();
        DbgPrint("WindGirdKernel: FltStartFiltering failed 0x%08X\n", status);
        return status;
    }

    g_FilterStarted = TRUE;
    if (Filter != NULL) {
        *Filter = (PVOID)g_Filter;
    }
    DbgPrint("WindGirdKernel: file guard minifilter started\n");
    return STATUS_SUCCESS;
}
