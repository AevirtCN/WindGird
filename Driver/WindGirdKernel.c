/*
 * WindGirdKernel.sys —— WindGird For Development 内核驱动（仅测试签名 / testsigning 环境使用）
 *
 * 定位：进程/镜像监控 + Minifilter 实时文件删除防护（无 KMDF/WDF 依赖）。
 *   - PsSetCreateProcessNotifyRoutineEx：记录进程创建 / 退出；
 *   - PsSetLoadImageNotifyRoutine：记录模块（PE）加载路径；
 *   - FltRegisterFilter / FltStartFiltering：拦截受保护目录（桌面/文档/图片/下载）的
 *     删除请求，非资源管理器程序或 1 秒内批量删除时经用户态确认后放行/拒绝；
 *   - 事件写入固定大小非分页环形缓冲区，用户态通过 IOCTL 拉取并回复删除确认。
 *
 * 设备：\Device\WindGirdKernel（符号链接 \DosDevices\WindGirdKernel）
 * 安全：仅 SYSTEM 与 Administrators 可打开（IoCreateDeviceSecure）。
 *
 * 注意：本驱动必须通过 WindGird For Development 安装程序安装；
 *       安装程序会开启 testsigning 并导入测试根证书。长期使用请卸载开发版，
 *       卸载会恢复 bcdedit /set testsigning off。
 */

#include <ntddk.h>
#include <ntstrsafe.h>
#include <wdmsec.h>
#include "WindGirdKernelIoctl.h"
#include "WindGirdGptWatchdog.h"
#include "WindGirdFileGuard.h"

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath);

#pragma alloc_text(INIT, DriverEntry)

#define WG_DEVICE_NAME      L"\\Device\\WindGirdKernel"
#define WG_SYMLINK_NAME     L"\\DosDevices\\WindGirdKernel"

/* 固定 512 条事件：约 272 KB 非分页池，对系统内存影响可以忽略。 */
#define WG_EVENT_CAPACITY   512
/* 仅接受来自我们的这个设备类的 SDDL：SYSTEM 与 Administrators 完全访问。 */
#define WG_DEVICE_SDDL      L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

static PDEVICE_OBJECT g_DeviceObject = NULL;

static PVOID g_EventBuffer = NULL;
static KSPIN_LOCK g_Lock;
static ULONG g_Head = 0;        /* 下一个写入位置 */
static ULONG g_Tail = 0;        /* 下一个读取位置 */
static ULONG g_Count = 0;       /* 当前缓冲区中的事件数 */

static volatile LONG g_TotalEvents = 0;
static volatile LONG g_DroppedEvents = 0;
static volatile LONG g_ProcessCreated = 0;
static volatile LONG g_ProcessExited = 0;
static volatile LONG g_ImageLoaded = 0;
static BOOLEAN g_NotifyRegistered = FALSE;
static BOOLEAN g_ImageNotifyRegistered = FALSE;

static VOID
WgResetRing(VOID)
{
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_Lock, &oldIrql);
    g_Head = 0;
    g_Tail = 0;
    g_Count = 0;
    KeReleaseSpinLock(&g_Lock, oldIrql);
}

/** 在 <= DISPATCH_LEVEL 上安全地追加一条事件；缓冲区满时丢弃最旧事件并计数。 */
VOID
WgPushEvent(
    _In_ ULONG Type,
    _In_ ULONG ProcessId,
    _In_ ULONG ParentProcessId,
    _In_opt_ PCUNICODE_STRING ImageName,
    _In_ ULONG Reserved)
{
    KIRQL oldIrql;
    PWG_EVENT evt;

    KeAcquireSpinLock(&g_Lock, &oldIrql);

    if (g_Count == WG_EVENT_CAPACITY)
    {
        /* 丢最旧一条，保证最新事件可见 */
        g_Tail = (g_Tail + 1) % WG_EVENT_CAPACITY;
        g_Count--;
        InterlockedIncrement(&g_DroppedEvents);
    }

    evt = (PWG_EVENT)((PUCHAR)g_EventBuffer + ((SIZE_T)g_Head * sizeof(WG_EVENT)));
    RtlZeroMemory(evt, sizeof(WG_EVENT));
    evt->Size = sizeof(WG_EVENT);
    evt->Type = Type;
    evt->ProcessId = ProcessId;
    evt->ParentProcessId = ParentProcessId;
    evt->Reserved = Reserved;

    if (ImageName != NULL && ImageName->Buffer != NULL && ImageName->Length > 0)
    {
        UNICODE_STRING src;
        src = *ImageName;
        (VOID)RtlStringCchCopyNW(
            evt->ImagePath,
            WG_MAX_PATH,
            src.Buffer,
            src.Length / sizeof(WCHAR));
    }

    g_Head = (g_Head + 1) % WG_EVENT_CAPACITY;
    g_Count++;
    InterlockedIncrement(&g_TotalEvents);

    KeReleaseSpinLock(&g_Lock, oldIrql);
}

static VOID
WgProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo != NULL)
    {
        InterlockedIncrement(&g_ProcessCreated);
        WgPushEvent(
            WG_EVENT_PROCESS_CREATE,
            (ULONG)(ULONG_PTR)ProcessId,
            (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
            CreateInfo->ImageFileName,
            0);
    }
    else
    {
        InterlockedIncrement(&g_ProcessExited);
        WgPushEvent(WG_EVENT_PROCESS_EXIT, (ULONG)(ULONG_PTR)ProcessId, 0, NULL, 0);
    }
}

static VOID
WgImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo)
{
    UNREFERENCED_PARAMETER(ImageInfo);

    InterlockedIncrement(&g_ImageLoaded);
    WgPushEvent(
        WG_EVENT_IMAGE_LOAD,
        (ULONG)(ULONG_PTR)ProcessId,
        0,
        FullImageName,
        0);
}

static NTSTATUS
WgDispatchCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS
WgDispatchDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp)
{
    PIO_STACK_LOCATION stack;
    ULONG ioctl;
    ULONG inputLength;
    ULONG outputLength;
    PVOID buffer;
    NTSTATUS status;
    ULONG bytesWritten;
    KIRQL oldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    stack = IoGetCurrentIrpStackLocation(Irp);
    ioctl = stack->Parameters.DeviceIoControl.IoControlCode;
    inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    buffer = Irp->AssociatedIrp.SystemBuffer;

    status = STATUS_INVALID_DEVICE_REQUEST;
    bytesWritten = 0;

    switch (ioctl)
    {
    case IOCTL_WG_GET_STATS:
        if (buffer == NULL || outputLength < sizeof(WG_STATS))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        {
            PWG_STATS stats = (PWG_STATS)buffer;
            RtlZeroMemory(stats, sizeof(WG_STATS));
            stats->Version = WG_PROTOCOL_VERSION;
            stats->TotalEvents = (ULONG)InterlockedCompareExchange(&g_TotalEvents, 0, 0);
            stats->DroppedEvents = (ULONG)InterlockedCompareExchange(&g_DroppedEvents, 0, 0);
            stats->ProcessCreated = (ULONG)InterlockedCompareExchange(&g_ProcessCreated, 0, 0);
            stats->ProcessExited = (ULONG)InterlockedCompareExchange(&g_ProcessExited, 0, 0);
            stats->ImageLoaded = (ULONG)InterlockedCompareExchange(&g_ImageLoaded, 0, 0);
            stats->BufferCapacity = WG_EVENT_CAPACITY;
            WgFileGuardFillStats(stats);

            KeAcquireSpinLock(&g_Lock, &oldIrql);
            stats->PendingEvents = g_Count;
            KeReleaseSpinLock(&g_Lock, oldIrql);

            bytesWritten = sizeof(WG_STATS);
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_WG_CLEAR_EVENTS:
        WgResetRing();
        status = STATUS_SUCCESS;
        bytesWritten = 0;
        break;

    case IOCTL_WG_SET_GUARD_CONFIG:
        status = WgFileGuardSetConfig(buffer, inputLength);
        bytesWritten = 0;
        break;

    case IOCTL_WG_RESOLVE_DELETE:
        status = WgFileGuardResolve(buffer, inputLength);
        bytesWritten = 0;
        break;

    case IOCTL_WG_GET_EVENTS:
        {
            ULONG maxEvents;
            ULONG capacity;
            ULONG toCopy;
            ULONG i;
            PUCHAR out;

            if (buffer == NULL || outputLength < sizeof(WG_EVENT))
            {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }

            capacity = outputLength / sizeof(WG_EVENT);
            maxEvents = capacity;
            if (inputLength >= sizeof(ULONG) && buffer != NULL)
            {
                ULONG requested = *(PULONG)buffer;
                if (requested > 0 && requested < maxEvents)
                {
                    maxEvents = requested;
                }
            }

            out = (PUCHAR)buffer;
            toCopy = 0;

            KeAcquireSpinLock(&g_Lock, &oldIrql);

            toCopy = (g_Count < maxEvents) ? g_Count : maxEvents;
            for (i = 0; i < toCopy; i++)
            {
                PWG_EVENT src = (PWG_EVENT)((PUCHAR)g_EventBuffer + ((SIZE_T)g_Tail * sizeof(WG_EVENT)));
                RtlCopyMemory(out + ((SIZE_T)i * sizeof(WG_EVENT)), src, sizeof(WG_EVENT));
                g_Tail = (g_Tail + 1) % WG_EVENT_CAPACITY;
            }
            g_Count -= toCopy;

            KeReleaseSpinLock(&g_Lock, oldIrql);

            bytesWritten = toCopy * sizeof(WG_EVENT);
            status = STATUS_SUCCESS;
        }
        break;

    default:
        break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = (ULONG_PTR)bytesWritten;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID
WgCleanupComponents(VOID)
{
    WgGptWatchdogStop();

    if (g_NotifyRegistered)
    {
        (VOID)PsSetCreateProcessNotifyRoutineEx(WgProcessNotifyEx, TRUE);
        g_NotifyRegistered = FALSE;
    }

    if (g_ImageNotifyRegistered)
    {
        (VOID)PsRemoveLoadImageNotifyRoutine(WgImageNotify);
        g_ImageNotifyRegistered = FALSE;
    }

    if (g_DeviceObject != NULL)
    {
        UNICODE_STRING symLink;
        RtlInitUnicodeString(&symLink, WG_SYMLINK_NAME);
        (VOID)IoDeleteSymbolicLink(&symLink);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
    }

    if (g_EventBuffer != NULL)
    {
        ExFreePoolWithTag(g_EventBuffer, WG_POOL_TAG);
        g_EventBuffer = NULL;
    }

    WgFileGuardCleanup();
}

VOID
WgKernelCleanup(VOID)
{
    WgCleanupComponents();
}

static VOID
WgLegacyUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    WgCleanupComponents();
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING deviceName;
    UNICODE_STRING symLinkName;
    PDEVICE_OBJECT deviceObject = NULL;
    UNICODE_STRING sddl;
    static const GUID deviceClassGuid =
        { 0x6c2f1a54, 0x9b1e, 0x4f37, { 0x8a, 0x11, 0x5d, 0x0b, 0x54, 0x71, 0x2e, 0x9c } };

    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("WindGirdKernel: DriverEntry\n");

    g_Lock = 0;
    g_Head = g_Tail = g_Count = 0;
    g_TotalEvents = g_DroppedEvents = 0;
    g_ProcessCreated = g_ProcessExited = g_ImageLoaded = 0;

    g_EventBuffer = ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        WG_EVENT_CAPACITY * sizeof(WG_EVENT),
        WG_POOL_TAG);
    if (g_EventBuffer == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlInitUnicodeString(&deviceName, WG_DEVICE_NAME);
    RtlInitUnicodeString(&symLinkName, WG_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, WG_DEVICE_SDDL);

    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &sddl,
        &deviceClassGuid,
        &deviceObject);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("WindGirdKernel: IoCreateDeviceSecure failed 0x%08X\n", status);
        ExFreePoolWithTag(g_EventBuffer, WG_POOL_TAG);
        g_EventBuffer = NULL;
        return status;
    }

    status = IoCreateSymbolicLink(&symLinkName, &deviceName);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("WindGirdKernel: IoCreateSymbolicLink failed 0x%08X\n", status);
        IoDeleteDevice(deviceObject);
        ExFreePoolWithTag(g_EventBuffer, WG_POOL_TAG);
        g_EventBuffer = NULL;
        return status;
    }

    g_DeviceObject = deviceObject;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = WgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = WgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = WgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = WgDispatchDeviceControl;

    status = PsSetCreateProcessNotifyRoutineEx(WgProcessNotifyEx, FALSE);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("WindGirdKernel: PsSetCreateProcessNotifyRoutineEx failed 0x%08X\n", status);
        WgCleanupComponents();
        return status;
    }
    g_NotifyRegistered = TRUE;

    status = PsSetLoadImageNotifyRoutine(WgImageNotify);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("WindGirdKernel: PsSetLoadImageNotifyRoutine failed 0x%08X\n", status);
        WgCleanupComponents();
        return status;
    }
    g_ImageNotifyRegistered = TRUE;

    WgGptWatchdogStart();

    WgFileGuardInitialize();
    {
        PVOID filter = NULL;
        status = WgFileGuardRegister(DriverObject, &filter);
        if (!NT_SUCCESS(status))
        {
            DbgPrint("WindGirdKernel: file guard unavailable (0x%08X), running in observation-only mode\n", status);
            DriverObject->DriverUnload = WgLegacyUnload;
        }
    }

    DbgPrint("WindGirdKernel: ready (capacity=%u events)\n", WG_EVENT_CAPACITY);
    return STATUS_SUCCESS;
}