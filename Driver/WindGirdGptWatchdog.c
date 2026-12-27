/*
 * WindGird GPT 运行时看门狗（仅开发版测试签名驱动加载）
 *
 * 每 5 秒读取 \Device\HarddiskN\DRN 的 LBA0~33（保护性 MBR + 主 GPT 头 + 128 项分区表）。
 * 正常 GPT 会被记为内存基线；合法分区变更（新表 CRC 正确且活动分区 <=100）会更新基线。
 * 一旦发现 GPT 签名/CRC 损坏、分区项数组异常膨胀或活动分区超过 100 个，立即把基线写回磁盘，
 * 防止“逻辑锁”分区表在下次启动时导致固件无法挂载 ESP。
 */

#include <ntddk.h>
#include <ntstrsafe.h>
#include "WindGirdGptWatchdog.h"

#define WG_GPT_SECTORS      34u
#define WG_GPT_BYTES        (WG_GPT_SECTORS * 512u)
#define WG_GPT_MAX_ACTIVE   100u
#define WG_GPT_MAX_DISKS    8u
#define WG_GPT_WATCH_TAG    'tGiW'

typedef struct _WG_GPT_DISK_STATE {
    PVOID Baseline;
} WG_GPT_DISK_STATE;

static WG_GPT_DISK_STATE g_GptDisks[WG_GPT_MAX_DISKS];
static KEVENT g_GptStopEvent;
static HANDLE g_GptThread = NULL;
static BOOLEAN g_GptStarted = FALSE;

static UINT32 WgCrc32(const UCHAR *data, ULONG len)
{
    UINT32 crc = 0xFFFFFFFFu;
    ULONG i;
    int bit;
    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

static UINT32 WgReadU32(const UCHAR *p)
{
    return (UINT32)p[0] | ((UINT32)p[1] << 8) | ((UINT32)p[2] << 16) | ((UINT32)p[3] << 24);
}

static UINT64 WgReadU64(const UCHAR *p)
{
    return (UINT64)WgReadU32(p) | ((UINT64)WgReadU32(p + 4) << 32);
}

static BOOLEAN WgGptIsHealthy(const UCHAR *buf, PBOOLEAN hasEsp)
{
    const UCHAR *hdr = buf + 512;
    UCHAR tmp[512];
    ULONG hsize;
    UINT32 savedCrc, entryCrc;
    UINT64 altLba, firstUsable, lastUsable, entryLba;
    UINT32 num, esize;
    ULONG bytes, i, active = 0;
    const UCHAR *entries;
    static const UCHAR espType[16] = {
        0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b
    };

    *hasEsp = FALSE;
    if (memcmp(hdr, "EFI PART", 8) != 0) return FALSE;
    hsize = WgReadU32(hdr + 12);
    if (hsize < 92 || hsize > 512) return FALSE;
    savedCrc = WgReadU32(hdr + 16);
    RtlCopyMemory(tmp, hdr, hsize);
    tmp[16] = tmp[17] = tmp[18] = tmp[19] = 0;
    if (WgCrc32(tmp, hsize) != savedCrc) return FALSE;
    if (WgReadU64(hdr + 24) != 1) return FALSE;
    altLba = WgReadU64(hdr + 32);
    firstUsable = WgReadU64(hdr + 40);
    lastUsable = WgReadU64(hdr + 48);
    entryLba = WgReadU64(hdr + 72);
    num = WgReadU32(hdr + 80);
    esize = WgReadU32(hdr + 84);
    entryCrc = WgReadU32(hdr + 88);
    if (num == 0 || num > 128 || esize != 128 || entryLba != 2) return FALSE;
    if (firstUsable < 34 || lastUsable <= firstUsable || altLba <= lastUsable + 1) return FALSE;
    bytes = num * esize;
    if (bytes > WG_GPT_BYTES - 1024) return FALSE;
    entries = buf + 1024;
    if (WgCrc32(entries, bytes) != entryCrc) return FALSE;
    for (i = 0; i < num; i++) {
        const UCHAR *e = entries + i * 128;
        UINT64 s, en;
        int z;
        BOOLEAN empty = TRUE;
        for (z = 0; z < 16; z++) { if (e[z] != 0) { empty = FALSE; break; } }
        if (empty) continue;
        active++;
        if (active > WG_GPT_MAX_ACTIVE) return FALSE;
        s = WgReadU64(e + 32);
        en = WgReadU64(e + 40);
        if (s < firstUsable || en > lastUsable || s > en) return FALSE;
        if (memcmp(e, espType, 16) == 0) *hasEsp = TRUE;
    }
    return active > 0;
}

static NTSTATUS WgOpenDisk(ULONG index, PHANDLE outHandle)
{
    WCHAR nameBuf[64];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;

    RtlStringCchPrintfW(nameBuf, RTL_NUMBER_OF(nameBuf), L"\\Device\\Harddisk%u\\DR%u", index, index);
    RtlInitUnicodeString(&name, nameBuf);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwCreateFile(
        outHandle,
        FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0);
    return status;
}

static NTSTATUS WgReadAt(HANDLE h, LARGE_INTEGER off, PVOID buf, ULONG len)
{
    IO_STATUS_BLOCK iosb;
    return ZwReadFile(h, NULL, NULL, NULL, &iosb, buf, len, &off, NULL);
}

static NTSTATUS WgWriteAt(HANDLE h, LARGE_INTEGER off, PVOID buf, ULONG len)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = ZwWriteFile(h, NULL, NULL, NULL, &iosb, buf, len, &off, NULL);
    if (NT_SUCCESS(st)) ZwFlushBuffersFile(h, &iosb);
    return st;
}

static VOID WgCheckDisk(ULONG index)
{
    HANDLE h = NULL;
    UCHAR *buf = NULL;
    LARGE_INTEGER zero;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st;
    BOOLEAN hasEsp = FALSE;
    WG_GPT_DISK_STATE *state = &g_GptDisks[index];

    zero.QuadPart = 0;
    st = WgOpenDisk(index, &h);
    if (!NT_SUCCESS(st)) return;

    buf = ExAllocatePool2(POOL_FLAG_NON_PAGED, WG_GPT_BYTES, WG_GPT_WATCH_TAG);
    if (buf == NULL) { ZwClose(h); return; }

    st = WgReadAt(h, zero, buf, WG_GPT_BYTES);
    if (!NT_SUCCESS(st)) { ExFreePoolWithTag(buf, WG_GPT_WATCH_TAG); ZwClose(h); return; }
    (VOID)iosb;

    if (WgGptIsHealthy(buf, &hasEsp) && hasEsp) {
        if (state->Baseline == NULL) {
            state->Baseline = ExAllocatePool2(POOL_FLAG_NON_PAGED, WG_GPT_BYTES, WG_GPT_WATCH_TAG);
            if (state->Baseline != NULL) {
                RtlCopyMemory(state->Baseline, buf, WG_GPT_BYTES);
                DbgPrint("WindGirdKernel: GPT baseline captured for disk %u\n", index);
            }
        } else if (memcmp(state->Baseline, buf, WG_GPT_BYTES) != 0) {
            RtlCopyMemory(state->Baseline, buf, WG_GPT_BYTES);
            DbgPrint("WindGirdKernel: GPT baseline updated for disk %u (valid repartition)\n", index);
        }
    } else if (state->Baseline != NULL) {
        DbgPrint("WindGirdKernel: GPT anomaly on disk %u, restoring baseline\n", index);
        st = WgWriteAt(h, zero, state->Baseline, WG_GPT_BYTES);
        DbgPrint("WindGirdKernel: GPT baseline restore disk %u -> 0x%08X\n", index, st);
    }

    ExFreePoolWithTag(buf, WG_GPT_WATCH_TAG);
    ZwClose(h);
}

static VOID WgGptWatchThread(_In_ PVOID Context)
{
    LARGE_INTEGER timeout;
    UNREFERENCED_PARAMETER(Context);
    timeout.QuadPart = -50000000LL; /* 5 seconds in 100ns units */
    for (;;) {
        NTSTATUS st;
        ULONG i;
        for (i = 0; i < WG_GPT_MAX_DISKS; i++) {
            WgCheckDisk(i);
        }
        st = KeWaitForSingleObject(&g_GptStopEvent, Executive, KernelMode, FALSE, &timeout);
        if (st == STATUS_WAIT_0) break;
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

VOID WgGptWatchdogStart(VOID)
{
    HANDLE threadHandle = NULL;
    NTSTATUS st;
    if (g_GptStarted) return;
    KeInitializeEvent(&g_GptStopEvent, NotificationEvent, FALSE);
    st = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL, WgGptWatchThread, NULL);
    if (!NT_SUCCESS(st)) {
        DbgPrint("WindGirdKernel: GPT watchdog thread failed 0x%08X\n", st);
        return;
    }
    g_GptThread = threadHandle;
    g_GptStarted = TRUE;
    DbgPrint("WindGirdKernel: GPT watchdog started\n");
}

VOID WgGptWatchdogStop(VOID)
{
    ULONG i;
    if (g_GptStarted) {
        KeSetEvent(&g_GptStopEvent, IO_NO_INCREMENT, FALSE);
        if (g_GptThread != NULL) {
            ZwWaitForSingleObject(g_GptThread, FALSE, NULL);
            ZwClose(g_GptThread);
            g_GptThread = NULL;
        }
        g_GptStarted = FALSE;
    }
    for (i = 0; i < WG_GPT_MAX_DISKS; i++) {
        if (g_GptDisks[i].Baseline != NULL) {
            ExFreePoolWithTag(g_GptDisks[i].Baseline, WG_GPT_WATCH_TAG);
            g_GptDisks[i].Baseline = NULL;
        }
    }
}
