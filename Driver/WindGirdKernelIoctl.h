/*
 * WindGirdKernel 用户态 / 内核态共享协议。
 * C# 侧对应文件：Services/Driver/WindGirdKernelClient.cs（字段顺序、Pack=4 必须一致）。
 */
#ifndef WINDGIRD_KERNEL_IOCTL_H
#define WINDGIRD_KERNEL_IOCTL_H

#ifdef __cplusplus
extern "C" {
#endif

#define WG_PROTOCOL_VERSION     0x00010002
#define WG_MAX_PATH             260
#define WG_POOL_TAG             'dGiW'   /* "WGid" */

#define WG_EVENT_PROCESS_CREATE 1
#define WG_EVENT_PROCESS_EXIT   2
#define WG_EVENT_IMAGE_LOAD     3

#pragma pack(push, 4)
typedef struct _WG_EVENT {
    ULONG Size;                        /* sizeof(WG_EVENT)，用于版本兼容 */
    ULONG Type;                        /* WG_EVENT_* */
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG Reserved;
    WCHAR ImagePath[WG_MAX_PATH];      /* NUL 结尾的 NT 路径 */
} WG_EVENT, *PWG_EVENT;
#pragma pack(pop)

#pragma pack(push, 4)
typedef struct _WG_STATS {
    ULONG Version;
    ULONG TotalEvents;
    ULONG DroppedEvents;
    ULONG ProcessCreated;
    ULONG ProcessExited;
    ULONG ImageLoaded;
    ULONG PendingEvents;               /* 环形缓冲区里尚未被拉取的事件数 */
    ULONG BufferCapacity;
} WG_STATS, *PWG_STATS;
#pragma pack(pop)

#define IOCTL_WG_GET_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_WG_CLEAR_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_WG_GET_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#ifdef __cplusplus
}
#endif

#endif /* WINDGIRD_KERNEL_IOCTL_H */