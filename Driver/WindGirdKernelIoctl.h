/*
 * WindGirdKernel 用户态 / 内核态共享协议。
 * C# 侧对应文件：Services/Driver/WindGirdKernelClient.cs（字段顺序、Pack=4 必须一致）。
 */
#ifndef WINDGIRD_KERNEL_IOCTL_H
#define WINDGIRD_KERNEL_IOCTL_H

#ifdef __cplusplus
extern "C" {
#endif

#define WG_PROTOCOL_VERSION     0x00010003
#define WG_MAX_PATH             260
#define WG_GUARD_MAX_ROOTS      4
#define WG_POOL_TAG             'dGiW'   /* "WGid" */

#define WG_EVENT_PROCESS_CREATE 1
#define WG_EVENT_PROCESS_EXIT   2
#define WG_EVENT_IMAGE_LOAD     3
/* 内核拦截到需要用户确认的敏感文件操作：Reserved=请求 ID，ParentProcessId=最近 1 秒计数，
 * ImagePath=被操作的 NT 路径。用户态必须通过 IOCTL_WG_RESOLVE_DELETE 回复，否则超时默认阻止。 */
#define WG_EVENT_DELETE_QUERY   4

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
    ULONG GuardEnabled;                /* 内核文件删除拦截是否启用 */
    ULONG DeleteChecks;                /* 经过策略检查的删除请求数 */
    ULONG DeletePrompts;               /* 真正弹给用户确认的删除请求数 */
    ULONG DeleteAllowed;               /* 放行的删除请求数 */
    ULONG DeleteBlocked;               /* 拦截的删除请求数 */
} WG_STATS, *PWG_STATS;
#pragma pack(pop)

/* 用户态下发的内核删除拦截策略。Roots 使用 NT 设备路径（\Device\HarddiskVolumeX\...）。 */
#pragma pack(push, 4)
typedef struct _WG_GUARD_CONFIG {
    ULONG Size;
    ULONG Enabled;
    ULONG BurstThreshold;              /* 1 秒内同一进程删除达到该数量即强制询问 */
    ULONG WindowMs;                    /* 统计窗口，默认 1000ms */
    ULONG WaitTimeoutMs;               /* 等待用户确认的最长时间，超时默认阻止 */
    ULONG AllowTtlMs;                  /* 用户允许后，同进程继续放行的时间窗 */
    ULONG DenyTtlMs;                   /* 用户阻止后，同进程继续拦截的时间窗 */
    ULONG AllowedPid;                  /* WindGird 主进程 PID，直接放行 */
    ULONG RootCount;
    WCHAR Roots[WG_GUARD_MAX_ROOTS][WG_MAX_PATH];
} WG_GUARD_CONFIG, *PWG_GUARD_CONFIG;
#pragma pack(pop)

#pragma pack(push, 4)
typedef struct _WG_DELETE_DECISION {
    ULONG Size;
    ULONG RequestId;
    ULONG Allow;                       /* 1=允许本次，0=阻止 */
} WG_DELETE_DECISION, *PWG_DELETE_DECISION;
#pragma pack(pop)

#define IOCTL_WG_GET_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_WG_CLEAR_EVENTS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_WG_GET_STATS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WG_SET_GUARD_CONFIG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_WG_RESOLVE_DELETE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_WRITE_DATA)

#ifdef __cplusplus
}
#endif

#endif /* WINDGIRD_KERNEL_IOCTL_H */
