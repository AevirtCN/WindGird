using System.Net;
using System.Text;
using WindGird.UI.Services.Security;

namespace WindGird.UI.Services.Engine;

public sealed class SandboxReportEvent
{
    public long OffsetMs { get; set; }
    public string TimeText { get; set; } = string.Empty;
    public string Category { get; set; } = "status";
    public string KindLabel { get; set; } = "状态";
    public string Title { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
    public string Severity { get; set; } = "info";
}

/// <summary>把沙箱复核结果渲染成单文件、无外部依赖、可直接分享的 HTML 报告。</summary>
public static class SandboxHtmlReport
{
    public static string Build(
        string fileName,
        string filePath,
        string sha256,
        long sizeBytes,
        SandboxResult result,
        VirusFamilyResult? family,
        IReadOnlyList<SandboxReportEvent> events,
        int processCount,
        int commandCount,
        int fileCount,
        int registryCount,
        int networkCount)
    {
        var verdict = result.Verdict switch
        {
            "malicious" => "恶意",
            "suspicious" => "可疑",
            _ => "未发现明显恶意行为"
        };
        var verdictClass = result.Verdict switch
        {
            "malicious" => "danger",
            "suspicious" => "warn",
            _ => "clean"
        };
        var score = Math.Clamp(result.Score, 0, 100);
        var eventTime = events.Count > 0 ? events.Max(e => e.OffsetMs) : result.ElapsedMs;
        var mins = eventTime / 60000.0;
        var html = new StringBuilder(24 * 1024);
        html.Append("""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WindGird 27H2 · 沙箱复核报告</title>
<style>
:root{--ink:#10231d;--muted:#5f746b;--line:rgba(16,35,29,.10);--card:rgba(255,255,255,.78);--mint:#17a673;--mint2:#7de2b8;--danger:#d93a2b;--warn:#d97706;--blue:#2563eb}
*{box-sizing:border-box}body{margin:0;padding:36px 18px 48px;color:var(--ink);font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif;background:
radial-gradient(900px 500px at 8% -10%,#c9f7e4 0,transparent 58%),
radial-gradient(800px 460px at 100% 0,#d9ecff 0,transparent 55%),
linear-gradient(160deg,#f4fbf8 0%,#eef7f2 48%,#f7fbfa 100%);min-height:100vh}
.wrap{max-width:1080px;margin:0 auto}.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;letter-spacing:.4px}.logo{width:34px;height:34px;border-radius:11px;background:linear-gradient(145deg,#16a36f,#79e0b6);display:grid;place-items:center;color:#063223;font-size:12px;font-weight:900;box-shadow:0 8px 22px rgba(23,166,115,.25)}
.pill{padding:6px 12px;border:1px solid var(--line);background:rgba(255,255,255,.6);border-radius:999px;font-size:12px;color:var(--muted)}
.hero{background:var(--card);backdrop-filter:blur(18px);border:1px solid rgba(255,255,255,.9);border-radius:22px;padding:26px 28px;box-shadow:0 22px 60px rgba(20,75,55,.10);display:grid;grid-template-columns:1fr auto;gap:24px;align-items:center}
.eyebrow{font-size:11px;letter-spacing:1.6px;color:var(--muted);text-transform:uppercase;font-weight:700}
.verdict{font-size:30px;font-weight:800;margin:8px 0 6px}.verdict.danger{color:var(--danger)}.verdict.warn{color:var(--warn)}.verdict.clean{color:var(--mint)}
.meta{font-size:13px;color:var(--muted);line-height:1.7;word-break:break-all}
.score{width:134px;height:134px;border-radius:50%;display:grid;place-items:center;background:conic-gradient(var(--score) calc(var(--score) * 1%),rgba(16,35,29,.08) 0);position:relative}
.score:after{content:"";position:absolute;inset:9px;background:#f6fcf9;border-radius:50%}.score .in{position:relative;z-index:1;text-align:center}.score b{display:block;font-size:34px;line-height:1}.score small{font-size:11px;color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:14px 0}.stat{background:var(--card);border:1px solid rgba(255,255,255,.9);border-radius:14px;padding:12px 14px;box-shadow:0 8px 26px rgba(20,75,55,.06)}
.stat span{display:block;font-size:11px;color:var(--muted);margin-bottom:3px}.stat b{font-size:21px}
.card{background:var(--card);border:1px solid rgba(255,255,255,.9);border-radius:18px;padding:20px 22px;margin-top:12px;box-shadow:0 14px 40px rgba(20,75,55,.07)}
h2{font-size:14px;margin:0 0 12px;letter-spacing:.3px}.hash{font-family:Consolas,monospace;font-size:11.5px;background:rgba(16,35,29,.05);padding:9px 11px;border-radius:9px;word-break:break-all;color:#28443a}
.reasons{margin:0;padding-left:20px;line-height:1.95;font-size:13px}.reasons li{margin-bottom:5px}
.timeline{display:flex;flex-direction:column;gap:2px}.ev{display:grid;grid-template-columns:64px 12px 1fr;gap:10px;padding:9px 4px;border-bottom:1px solid rgba(16,35,29,.06)}
.ev:last-child{border-bottom:0}.ev .t{font:11px Consolas,monospace;color:var(--muted);padding-top:2px}.dot{width:9px;height:9px;border-radius:50%;margin-top:5px;background:#94a3b8}.ev.process .dot{background:#3b82f6}.ev.file .dot{background:#16a34a}.ev.registry .dot{background:#8b5cf6}.ev.network .dot{background:#f97316}.ev.block .dot,.ev.danger .dot{background:var(--danger);box-shadow:0 0 0 4px rgba(217,58,43,.12)}
.ev.danger{background:rgba(217,58,43,.05)}.ev .title{font-size:12.5px;font-weight:700}.ev .kind{display:inline-block;font-size:10px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:1px 7px;margin-left:7px;vertical-align:1px}
.ev .detail{font-size:11.5px;color:#4b6259;line-height:1.55;margin-top:2px;word-break:break-all}
.iocs{display:flex;flex-wrap:wrap;gap:7px}.ioc{font:11px Consolas,monospace;background:rgba(37,99,235,.07);color:#1e4b9a;border-radius:7px;padding:5px 8px;max-width:100%;word-break:break-all}
.footer{text-align:center;color:var(--muted);font-size:11px;margin-top:18px}.badge{display:inline-block;padding:4px 9px;border-radius:999px;font-size:11px;font-weight:700;background:rgba(23,166,115,.12);color:#0f7a55;margin-right:6px}
@media(max-width:760px){.hero{grid-template-columns:1fr}.grid{grid-template-columns:repeat(3,1fr)}.score{justify-self:start}}
@media print{body{background:#fff;padding:0}.hero,.card,.stat{box-shadow:none}}
</style>
</head>
<body>
<div class="wrap">
<div class="topbar"><div class="brand"><div class="logo">WG</div>WindGird 27H2 · OneSync 沙箱复核</div><div class="pill">可分享报告</div></div>
""");
        html.Append($"<div class=\"hero\"><div><div class=\"eyebrow\">REVIEW VERDICT</div><div class=\"verdict {verdictClass}\">{Html(verdict)}</div>");
        html.Append($"<div class=\"meta\"><b>{Html(fileName)}</b><br>{Html(filePath)}<br>{sizeBytes:N0} 字节 · {(result.Executed ? "已在低完整性沙箱真实运行" : "静态复核（未执行）")} · 耗时 {result.ElapsedMs:N0} ms");
        if (family is not null && family.Recognized) html.Append($" · 家族判定 {Html(family.Family)} {family.Confidence}%");
        html.Append("</div></div>");
        html.Append($"<div class=\"score\" style=\"--score:{score}\"><div class=\"in\"><b>{score}</b><small>行为评分 / 100</small></div></div></div>");

        html.Append("<div class=\"grid\">");
        AppendStat(html, "进程", processCount);
        AppendStat(html, "命令", commandCount);
        AppendStat(html, "文件改动", fileCount);
        AppendStat(html, "注册表", registryCount);
        AppendStat(html, "网络连接", networkCount);
        AppendStat(html, "总时长", (eventTime / 1000.0).ToString("0.0") + "s");
        html.Append("</div>");

        html.Append("<div class=\"card\"><h2>SHA-256 指纹</h2><div class=\"hash\">");
        html.Append(Html(sha256));
        html.Append("</div></div>");

        html.Append("<div class=\"card\"><h2>判定依据</h2>");
        if (result.Reasons.Count == 0)
        {
            html.Append("<div class=\"meta\">未观察到可疑行为。</div>");
        }
        else
        {
            html.Append("<ol class=\"reasons\">");
            foreach (var r in result.Reasons) html.Append("<li>" + Html(r) + "</li>");
            html.Append("</ol>");
        }
        if (family is not null && !string.IsNullOrWhiteSpace(family.Detail))
        {
            html.Append("<div class=\"meta\" style=\"margin-top:10px\"><b>家族依据：</b>" + Html(family.Detail) + "</div>");
        }
        html.Append("</div>");

        html.Append("<div class=\"card\"><h2>实时行为时间线</h2><div class=\"timeline\">");
        if (events.Count == 0)
        {
            html.Append("<div class=\"meta\">（无实时事件）</div>");
        }
        else
        {
            foreach (var ev in events.OrderBy(e => e.OffsetMs))
            {
                var cls = (ev.Category + " " + ev.Severity).Trim();
                html.Append($"<div class=\"ev {Html(cls)}\"><div class=\"t\">+{(ev.OffsetMs / 1000.0):0.00}s</div><div class=\"dot\"></div><div><div class=\"title\">{Html(ev.Title)}<span class=\"kind\">{Html(ev.KindLabel)}</span></div><div class=\"detail\">{Html(ev.Detail)}</div></div></div>");
            }
        }
        html.Append("</div></div>");

        var iocs = CollectIocs(events);
        if (iocs.Count > 0)
        {
            html.Append("<div class=\"card\"><h2>IOC 速览</h2><div class=\"iocs\">");
            foreach (var ioc in iocs) html.Append("<span class=\"ioc\">" + Html(ioc) + "</span>");
            html.Append("</div></div>");
        }

        html.Append("<div class=\"footer\"><span class=\"badge\">OneSync</span>WindGird 27H2 生成于 " + DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") + " · 本报告为单文件离线 HTML，可直接分享</div>");
        html.Append("</div></body></html>");
        return html.ToString();
    }

    private static void AppendStat(StringBuilder html, string label, object value) =>
        html.Append($"<div class=\"stat\"><span>{Html(label)}</span><b>{Html(Convert.ToString(value) ?? "-")}</b></div>");

    private static List<string> CollectIocs(IReadOnlyList<SandboxReportEvent> events)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ev in events)
        {
            var d = ev.Detail.Trim();
            if (d.Length == 0) continue;
            if (ev.Category == "network")
            {
                set.Add(d);
            }
            else if (ev.Category == "file")
            {
                var idx = d.LastIndexOf(" · ", StringComparison.Ordinal);
                set.Add(idx >= 0 ? d[(idx + 3)..] : d);
            }
            else if (ev.Category == "registry")
            {
                var idx = d.IndexOf(" = ", StringComparison.Ordinal);
                set.Add(idx > 0 ? d[..idx] : d);
            }
            else if (ev.Category == "block")
            {
                set.Add(d.Length > 140 ? d[..140] + "…" : d);
            }
            if (set.Count >= 36) break;
        }
        return set.ToList();
    }

    private static string Html(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
