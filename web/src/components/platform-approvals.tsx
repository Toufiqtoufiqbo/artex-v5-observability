"use client";

import * as React from "react";

import { CheckIcon, RefreshCwIcon, ShieldAlertIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { PlatformApproval } from "@/lib/types";

// PlatformApprovals lists pending LLM platform-tool requests
// (create/update MCP, custom tool, skill, asset hard-delete). They execute
// only after an admin approves; params arrive masked from the backend.
export function PlatformApprovals() {
  const [rows, setRows] = React.useState<PlatformApproval[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<number | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setRows(await api.platformApprovals("pending"));
    } catch {
      setRows([]);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 10000);
    return () => clearInterval(t);
  }, [load]);

  const decide = async (id: number, approve: boolean) => {
    setBusy(id);
    try {
      const r = await api.platformApprovalDecide(id, approve);
      toast.success(approve ? `已批准并执行（${r.status}）` : "已拒绝");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "操作失败");
    } finally {
      setBusy(null);
    }
  };

  if (!loading && rows.length === 0) return null;

  return (
    <div className="mb-6 rounded-lg border border-amber-500/40 bg-amber-500/5 p-4">
      <div className="mb-3 flex items-center gap-2">
        <ShieldAlertIcon className="size-4 text-amber-600" />
        <h2 className="text-sm font-semibold">平台工具审批（{rows.length} 待处理）</h2>
        <Button variant="ghost" size="icon" className="ml-auto size-7" onClick={() => void load()}>
          <RefreshCwIcon className="size-3.5" />
        </Button>
      </div>
      <div className="flex flex-col gap-3">
        {rows.map((r) => (
          <div key={r.id} className="rounded-md border bg-background p-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Badge variant="outline">#{r.id}</Badge>
              <span className="font-mono font-medium">{r.tool}</span>
              {r.owner ? <span className="text-muted-foreground">请求账号：{r.owner}</span> : null}
              <span className="text-muted-foreground">
                过期：{new Date(r.expires_at).toLocaleString("zh-CN")}
              </span>
              <div className="ml-auto flex gap-2">
                <Button size="sm" disabled={busy === r.id} onClick={() => void decide(r.id, true)}>
                  <CheckIcon className="size-3.5" /> 批准并执行
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy === r.id}
                  onClick={() => void decide(r.id, false)}
                >
                  <XIcon className="size-3.5" /> 拒绝
                </Button>
              </div>
            </div>
            <pre className="mt-2 max-h-40 overflow-auto rounded bg-muted p-2 text-xs">
              {JSON.stringify(r.params, null, 2)}
            </pre>
          </div>
        ))}
      </div>
      <p className="mt-2 text-xs text-muted-foreground">
        参数中的密钥类字段已脱敏；批准后按原始参数执行并重新校验。仅管理员可批准。
      </p>
    </div>
  );
}
