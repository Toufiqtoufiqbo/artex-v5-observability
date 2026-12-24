"use client";

import * as React from "react";
import { toast } from "sonner";
import { RefreshCw, Search } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { AuditLogEntry } from "@/lib/types";

const ROLE_LABEL: Record<string, string> = {
  admin: "管理员",
  operator: "操作员",
  viewer: "只读",
};

const METHODS = ["ALL", "POST", "PUT", "PATCH", "DELETE"] as const;

function statusVariant(code: number): "default" | "secondary" | "destructive" {
  if (code >= 500) return "destructive";
  if (code >= 400) return "secondary";
  return "default";
}

export default function AuditPage() {
  const [entries, setEntries] = React.useState<AuditLogEntry[]>([]);
  const [nextBefore, setNextBefore] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [forbidden, setForbidden] = React.useState(false);

  const [actor, setActor] = React.useState("");
  const [method, setMethod] = React.useState<string>("ALL");
  const [path, setPath] = React.useState("");
  const [status, setStatus] = React.useState("");

  const currentFilter = React.useCallback(
    () => ({
      actor: actor.trim(),
      method: method === "ALL" ? "" : method,
      path: path.trim(),
      status: status.trim(),
      limit: 50,
    }),
    [actor, method, path, status],
  );

  const load = React.useCallback(
    async (beforeId?: number) => {
      if (beforeId) setLoadingMore(true);
      else setLoading(true);
      try {
        const q = currentFilter();
        const res = await api.auditLog({ ...q, before_id: beforeId });
        setEntries((prev) => (beforeId ? [...prev, ...res.entries] : res.entries));
        setNextBefore(res.next_before_id);
        setForbidden(false);
      } catch (e) {
        if (e instanceof Error && (e.message.includes("权限不足") || e.message.includes("403"))) {
          setForbidden(true);
        } else {
          toast.error(e instanceof Error ? e.message : "加载失败");
        }
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [currentFilter],
  );

  React.useEffect(() => {
    void load();
    // Only the initial load; subsequent loads run when the admin presses 查询.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (forbidden) {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle>审计日志</CardTitle>
            <CardDescription>只有管理员（admin）可以查看审计日志。</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-6">
      <Card>
        <CardHeader>
          <CardTitle>审计日志</CardTitle>
          <CardDescription>
            每次登录与状态变更（POST / PUT / PATCH / DELETE）都会记录操作者、目标路径与结果；不会记录请求体、密码或令牌。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void load();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="audit-actor">操作者</Label>
              <Input
                id="audit-actor"
                value={actor}
                onChange={(e) => setActor(e.target.value)}
                placeholder="例如 alice"
                className="w-40"
              />
            </div>
            <div className="space-y-1.5">
              <Label>方法</Label>
              <Select value={method} onValueChange={setMethod}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {METHODS.map((m) => (
                    <SelectItem key={m} value={m}>
                      {m === "ALL" ? "全部" : m}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="audit-path">路径前缀</Label>
              <Input
                id="audit-path"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                placeholder="/api/tasks"
                className="w-64"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="audit-status">状态码</Label>
              <Input
                id="audit-status"
                value={status}
                onChange={(e) => setStatus(e.target.value.replace(/[^0-9]/g, "").slice(0, 3))}
                placeholder="403"
                className="w-24"
              />
            </div>
            <Button type="submit">
              <Search className="size-4" />
              查询
            </Button>
            <Button type="button" variant="outline" onClick={() => void load()}>
              <RefreshCw className="size-4" />
              刷新
            </Button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">时间</th>
                  <th className="py-2 pr-3 font-medium">操作者</th>
                  <th className="py-2 pr-3 font-medium">角色</th>
                  <th className="py-2 pr-3 font-medium">方法</th>
                  <th className="py-2 pr-3 font-medium">路径</th>
                  <th className="py-2 pr-3 font-medium">状态</th>
                  <th className="py-2 font-medium">来源 IP</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id} className="border-b last:border-0">
                    <td className="whitespace-nowrap py-2 pr-3 text-xs text-muted-foreground">
                      {new Date(e.ts).toLocaleString()}
                    </td>
                    <td className="py-2 pr-3 font-mono">{e.actor || "—"}</td>
                    <td className="py-2 pr-3">{ROLE_LABEL[e.role] || e.role || "—"}</td>
                    <td className="py-2 pr-3 font-mono text-xs">{e.method}</td>
                    <td className="break-all py-2 pr-3 font-mono text-xs">{e.path}</td>
                    <td className="py-2 pr-3">
                      <Badge variant={statusVariant(e.status)}>{e.status}</Badge>
                    </td>
                    <td className="whitespace-nowrap py-2 font-mono text-xs">{e.remote_ip || "—"}</td>
                  </tr>
                ))}
                {!loading && entries.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-muted-foreground">
                      暂无记录
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between">
            <div className="text-xs text-muted-foreground">
              {loading ? "正在加载…" : `已显示 ${entries.length} 条`}
            </div>
            {nextBefore > 0 && (
              <Button variant="outline" disabled={loadingMore} onClick={() => void load(nextBefore)}>
                {loadingMore ? "加载中…" : "加载更多"}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
