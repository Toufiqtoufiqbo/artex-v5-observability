"use client";

import * as React from "react";
import { toast } from "sonner";
import { PlusIcon, Trash2Icon, KeyRound, FolderSync } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { UserAccount, UserRole } from "@/lib/types";

const ROLE_LABEL: Record<UserRole, string> = {
  admin: "管理员",
  operator: "操作员",
  viewer: "只读",
};

const ROLE_HINT: Record<UserRole, string> = {
  admin: "全部权限，包括用户管理",
  operator: "执行任务与日常操作，不能管理用户",
  viewer: "只读：只能查看（GET）",
};

export default function UsersPage() {
  const [users, setUsers] = React.useState<UserAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [forbidden, setForbidden] = React.useState(false);
  const [busyId, setBusyId] = React.useState<number | null>(null);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [form, setForm] = React.useState({ username: "", display_name: "", password: "", role: "operator" as UserRole });

  const [pwUser, setPwUser] = React.useState<UserAccount | null>(null);
  const [pwValue, setPwValue] = React.useState("");
  const [transferUser, setTransferUser] = React.useState<UserAccount | null>(null);
  const [transferTo, setTransferTo] = React.useState("");
  const [deleteUser, setDeleteUser] = React.useState<UserAccount | null>(null);

  const load = React.useCallback(async () => {
    try {
      const list = await api.users();
      setUsers(list);
      setForbidden(false);
    } catch (e) {
      if (e instanceof Error && (e.message.includes("权限不足") || e.message.includes("403"))) {
        setForbidden(true);
      } else {
        toast.error(e instanceof Error ? e.message : "加载失败");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function submitCreate() {
    if (!form.username.trim() || !form.password) {
      toast.error("请填写用户名和密码");
      return;
    }
    try {
      await api.createUser({
        username: form.username.trim(),
        display_name: form.display_name.trim(),
        password: form.password,
        role: form.role,
      });
      toast.success("用户已创建");
      setCreateOpen(false);
      setForm({ username: "", display_name: "", password: "", role: "operator" });
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "创建失败");
    }
  }

  async function patchUser(u: UserAccount, patch: { role?: UserRole; disabled?: boolean }) {
    setBusyId(u.id);
    try {
      await api.updateUser(u.id, patch);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "更新失败");
    } finally {
      setBusyId(null);
    }
  }

  async function submitPassword() {
    if (!pwUser) return;
    if (pwValue.length < 8) {
      toast.error("密码至少 8 位");
      return;
    }
    setBusyId(pwUser.id);
    try {
      await api.setUserPassword(pwUser.id, pwValue);
      toast.success(`已重置 ${pwUser.username} 的密码`);
      setPwUser(null);
      setPwValue("");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "重置失败");
    } finally {
      setBusyId(null);
    }
  }

  async function submitTransfer() {
    if (!transferUser) return;
    const to = transferTo.trim();
    if (!to) {
      toast.error("请输入目标用户名");
      return;
    }
    setBusyId(transferUser.id);
    try {
      const res = await api.transferUserTasks(transferUser.id, to);
      toast.success(`已将 ${res.moved} 个任务转移给 ${res.to}`);
      setTransferUser(null);
      setTransferTo("");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "转移失败");
    } finally {
      setBusyId(null);
    }
  }

  async function confirmDelete() {
    if (!deleteUser) return;
    setBusyId(deleteUser.id);
    try {
      await api.deleteUser(deleteUser.id);
      toast.success(`已删除 ${deleteUser.username}`);
      setDeleteUser(null);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    } finally {
      setBusyId(null);
    }
  }

  if (loading) {
    return <div className="p-6 text-sm text-muted-foreground">正在加载…</div>;
  }

  if (forbidden) {
    return (
      <div className="p-6">
        <Card>
          <CardHeader>
            <CardTitle>用户管理</CardTitle>
            <CardDescription>只有管理员（admin）可以管理用户。</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-6">
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div>
            <CardTitle>用户</CardTitle>
            <CardDescription>
              管理员可管理用户；操作员可执行业务操作；只读用户只能查看。
            </CardDescription>
          </div>
          <Button onClick={() => setCreateOpen(true)}>
            <PlusIcon className="size-4" />
            新建用户
          </Button>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-muted-foreground">
                  <th className="py-2 pr-3 font-medium">用户名</th>
                  <th className="py-2 pr-3 font-medium">显示名</th>
                  <th className="py-2 pr-3 font-medium">角色</th>
                  <th className="py-2 pr-3 font-medium">状态</th>
                  <th className="py-2 pr-3 font-medium">最近登录</th>
                  <th className="py-2 font-medium">操作</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="border-b last:border-0">
                    <td className="py-2 pr-3 font-mono">{u.username}</td>
                    <td className="py-2 pr-3">{u.display_name || "—"}</td>
                    <td className="py-2 pr-3">
                      <Select
                        value={u.role}
                        onValueChange={(v) => void patchUser(u, { role: v as UserRole })}
                        disabled={busyId === u.id}
                      >
                        <SelectTrigger className="w-32">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {(["admin", "operator", "viewer"] as UserRole[]).map((r) => (
                            <SelectItem key={r} value={r}>
                              {ROLE_LABEL[r]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <div className="mt-1 text-xs text-muted-foreground">{ROLE_HINT[u.role]}</div>
                    </td>
                    <td className="py-2 pr-3">
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={!u.disabled}
                          disabled={busyId === u.id}
                          onCheckedChange={(on) => void patchUser(u, { disabled: !on })}
                        />
                        <Badge variant={u.disabled ? "secondary" : "default"}>{u.disabled ? "已停用" : "启用"}</Badge>
                      </div>
                    </td>
                    <td className="py-2 pr-3 text-xs text-muted-foreground">
                      {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "—"}
                    </td>
                    <td className="py-2">
                      <div className="flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setPwUser(u);
                            setPwValue("");
                          }}
                        >
                          <KeyRound className="size-4" />
                          重置密码
                        </Button>
                        <Button variant="ghost" size="sm" onClick={() => { setTransferUser(u); setTransferTo(""); }}>
                          <FolderSync className="size-4" />
                          转移任务
                        </Button>
                        <Button variant="ghost" size="sm" onClick={() => setDeleteUser(u)}>
                          <Trash2Icon className="size-4" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>新建用户</DialogTitle>
            <DialogDescription>用户名不区分大小写且唯一。</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="new-username">用户名</Label>
              <Input
                id="new-username"
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                placeholder="alice"
                autoCapitalize="none"
                spellCheck={false}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-display">显示名（可选）</Label>
              <Input
                id="new-display"
                value={form.display_name}
                onChange={(e) => setForm({ ...form, display_name: e.target.value })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="new-password">初始密码</Label>
              <Input
                id="new-password"
                type="password"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                autoComplete="new-password"
              />
            </div>
            <div className="space-y-1.5">
              <Label>角色</Label>
              <Select value={form.role} onValueChange={(v) => setForm({ ...form, role: v as UserRole })}>
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(["admin", "operator", "viewer"] as UserRole[]).map((r) => (
                    <SelectItem key={r} value={r}>
                      {ROLE_LABEL[r]} — {ROLE_HINT[r]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void submitCreate()}>创建</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={pwUser !== null}
        onOpenChange={(o) => {
          if (!o) {
            setPwUser(null);
            setPwValue("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>重置密码</DialogTitle>
            <DialogDescription>为用户 {pwUser?.username} 设置新密码（至少 8 位）。</DialogDescription>
          </DialogHeader>
          <Input
            type="password"
            value={pwValue}
            onChange={(e) => setPwValue(e.target.value)}
            autoComplete="new-password"
            autoFocus
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setPwUser(null)}>
              取消
            </Button>
            <Button onClick={() => void submitPassword()}>保存</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={transferUser !== null}
        onOpenChange={(o) => {
          if (!o) {
            setTransferUser(null);
            setTransferTo("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>转移任务</DialogTitle>
            <DialogDescription>
              将 {transferUser?.username} 名下的全部任务转移给另一个账户。删除用户前必须先转移或删除其任务。
            </DialogDescription>
          </DialogHeader>
          <Input
            value={transferTo}
            onChange={(e) => setTransferTo(e.target.value)}
            placeholder="目标用户名"
            autoCapitalize="none"
            spellCheck={false}
            autoFocus
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setTransferUser(null)}>
              取消
            </Button>
            <Button onClick={() => void submitTransfer()}>转移</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleteUser !== null} onOpenChange={(o) => !o && setDeleteUser(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除用户 {deleteUser?.username}？</AlertDialogTitle>
            <AlertDialogDescription>该用户将立即失去访问权限（其已有会话立即失效）。此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmDelete()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
