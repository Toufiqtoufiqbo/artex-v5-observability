import { ApprovalRecords } from "@/components/approval-records";
import { PlatformApprovals } from "@/components/platform-approvals";

export default function ApprovalsPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col p-4 sm:p-6">
      <PlatformApprovals />
      <ApprovalRecords />
    </div>
  );
}
