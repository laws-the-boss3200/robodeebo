import Workspace from "@/components/Workspace";

export const dynamic = "force-dynamic";

export default function DashboardPage() {
  return <Workspace convexUrl={process.env.NEXT_PUBLIC_CONVEX_URL ?? null} />;
}
