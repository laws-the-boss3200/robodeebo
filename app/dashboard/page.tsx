import Dashboard from "@/components/Dashboard";

export const dynamic = "force-dynamic";

export default function DashboardPage() {
  return <Dashboard convexUrl={process.env.NEXT_PUBLIC_CONVEX_URL ?? null} />;
}
