import { cronJobs } from "convex/server";
import { internal } from "./_generated/api";

const crons = cronJobs();
crons.hourly("prune old inspections", { minuteUTC: 7 }, internal.inspections.prune);
// Daily breach recheck for verified monitored emails (needs HIBP_API_KEY on Convex).
crons.daily("recheck monitored emails for breaches", { hourUTC: 6, minuteUTC: 15 }, internal.breach.recheckMonitors);
export default crons;
