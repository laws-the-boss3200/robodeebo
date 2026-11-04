import { chromium } from "playwright";
const ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--single-process", "--no-zygote"];
const pages = [["/", "front-door"], ["/login", "login"], ["/dashboard", "dashboard"], ["/ecosystem", "ecosystem"]];
for (const [path, name] of pages) {
  const b = await chromium.launch({ executablePath: process.env.CHROME_PATH, args: ARGS });
  const ctx = await b.newContext({ viewport: { width: 390, height: 844 } });
  const p = await ctx.newPage();
  try {
    await p.goto("https://www.robodeebo.online" + path, { waitUntil: "domcontentloaded", timeout: 40000 });
    await p.waitForTimeout(1800);
    await p.screenshot({ path: `/workspace/chats/0d0a28ba44243c675aca7ff6/artifacts/design/${name}-phone.png`, fullPage: true });
    console.log("shot", name);
  } catch (e) { console.log("fail", name, e.message.split("\n")[0]); }
  await b.close().catch(() => {});
}
