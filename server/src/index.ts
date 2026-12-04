import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { prisma } from "./prisma.js";

const app = express();
const port = Number(process.env.PORT || 4000);
const jwtSecret = process.env.JWT_SECRET;

if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must be set and at least 32 characters long.");
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required.");

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin: process.env.CLIENT_ORIGIN?.split(",").map((value) => value.trim()) ?? false,
  methods: ["GET", "POST", "PATCH", "DELETE"],
}));
app.use(express.json({ limit: "100kb" }));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false }));

type TokenPayload = { sub: string; role: "TEACHER" | "STUDENT" };
function issueToken(user: { id: string; role: "TEACHER" | "STUDENT" }) {
  return jwt.sign({ role: user.role }, jwtSecret!, { subject: user.id, expiresIn: "2h" });
}

app.get("/api/health", (_req, res) => res.json({ ok: true, service: "education-api" }));

app.post("/api/auth/register", async (req, res) => {
  const parsed = z.object({
    fullName: z.string().trim().min(2).max(100),
    email: z.string().trim().email().max(254).transform((v) => v.toLowerCase()),
    password: z.string().min(10).max(72),
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "اطلاعات ثبت‌نام معتبر نیست." });
  try {
    const passwordHash = await bcrypt.hash(parsed.data.password, 12);
    const user = await prisma.user.create({
      data: { ...parsed.data, passwordHash, role: "TEACHER" },
      select: { id: true, fullName: true, email: true, role: true, createdAt: true },
    });
    return res.status(201).json({ user, token: issueToken(user) });
  } catch (error) {
    if (typeof error === "object" && error !== null && "code" in error && error.code === "P2002") {
      return res.status(409).json({ error: "این ایمیل قبلاً ثبت شده است." });
    }
    console.error("Registration failed", error);
    return res.status(500).json({ error: "خطا در ثبت‌نام." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const parsed = z.object({
    email: z.string().trim().email().transform((v) => v.toLowerCase()),
    password: z.string().min(1).max(72),
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "ایمیل یا رمز عبور نامعتبر است." });
  try {
    const user = await prisma.user.findUnique({ where: { email: parsed.data.email } });
    if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
      return res.status(401).json({ error: "ایمیل یا رمز عبور اشتباه است." });
    }
    const safeUser = { id: user.id, fullName: user.fullName, email: user.email, role: user.role };
    return res.json({ user: safeUser, token: issueToken(user) });
  } catch (error) {
    console.error("Login failed", error);
    return res.status(500).json({ error: "خطا در ورود." });
  }
});

app.get("/api/auth/me", async (req, res) => {
  const header = req.header("authorization");
  if (!header?.startsWith("Bearer ")) return res.status(401).json({ error: "نیاز به ورود است." });
  try {
    const payload = jwt.verify(header.slice(7), jwtSecret!) as TokenPayload;
    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, fullName: true, email: true, role: true, createdAt: true },
    });
    if (!user) return res.status(401).json({ error: "حساب کاربری یافت نشد." });
    return res.json({ user });
  } catch {
    return res.status(401).json({ error: "نشست معتبر نیست؛ دوباره وارد شوید." });
  }
});


const planCatalog = [
  { id: "FREE", title: "رایگان", description: "برای شروع و استفاده فردی", priceRial: null, limits: { classrooms: 2, studentsPerClass: 40, monthlyExams: 5 }, features: ["مدیریت کلاس و فراگیران", "حضور و غیاب", "دفتر نمرات پایه"] },
  { id: "PROFESSIONAL", title: "حرفه‌ای", description: "برای معلمان و مدرسان فعال", priceRial: null, limits: { classrooms: 30, studentsPerClass: 100, monthlyExams: 100 }, features: ["تمام امکانات رایگان", "گزارش‌های پیشرفته", "خروجی و پشتیبان‌گیری حرفه‌ای", "آزمون‌ساز و تحلیل عملکرد"] },
  { id: "SCHOOL", title: "مدارس و مؤسسات", description: "برای استفاده سازمانی و چندمعلمه", priceRial: null, limits: { classrooms: 500, studentsPerClass: 1000, monthlyExams: 1000 }, features: ["مدیریت چندمعلمه", "گزارش تجمیعی مدرسه", "مدیریت متمرکز کاربران"] },
] as const;

app.get("/api/billing/plans", (_req, res) => res.json({ plans: planCatalog, currency: "IRR", paymentEnabled: false }));

app.get("/api/billing/me", async (req, res) => {
  const header = req.header("authorization");
  if (!header?.startsWith("Bearer ")) return res.status(401).json({ error: "برای مشاهده اشتراک وارد شوید." });
  try {
    const payload = jwt.verify(header.slice(7), jwtSecret!) as TokenPayload;
    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, subscriptions: { orderBy: { createdAt: "desc" }, take: 1 } },
    });
    if (!user) return res.status(401).json({ error: "حساب کاربری یافت نشد." });
    const subscription = user.subscriptions[0];
    const isActive = !!subscription && subscription.status === "ACTIVE" && (!subscription.endsAt || subscription.endsAt > new Date());
    return res.json({
      plan: isActive ? subscription.plan : "FREE",
      status: isActive ? "ACTIVE" : "FREE",
      expiresAt: isActive ? subscription.endsAt : null,
      paymentEnabled: false,
    });
  } catch {
    return res.status(401).json({ error: "نشست معتبر نیست؛ دوباره وارد شوید." });
  }
});

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error("Unhandled API error", error);
  res.status(500).json({ error: "خطای داخلی سرور." });
});

const server = app.listen(port, () => console.log(`Education API listening on port ${port}`));
async function shutdown() {
  server.close();
  await prisma.$disconnect();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
