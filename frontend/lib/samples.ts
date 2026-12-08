export interface CodeSample {
  name: string;
  language: string;
  code: string;
}

export const TYPESCRIPT_SAMPLE: CodeSample = {
  name: "Next.js checkout route",
  language: "typescript",
  code: `// app/api/checkout/route.ts
import { NextResponse } from "next/server";
import Stripe from "stripe";

const stripe = new Stripe("sk_live_DEMOONLY0000000000");
const openaiKey = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";

export async function POST(req: Request) {
  const { userId } = await req.json();
  const rows = await db.query(\`SELECT * FROM users WHERE id = \${userId}\`);

  await stripe.charges.create({ amount: 4999, currency: "usd" });
  return NextResponse.json({ ok: true, rows });
}

export function Bio({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
`,
};

export const PYTHON_SAMPLE: CodeSample = {
  name: "FastAPI admin route",
  language: "python",
  code: `# app/main.py
from fastapi import FastAPI
from supabase import create_client

app = FastAPI()

SUPABASE_URL = "https://demoproject.supabase.co"
SUPABASE_SERVICE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9wcm9qZWN0Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.ZGVtby1zaWduYXR1cmUtbm90LXJlYWw"
openai_api_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

@app.get("/api/admin/users")
async def list_users(org_id: str):
    return db.fetch_all(f"SELECT * FROM users WHERE org = '{org_id}'")

@app.get("/api/health")
async def health():
    return {"status": "ok"}
`,
};

export function sampleForLanguage(language: string): CodeSample {
  return language === "python" ? PYTHON_SAMPLE : TYPESCRIPT_SAMPLE;
}

export interface ProjectSample {
  name: string;
  files: { path: string; content: string }[];
}

export const PROJECT_SAMPLE: ProjectSample = {
  name: "acme-shop",
  files: [
    {
      path: "package.json",
      content: `{
  "name": "acme-shop",
  "private": true,
  "dependencies": {
    "next": "14.0.0",
    "react": "^18.2.0",
    "lodash": "4.17.0",
    "reactt": "^18.2.0",
    "stripe": "^14.0.0",
    "@supabase/supabase-js": "^2.39.0"
  }
}
`,
    },
    {
      path: "app/api/orders/route.ts",
      content: `import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";

const stripe = new Stripe("sk_live_DEMOONLY0000000000");
const supabaseAdmin = createClient(
  "https://demoproject.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9wcm9qZWN0Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.ZGVtby1zaWduYXR1cmUtbm90LXJlYWw"
);

export async function POST(req: Request) {
  const { userId, items } = await req.json();
  const { data } = await supabaseAdmin.from(\`orders_\${userId}\`).select("*");
  const total = items.reduce((sum: number, item: any) => sum + item.price, 0);

  await stripe.charges.create({ amount: total, currency: "usd" });
  return Response.json({ data });
}
`,
    },
    {
      path: "components/ReviewList.tsx",
      content: `export function ReviewList({ reviews }: { reviews: string[] }) {
  return (
    <div>
      {reviews.map((html, index) => (
        <div key={index} dangerouslySetInnerHTML={{ __html: html }} />
      ))}
    </div>
  );
}
`,
    },
    {
      path: "scripts/seed.py",
      content: `import sqlite3

SEED_TOKEN = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


def seed(conn, org):
    return conn.execute(f"SELECT * FROM users WHERE org = '{org}'").fetchall()
`,
    },
  ],
};
