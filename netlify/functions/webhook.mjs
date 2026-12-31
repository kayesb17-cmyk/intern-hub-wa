import admin from "firebase-admin";

const PHONE_NUMBER_ID = "1529153680284329";
const CODE_TTL_MS = 5 * 60 * 1000;

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)),
  });
}
const db = admin.firestore();
const auth = admin.auth();

export default async (req) => {
  if (req.method === "GET") {
    const url = new URL(req.url);
    const mode = url.searchParams.get("hub.mode");
    const token = url.searchParams.get("hub.verify_token");
    const challenge = url.searchParams.get("hub.challenge");
    if (mode === "subscribe" && token === process.env.VERIFY_TOKEN) {
      return new Response(challenge, { status: 200 });
    }
    return new Response("Forbidden", { status: 403 });
  }

  if (req.method === "POST") {
    const body = await req.json();
    for (const entry of body.entry ?? []) {
      for (const change of entry.changes ?? []) {
        const value = change.value ?? {};
        if (value.metadata?.phone_number_id !== PHONE_NUMBER_ID) continue;
        for (const msg of value.messages ?? []) {
          if (msg.type !== "text") continue;
          const match = /VERIFY\s+(\d{4})/i.exec(msg.text?.body ?? "");
          if (match) {
            try {
              await completeLogin(match[1], msg.from);
            } catch (err) {
              console.error("verify failed", err.message);
            }
          }
        }
      }
    }
    return new Response("OK", { status: 200 });
  }

  return new Response("Method not allowed", { status: 405 });
};

async function completeLogin(code, phone) {
  const snap = await db.collection("phoneLogins")
    .where("code", "==", code)
    .where("status", "==", "waiting")
    .get();

  const now = Date.now();
  const doc = snap.docs
    .filter((d) => (d.get("createdAt")?.toMillis() ?? 0) > now - CODE_TTL_MS)
    .sort((a, b) => b.get("createdAt").toMillis() - a.get("createdAt").toMillis())[0];

  if (!doc) return;

  const uid = "phone_" + phone;
  const token = await auth.createCustomToken(uid);
  await doc.ref.update({ status: "done", token, uid });
}
