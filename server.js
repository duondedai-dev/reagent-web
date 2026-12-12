import "dotenv/config";
import express from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());
app.use(express.static("public"));

// Cấu hình từ biến môi trường trên server
const REAGENT_SECRET = Buffer.from(process.env.REAGENT_SECRET_KEY || "PHUCAN-INTERNAL-SECRET-KEY-2026", "utf8");
const TOKEN_SECRET = process.env.TOKEN_SECRET || "CHANGE-THIS-TOKEN-SECRET-2026";
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "PhucAn@2026";

const ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const EPOCH_MS = Date.UTC(2020, 0, 1);
const MS_PER_DAY = 86400000;
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // Phiên đăng nhập 12 giờ

const PRODUCTS = {
  1: "ISO 3P",
  2: "LYSE CBC",
  3: "LYSE DIFF",
  4: "CLEANER",
};

// ===== HỖ TRỢ XÁC THỰC AN TOÀN =====

function safeTextEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function signToken(username, role) {
  const payload = Buffer.from(
    JSON.stringify({ u: username, r: role, exp: Date.now() + TOKEN_TTL_MS })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  if (!safeTextEqual(sig, expectedSig)) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  const user = verifyToken(token);
  if (!user) {
    return res.status(401).json({ success: false, message: "Phiên đăng nhập hết hạn hoặc chưa đăng nhập." });
  }
  req.user = user;
  next();
}

// ===== LÕI TẠO & GIẢI MÃ 32 KÝ TỰ BASE36 =====

function hmacSha256(dataBuf) {
  return crypto.createHmac("sha256", REAGENT_SECRET).update(dataBuf).digest();
}

function fromBase36(code) {
  let num = 0n;
  for (const ch of code) {
    const val = ALPHABET.indexOf(ch);
    if (val === -1) throw new Error(`Ký tự không hợp lệ: ${ch}`);
    num = num * 36n + BigInt(val);
  }
  return num;
}

function generateReagentCode(productId, volumeMl, lotNum, expDateStr, seq = 1) {
  const [day, month, year] = String(expDateStr).split("/").map(Number);
  const expDays = Math.round((Date.UTC(year, month - 1, day) - EPOCH_MS) / MS_PER_DAY);

  if (!Number.isInteger(expDays) || expDays < 0 || expDays > 65535) {
    throw new Error("Hạn dùng không hợp lệ (từ 2020 đến 2199).");
  }
  if (!Number.isInteger(volumeMl) || volumeMl <= 0 || volumeMl > 16777215) {
    throw new Error("Dung tích (ml) không hợp lệ.");
  }
  if (!Number.isInteger(lotNum) || lotNum < 0 || lotNum > 4294967295) {
    throw new Error("Số lô phải là số nguyên (tối đa 9-10 chữ số).");
  }
  if (!Number.isInteger(seq) || seq < 1 || seq > 65535) {
    throw new Error("Số thứ tự thùng phải từ 1 đến 65535.");
  }

  const payload = Buffer.alloc(14);
  payload.writeUInt8(1, 0);
  payload.writeUInt16BE(productId, 1);
  payload.writeUIntBE(volumeMl, 3, 3);
  payload.writeUInt32BE(lotNum, 6);
  payload.writeUInt16BE(expDays, 10);
  payload.writeUInt16BE(seq, 12);

  const fullMac = hmacSha256(payload);
  const tag = fullMac.subarray(0, 6);
  const extra5Bits = fullMac[6] >> 3;

  const keystream = hmacSha256(Buffer.concat([Buffer.from("ENC"), tag])).subarray(0, 14);
  const cipher = Buffer.alloc(14);
  for (let i = 0; i < 14; i++) {
    cipher[i] = payload[i] ^ keystream[i];
  }

  const raw20 = Buffer.concat([cipher, tag]);
  const num165 = (BigInt("0x" + raw20.toString("hex")) << 5n) | BigInt(extra5Bits);
  return num165.toString(36).toUpperCase().padStart(32, "0");
}

function decodeReagentCode(code) {
  const clean = String(code || "").trim().toUpperCase();
  if (clean.length !== 32) throw new Error("Mã phải đúng 32 ký tự.");

  const num165 = fromBase36(clean);
  const extra5Bits = Number(num165 & 0x1fn);
  const hex20 = (num165 >> 5n).toString(16).padStart(40, "0");
  if (hex20.length > 40) throw new Error("Mã không đúng định dạng.");

  const raw20 = Buffer.from(hex20, "hex");
  const cipher = raw20.subarray(0, 14);
  const tag = raw20.subarray(14, 20);

  const keystream = hmacSha256(Buffer.concat([Buffer.from("ENC"), tag])).subarray(0, 14);
  const payload = Buffer.alloc(14);
  for (let i = 0; i < 14; i++) {
    payload[i] = cipher[i] ^ keystream[i];
  }

  const fullMac = hmacSha256(payload);
  if (!crypto.timingSafeEqual(tag, fullMac.subarray(0, 6)) || extra5Bits !== (fullMac[6] >> 3)) {
    throw new Error("Mã không hợp lệ hoặc đã bị chỉnh sửa.");
  }

  const productId = payload.readUInt16BE(1);
  const volumeMl = payload.readUIntBE(3, 3);
  const lotNum = payload.readUInt32BE(6);
  const expDays = payload.readUInt16BE(10);
  const seq = payload.readUInt16BE(12);

  const expTimeMs = EPOCH_MS + expDays * MS_PER_DAY;
  const expDate = new Date(expTimeMs);
  const dd = String(expDate.getUTCDate()).padStart(2, "0");
  const mm = String(expDate.getUTCMonth() + 1).padStart(2, "0");
  const yyyy = expDate.getUTCFullYear();

  return {
    valid: true,
    product_id: productId,
    product_name: PRODUCTS[productId] || `Mã #${productId}`,
    volume_ml: volumeMl,
    volume_l: volumeMl / 1000,
    lot: String(lotNum),
    expiry_date: `${dd}/${mm}/${yyyy}`,
    is_expired: Date.now() > expTimeMs + MS_PER_DAY - 1,
    seq,
  };
}

// ===== ROUTES API =====

app.post("/api/login", (req, res) => {
  const { username, password } = req.body || {};
  if (safeTextEqual(username, ADMIN_USER) && safeTextEqual(password, ADMIN_PASS)) {
    return res.json({ success: true, token: signToken(ADMIN_USER, "admin"), username: ADMIN_USER });
  }
  return res.status(401).json({ success: false, message: "Sai tài khoản hoặc mật khẩu." });
});

app.post("/api/reagents/generate", requireAuth, (req, res) => {
  try {
    const { product_id, volume_ml, lot, expiry_date, start_seq = 1, quantity = 1 } = req.body;
    const count = Math.min(Math.max(Number(quantity) || 1, 1), 500);
    const start = Number(start_seq) || 1;

    const codes = [];
    for (let i = 0; i < count; i++) {
      const seq = start + i;
      const code = generateReagentCode(Number(product_id), Number(volume_ml), Number(lot), expiry_date, seq);
      codes.push({ seq, code });
    }
    res.json({ success: true, codes });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

app.post("/api/reagents/verify", requireAuth, (req, res) => {
  try {
    const data = decodeReagentCode(req.body?.code);
    res.json({ success: true, data });
  } catch (err) {
    res.status(400).json({ success: false, message: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server chạy tại cổng ${PORT}`));