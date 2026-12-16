import fs from "fs";
import path from "path";
import { envConfig } from "./env.config";

function resolvePublicKey(): string {
  if (envConfig.jwt.publicKey && envConfig.jwt.publicKey.length > 0) {
    let key = envConfig.jwt.publicKey.trim();
    if (key.startsWith('"') && key.endsWith('"')) {
      key = key.slice(1, -1);
    }
    key = key.replace(/\\n/g, "\n");
    if (key.includes("BEGIN PUBLIC KEY")) {
      return key;
    }
    const resolvedPath = path.isAbsolute(key) ? key : path.resolve(process.cwd(), key);
    if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isFile()) {
      try {
        return fs.readFileSync(resolvedPath, "utf-8").trim();
      } catch {
        // ignore and try base64 decode below
      }
    }
    try {
      const decoded = Buffer.from(key, "base64").toString("utf-8").trim();
      if (decoded.includes("BEGIN PUBLIC KEY")) {
        return decoded;
      }
    } catch {
      // fallback to raw key
    }
    return key;
  }

  const candidatePaths = [
    path.resolve(process.cwd(), "keys", "public.key.pem"),
    path.resolve(process.cwd(), "keys", "public.pem"),
    path.resolve(__dirname, "../../keys", "public.key.pem"),
  ];

  for (const p of candidatePaths) {
    if (fs.existsSync(p)) {
      try {
        return fs.readFileSync(p, "utf-8").trim();
      } catch {}
    }
  }

  return "";
}

export const jwtConfig = {
  ...envConfig.jwt,
  publicKey: resolvePublicKey(),
};
