/** Terminalden soru sorma — gizli girişte karakterler ekrana yazılmaz. */
import { createInterface } from "node:readline/promises";

export async function sor(soru, { varsayilan = "" } = {}) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const c = (await rl.question(varsayilan ? `${soru} [${varsayilan}]: ` : `${soru}: `)).trim();
    return c || varsayilan;
  } finally { rl.close(); }
}

export async function gizliSor(soru) {
  if (!process.stdin.isTTY) throw new Error("gizli giriş için etkileşimli bir terminal gerekli");
  process.stdout.write(`${soru}: `);
  const stdin = process.stdin;
  return new Promise((resolve) => {
    let buf = "";
    const bitir = () => { stdin.setRawMode(false); stdin.pause(); stdin.off("data", oku); process.stdout.write("\n"); };
    const oku = (parca) => {
      for (const c of parca) {
        if (c === "\r" || c === "\n") { bitir(); return resolve(buf); }
        if (c === "\u0003") { bitir(); process.exit(130); }
        if (c === "\u007f" || c === "\b") { buf = buf.slice(0, -1); continue; }
        buf += c;
      }
    };
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    stdin.on("data", oku);
    stdin.resume();
  });
}
