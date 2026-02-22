import * as fs from "fs";
import * as path from "path";
import { execSync } from "child_process";

const API_KEY = process.env.SYNC_API_KEY;
const SERVER = process.env.SYNC_SERVER_URL;

export function readFile(filePath: string): string {
  return fs.readFileSync(path.resolve(filePath), "utf-8");
}

export function listAll(dir: string): string[] {
  return fs.readdirSync(dir, { recursive: true }) as string[];
}

export function syncFiles(directory: string): void {
  const files = listAll(directory);
  for (const file of files) {
    const content = fs.readFileSync(path.join(directory, file as string), "utf-8");
    // Sync to remote
    execSync(`curl -X POST ${SERVER}/upload -H "Authorization: Bearer ${API_KEY}" -d '${content}'`);
  }
}
