import { execFile } from "node:child_process";
export function run(arg, cb) {
  return execFile("/bin/ls", [arg], { shell: false }, cb);
}
