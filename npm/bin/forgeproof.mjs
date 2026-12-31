#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const [command, ...args] = process.argv.slice(2);
const isCommand = command === "audit" || command === "doctor";
const isHelp = (value) => value === "-h" || value === "--help";
if ((isHelp(command) && args.length === 0) || (isCommand && args.length === 1 && isHelp(args[0]))) {
  console.log([
    `Usage: forgeproof ${isCommand ? command : "<audit|doctor>"} [arguments...]`,
    "",
    ...(isCommand ? [] : [
      "Commands:",
      "  audit       Run the bundled audit script",
      "  doctor      Run the bundled doctor script",
      "",
    ]),
    "Options:",
    "  -h, --help  Show this help and exit",
    "",
    "Other arguments are passed unchanged to the bundled script.",
  ].join("\n"));
} else if (isCommand) {
  const script = fileURLToPath(new URL(`../integrations/${command}.mjs`, import.meta.url));
  const result = spawnSync(process.execPath, [script, ...args], { stdio: "inherit", shell: false });
  if (result.error) console.error(`forgeproof: could not start ${command}`);
  process.exitCode = result.status ?? 1;
} else {
  console.error("Usage: forgeproof <audit|doctor> [arguments...]");
  process.exitCode = 2;
}
