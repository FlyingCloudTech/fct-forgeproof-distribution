#!/usr/bin/env python3
"""Build the OpenAI plugin ZIP and check it. Offline by default; --live also calls the public MCP tools.

Checks documented limits only. It does not replace OpenAI's portal checks.
"""
import hashlib, json, pathlib, re, struct, sys, urllib.request, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
P = ROOT / "plugins/fct-forgeproof"
OUT = ROOT / "marketplace/fct-forgeproof-openai-1.0.0.zip"
FILES = [".codex-plugin/plugin.json", ".mcp.json", "README.md", "LICENSE", "NOTICE", "assets/logo.png", "skills/fct-forgeproof/SKILL.md"]
URL = "https://forgeproof.flyingcloudtech.com/mcp"
ENTRY = "7870b54be52852b6ed754dfef3ecb40460b52d1cfeed03ea1dd6c846a29558d9"
FILE = "210cf21158aeb3858604994fa54deb412ddd526b620346aaea23d1d539ffc95c"
failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print("PASS" if ok else "FAIL", name)


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["result"]


def call(name, args):
    return rpc("tools/call", {"name": name, "arguments": args})


with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as z:
    for f in FILES:
        info = zipfile.ZipInfo(f, (2026, 12, 31, 0, 0, 0))
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, (P / f).read_bytes())

with zipfile.ZipFile(OUT) as z:
    check("zip is intact and holds only the expected files", z.testzip() is None and z.namelist() == FILES)
    m, mcp = json.loads(z.read(".codex-plugin/plugin.json")), json.loads(z.read(".mcp.json"))
    skill, png = z.read(FILES[-1]).decode(), z.read("assets/logo.png")

ext = m["extensions"]["com.openai"]
ui, cases = m["interface"], ext["review"]["test_cases"]
check("name and version", bool(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", m["name"])) and len(m["name"]) <= 64 and bool(re.fullmatch(r"\d+\.\d+\.\d+", m["version"])))
for key, limit in {"displayName": 30, "shortDescription": 30, "longDescription": 4000, "developerName": 80, "category": 1024}.items():
    check(f"{key} is present and at most {limit} characters", 0 < len(ui[key]) <= limit)
for key in ("websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"):
    check(f"{key} is HTTPS", ui[key].startswith("https://") and len(ui[key]) <= 1024)
check("starter prompts", len(ui["defaultPrompt"]) <= 3 and all(len(p) <= 128 for p in ui["defaultPrompt"]))
check("five positive and three negative cases", len(cases["positive"]) == 5 and len(cases["negative"]) == 3)
check("case fields are complete", all(c.get(k) for c in cases["positive"] for k in ("description", "prompt", "tools_triggered", "expected_behavior")) and all(c.get(k) for c in cases["negative"] for k in ("description", "prompt")))
check("release notes", bool(ext["publication"]["release_notes"]))
check("no apps or hooks", "apps" not in m and "hooks" not in m)
check("manifest paths", m["skills"] == "./skills/" and m["mcpServers"] == "./.mcp.json" and ui["logo"] == ui["composerIcon"] == "./assets/logo.png")
server = mcp["mcpServers"]
check("one server, expected URL, auth none, no headers", len(server) == 1 and server["fct-forgeproof"]["url"] == URL and server["fct-forgeproof"]["extensions"]["com.openai"]["auth"] == {"type": "none"} and "headers" not in server["fct-forgeproof"])
w, h = struct.unpack(">II", png[16:24])
check("logo is a square PNG within limits", png[:8] == b"\x89PNG\r\n\x1a\n" and w == h and 48 <= w <= 4096 and len(png) <= 5 * 2**20)
check("skill has name and description", bool(re.match(r"---\nname: fct-forgeproof\ndescription: \S", skill)))

if "--live" in sys.argv:
    tools = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
    check("live: only the two documented tools", set(tools) == {"forgeproof_lookup", "forgeproof_verify_chain"})
    check("live: annotations are explicit", all(t["annotations"].get("readOnlyHint") is True and t["annotations"].get("destructiveHint") is False and t["annotations"].get("openWorldHint") is False for t in tools.values()))
    by_id = call("forgeproof_lookup", {"q": "1017"})["structuredContent"]
    check("live case 1: receipt by ID", by_id["id"] == 1017)
    check("live case 2: receipt by entry hash", call("forgeproof_lookup", {"q": ENTRY})["structuredContent"]["id"] == 1017)
    chain = call("forgeproof_verify_chain", {})["structuredContent"]
    check("live case 3: chain intact", chain["chainIntegrity"] is True and chain["invalidEntries"] == 0)
    check("live case 4: file hash matches", (by_id["fileHash"][7:] if by_id["fileHash"].startswith("sha256:") else by_id["fileHash"]).lower() == FILE)
    missing = call("forgeproof_lookup", {"q": "0" * 64})
    check("live case 5: missing receipt", missing.get("isError") is True and "No attestation found" in missing["content"][0]["text"])
    check("live negative 3: file path withheld", "withheld" in by_id["filePath"])

print("sha256", hashlib.sha256(OUT.read_bytes()).hexdigest(), OUT.name)
sys.exit(1 if failed else 0)
