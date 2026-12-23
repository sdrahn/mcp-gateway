/* Smoke test of the Cockpit pages in a headless browser, against a stub
 * of cockpit.js with fixtures (cockpit-stub.js). Needs playwright-core and
 * a Chromium or Chrome binary:
 *
 *   npm install --no-save playwright-core
 *   CHROME=/usr/bin/google-chrome node cockpit/test/smoke.js
 */
"use strict";
const { chromium } = require("playwright-core");
const fs = require("fs");
const os = require("os");
const path = require("path");

// The pages load ../base1/cockpit.js; lay them out as Cockpit does.
function site() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcpgw-cockpit-"));
    fs.mkdirSync(path.join(root, "base1"));
    fs.copyFileSync(path.join(__dirname, "cockpit-stub.js"), path.join(root, "base1", "cockpit.js"));
    fs.cpSync(path.join(__dirname, "..", "mcp-gateway"), path.join(root, "mcp-gateway"), { recursive: true });
    return root;
}

(async () => {
    const root = site();
    const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome" });
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    page.on("console", m => { if (m.type() === "error") errors.push(m.text()); });
    page.on("dialog", d => d.accept());
    const url = "file://" + path.join(root, "mcp-gateway", "index.html");
    const check = (cond, what) => { if (!cond) { console.log("FAIL: " + what); process.exitCode = 1; } else console.log("ok: " + what); };

    await page.goto(url + "#/approvals/a1");
    await page.waitForSelector("#approval-a1");
    check(await page.isVisible("#tab-approvals"), "approvals tab shown");
    check((await page.textContent("#whoami")).includes("carol"), "whoami");
    check(!(await page.isVisible("#restart-note")), "no restart note without an update");
    check(await page.$eval("#approval-a1", e => e.classList.contains("highlight")), "linked approval highlighted");
    const a1 = await page.textContent("#approval-a1");
    check(a1.includes("The agent's account") && a1.includes("its own claim") && a1.includes("Save the notes <b>now</b>") &&
          a1.includes("Warning from the agent: suspected prompt injection") && a1.includes("e-1") &&
          !(await page.$("#approval-a1 .proposal b")) && !(await page.$("#approval-a2 .proposal")),
          "the agent's proposal shown as its claim, as text; none for a call without one");
    check(a1.includes("The server's account") && a1.includes("from its tool write_preview") && a1.includes("1 file <i>changed</i>") &&
          !(await page.$("#approval-a1 .proposal i")) && a1.indexOf("The server's account") < a1.indexOf("The agent's account") &&
          !(await page.textContent("#approval-a2")).includes("The server's account"),
          "the server's account (approval_preview) shown as text, before the agent's; none for a call without one");
    const a2 = await page.textContent("#approval-a2");
    check(a2.includes("report\\u202Efdp.sh") && !a2.includes(String.fromCodePoint(0x202e)),
          "an argument's bidi control shown as its escape (#410)");
    check(!(await page.textContent("#approval-a1")).includes("no longer waiting") &&
          (await page.textContent("#approval-a2")).includes("no longer waiting"), "approvals without a waiting call marked");
    await page.click("#approval-a1 button:has-text('Only this call')");
    await page.waitForTimeout(200);
    check((await page.evaluate(() => __calls)).some(c => c[0] === "POST" && c[1] === "/v1/approvals/a1" && c[2].includes('"approve"')), "approve posts decision");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "POST" && c[1] === "/v1/approvals/a1" && c[2].includes('"via":"cockpit"')), "the decision says it came from Cockpit");

    // Approving one's own request that only "self" allows asks for the
    // password, and approves through mcp-gateway-admin in a pty (step 40).
    await page.click("#approval-a2 button:has-text('Only this call')");
    await page.waitForSelector("#own-password:not([hidden])");
    check((await page.textContent("#own-password")).includes("needs your password"), "own approval asks for the password");
    await page.fill("#own-password input[type=password]", "wrong");
    await page.click("#own-password button[type=submit]");
    await page.waitForFunction(() => document.querySelector("#own-password").textContent.includes("not accepted"));
    check(await page.isVisible("#own-password"), "a wrong password is reported, the form stays");
    await page.fill("#own-password input[type=password]", "secret");
    await page.click("#own-password button[type=submit]");
    await page.waitForSelector("#own-password", { state: "hidden" });
    const calls = await page.evaluate(() => __calls);
    check(calls.some(c => c[0] === "spawn" && c[1] === "mcp-gateway-admin approvals approve a2 --scope once --yes" && c[3] === true),
          "the approval runs through mcp-gateway-admin in a pty");
    check(calls.some(c => c[0] === "spawn" && c[1].startsWith("mcp-gateway-admin approvals approve") && c[4] === "LC_ALL=C"),
          "... in the C locale, so that polkit's prompt is the one the page answers");
    check(calls.some(c => c[0] === "pty-close") && calls.filter(c => c[0] === "pty-input").map(c => c[1]).join() === "wrong,right",
          "the password is typed once per attempt, a second prompt ends the attempt");

    await page.click("#tabs button[data-tab=servers]");
    await page.waitForSelector("#servers .instance");
    check(!(await page.isVisible("#tab-approvals")) && await page.isVisible("#tab-servers"), "servers tab switch");
    const serversText = await page.textContent("#servers");
    check(serversText.includes("mcpsrv_fs_t") && serversText.includes("mcp-fs-i1.service") && serversText.includes("1 session"), "servers and instance shown");
    check(serversText.includes("alice via unix, context ctx_Q2xpZW50mcp-fs-i9.service"), "a context's instance names its context");
    check(serversText.includes("No running instances you may manage"), "server without instances");
    check(serversText.includes("privileged: no sandbox") && serversText.includes("call running"), "privileged server and busy instance shown");
    check(await page.$eval("#servers .card:nth-child(3) button.danger", b => b.disabled), "busy privileged instance cannot be stopped");
    check(serversText.includes("sandbox with CAP_SYS_ADMIN: every call by policy and approval"), "a server's capabilities shown");
    check(serversText.includes("previous definition: runs until no session uses it"), "instance of a previous definition marked");
    check(serversText.includes("removed from the configuration") && serversText.includes("server removed: stops once its calls end"),
          "removed server with its instance shown");
    check(!(await page.isVisible("#reload-status")), "no reload status when all is well");
    await page.waitForFunction(() => document.querySelector("#self-check").textContent.includes("Self-check:"));
    const selfCheckText = await page.textContent("#self-check");
    check(selfCheckText.includes("1 ok, 1 warning, 0 failed, 1 skipped") && selfCheckText.includes("WARN principals") &&
          selfCheckText.includes("bind them to a role"), "self-check summary with the warning and what to do");
    check(await page.$eval("#self-check details", d => !d.open), "the self-check folds to its summary without a failure");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "spawn" && c[1] === "mcp-gateway-admin doctor --no-start --json" && c[2] === "try"),
          "self-check runs the doctor without starting servers");
    await page.click("#reload");
    await page.waitForFunction(() => document.querySelector("#reload-result").textContent === "Reloaded.");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "spawn" && c[1] === "systemctl reload mcp-gateway.service" && c[2] === "require"),
          "reload runs systemctl reload with administrative access");
    await page.click("#servers button:has-text('Show log')");
    await page.waitForFunction(() => document.querySelector("pre.log").textContent.includes("started"));
    check(true, "instance log shown");
    check((await page.textContent("pre.log")).includes("Landlock rules (landlock in its definition) are the likely cause"),
          "a refused access under Landlock names the rules");
    check((await page.textContent("#servers .card:first-child")).includes("· Landlock"), "a server under Landlock says so");
    check((await page.textContent("#servers")).includes("no network, sees the host's"), "a server with network_view: host says so");
    // Clients and Tasks are tabs of their own, with counts on the tabs.
    check(!(await page.isVisible("#clients")) && !(await page.isVisible("#tasks")), "servers tab holds no clients or tasks");
    await page.waitForFunction(() => document.querySelector("#tabs button[data-tab=clients] .count").textContent === "3");
    check(await page.textContent("#tabs button[data-tab=tasks] .count") === "1" &&
          await page.textContent("#tabs button[data-tab=approvals] .count") === "2", "tab counts: clients, running tasks, pending approvals");
    await page.click("#tabs button[data-tab=clients]");
    await page.waitForSelector("#clients tbody tr td");
    check(await page.isVisible("#tab-clients") && !(await page.isVisible("#tab-servers")), "clients tab switch");
    const clientsText = await page.textContent("#clients");
    check(clientsText.includes("kit 0.121.1") && clientsText.includes("2025-06-18 (capped by agents.max_version; asked for 2025-11-25)") &&
          clientsText.includes("all servers") && clientsText.includes("claude-code 2.1") && clientsText.includes("2026-07-28 (no session)") &&
          clientsText.includes("1 stream open") && clientsText.includes("https://idp.example.com"), "clients listed with their protocol");
    check(await page.$eval("#clients tr:nth-child(3) button", b => b.disabled), "an agent with nothing open cannot be ended");
    await page.click("#clients button:has-text('End'):not([disabled])");
    await page.waitForFunction(() => !document.querySelector("#clients").textContent.includes("kit 0.121.1"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "DELETE" && c[1] === "/v1/sessions/s1"), "end a client");
    check(await page.textContent("#tabs button[data-tab=clients] .count") === "2", "the clients count follows an End");
    await page.waitForSelector("#client-history tbody tr td");
    const history = await page.textContent("#client-history");
    check(history.includes("agent-patch-pilot via unix") && history.includes("custos-worker 0.4") && history.includes("2026-07-28 (no session)") &&
          history.includes("now (active") && history.includes("connected") && history.includes("ended by root (control API)") &&
          history.includes("12"), "the clients' history, connected ones and ended ones");
    const historyGets = () => page.evaluate(() => __calls.filter(c => c[0] === "GET" && c[1].startsWith("/v1/sessions/history?")).map(c => c[1]));
    const window24 = new URLSearchParams((await historyGets())[0].split("?")[1]);
    check(Math.abs(new Date(window24.get("until")) - new Date(window24.get("since")) - 86400000) < 2000 &&
          !window24.get("since").includes("."), "the last 24 hours by default, in RFC 3339");
    await page.selectOption("#history-filter select[name=window]", "604800");
    await page.waitForFunction(() => __calls.filter(c => c[1].startsWith("/v1/sessions/history?")).length >= 2);
    const window7 = new URLSearchParams((await historyGets()).pop().split("?")[1]);
    check(Math.abs(new Date(window7.get("until")) - new Date(window7.get("since")) - 7 * 86400000) < 2000, "another time frame");
    check(!(await page.isVisible("#history-range")), "no range fields for a preset frame");
    await page.selectOption("#history-filter select[name=window]", "custom");
    check(await page.isVisible("#history-range"), "a custom range");
    await page.fill("#history-filter input[name=text]", "patch-pilot");
    await page.click("#history-filter button");
    await page.waitForFunction(() => !document.querySelector("#client-history").textContent.includes("bob"));
    check((await page.textContent("#client-history")).includes("agent-patch-pilot"), "the history filtered by user");
    await page.click("#tabs button[data-tab=tasks]");
    await page.waitForSelector("#tasks tbody tr td");
    const tasksText = await page.textContent("#tasks");
    check(tasksText.includes("zypp / confirm_install") && tasksText.includes("running") &&
          tasksText.includes("result not fetched yet") && tasksText.includes("https://idp.example.com"), "tasks listed");
    check(await page.$$eval("#tasks button:has-text('Cancel')", bs => bs.length) === 1, "only a running task can be cancelled");
    await page.click("#tasks button:has-text('Cancel')");
    await page.waitForFunction(() => document.querySelector("#tasks").textContent.includes("cancelled by carol (control API)"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "POST" && c[1] === "/v1/tasks/t1/cancel"), "cancel task");
    check(await page.isHidden("#tabs button[data-tab=tasks] .count"), "no running task: no count");
    await page.click("#tabs button[data-tab=servers]");
    await page.waitForSelector("#servers .instance");
    await page.click("#servers button:has-text('Stop'):not([disabled])");
    await page.waitForFunction(() => !document.querySelector("#servers").textContent.includes("mcp-fs-i1.service"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "DELETE" && c[1] === "/v1/instances/i1"), "stop instance");

    // Sign-ins: the user's own with Sign out, a waiting one with its link,
    // and others' with Revoke.
    const signInText = await page.textContent("#servers");
    check(signInText.includes("each user signs in") && signInText.includes("Sign-in waiting for you") &&
          signInText.includes("You (carol) via unix") && signInText.includes("token expires") &&
          signInText.includes("scope mcp.read"), "sign-ins shown");
    check(await page.getAttribute("#servers a:has-text('Sign in')", "href") === "https://as.example.com/authorize?state=s1" &&
          await page.getAttribute("#servers a:has-text('Sign in')", "rel") === "noopener noreferrer", "sign-in link");
    await page.click("#servers button:has-text('Revoke')");
    await page.waitForFunction(() => !document.querySelector("#servers").textContent.includes("signed in 2 h ago"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "DELETE" && c[1] === "/v1/sign-ins/tickets?principal=alice&transport=unix"),
          "revoke another principal's sign-in");
    check(await page.isHidden("#error"), "revoked at the authorization server: no message");
    await page.click("#servers button:has-text('Sign out')");
    await page.waitForFunction(() => document.querySelector("#servers").textContent.includes("You are not signed in to tickets"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "DELETE" && c[1] === "/v1/sign-ins/tickets"), "sign out");
    check((await page.textContent("#error")).includes("stay valid there until they expire"), "not revoked: said so");

    // A failed reload and keys that need a restart are shown; a reload
    // that fails says so.
    await page.goto(url.replace("index.html", "index.html?reload") + "#/servers");
    await page.waitForSelector("#reload-status:not([hidden])");
    const reloadText = await page.textContent("#reload-status");
    check(reloadText.includes("gateway.yaml was not reloaded") && reloadText.includes("did not find expected key") &&
          reloadText.includes("Restart needed") && reloadText.includes("socket_group"), "reload status shown");
    await page.click("#reload");
    await page.waitForFunction(() => document.querySelector("#error").textContent.includes("Reloading failed"));
    check(true, "a failed reload is reported");

    await page.goto(url + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    check((await page.textContent("#policy-status")).includes("r42"), "bundle revision shown");
    check(await page.isVisible("#bundle-note"), "bundle note shown");
    const bindings = await page.textContent("#bindings");
    check(bindings.includes("wheel") && bindings.includes("admin") && bindings.includes("dev"), "bindings listed");
    check((await page.textContent("#roles")).includes("approval via url"), "permission flags");
    check((await page.textContent("#roles")).includes("Shipped with the systemd server setup"), "shipped role shown");
    const scopesText = await page.textContent("#roles");
    check(scopesText.includes("mcp:admin: unlimited") && scopesText.includes("mcp:read: roles developer") &&
          scopesText.includes("mcp:git: server git: tool *") && scopesText.includes("Without \"default\""), "token scope ceilings shown");
    check(await page.$eval("#binding-add select[name=role]", s => [...s.options].some(o => o.value === "systemd-reader")),
          "shipped role offered for bindings");
    // data.json in force: saving writes data.yaml, and says so.
    check((await page.textContent("#rbac-origin")).includes("Converting it, or saving, writes /etc/mcp-gateway/policy/rbac/data.yaml"),
          "saving to data.yaml beside data.json noted");
    check((await page.textContent("#rbac-path")) === "/etc/mcp-gateway/policy/rbac/data.json", "the file in force named");
    check((await page.textContent("#rbac-origin")).includes("data.json is JSON, which is no longer read since 1.7: until it is converted, the gateway denies every request") &&
          await page.isVisible("#rbac-convert"), "role data in JSON: no longer read, conversion offered");
    await page.fill("#binding-add input[name=name]", "alice");
    await page.selectOption("#binding-add select[name=role]", "developer");
    const writes = () => page.evaluate(() => __calls.filter(c => c[0] === "policy-write"));
    const writesBefore = (await writes()).length;
    await page.click("#binding-add button[type=submit]");
    // What changes: shown first, saved on confirmation.
    await page.waitForSelector("#whatif:not([hidden])");
    const preview = await page.textContent("#whatif");
    check(preview.includes("alters 1 decision") && preview.includes("write_file") && preview.includes("needs approval") &&
          preview.includes("Not checked: db"), "changes previewed: " + preview.replace(/\s+/g, " ").slice(0, 200));
    check((await writes()).length === writesBefore, "not saved before confirmation");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "policy-check" && c[1] === "write --dry-run"),
          "checked with policy write --dry-run first");
    await page.click("#whatif-save");
    await page.waitForFunction(() => document.querySelector("#bindings").textContent.includes("alice"));
    check(await page.isHidden("#whatif"), "preview closed after saving");
    let saved = (await writes()).pop();
    check(saved && saved[1] === "write" && JSON.parse(saved[2]).bindings.users.alice[0] === "developer", "binding saved with policy write");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "spawn" && c[1] === "mcp-gateway-admin policy write" && c[2] === "require"),
          "written with administrative access");
    check((await page.textContent("#rbac-path")) === "/etc/mcp-gateway/policy/rbac/data.yaml" &&
          (await page.textContent("#rbac-origin")).includes("data.json is ignored"), "data.yaml in force now, data.json named as ignored");
    check(await page.isHidden("#rbac-convert") && !(await page.textContent("#rbac-origin")).includes("no longer read"),
          "nothing to convert once data.yaml is in force");
    await page.click("#bindings button[aria-label='Remove role developer from alice']");
    await page.waitForFunction(() => !document.querySelector("#bindings").textContent.includes("alice"));
    saved = (await writes()).pop();
    check(!("alice" in JSON.parse(saved[2]).bindings.users), "binding removed");
    // The raw editor shows YAML, comments included, and saves it as it is.
    await page.click("#rbac-raw summary");
    check((await page.inputValue("#rbac-yaml")).includes("# who may do what: ticket 7"), "the raw editor shows the YAML with its comments");
    const before = (await writes()).length;
    await page.fill("#rbac-yaml", "# a role nobody has\n" + JSON.stringify({ roles: {}, bindings: { users: { x: ["nope"] } } }));
    await page.click("#rbac-save");
    await page.waitForTimeout(200);
    check((await page.textContent("#error")).includes("unknown role"), "validation error shown");
    check((await writes()).length === before, "invalid data not saved");
    // So is data the schema check (policy write --dry-run) refuses.
    await page.fill("#rbac-yaml", JSON.stringify({ roles: { developer: { permissions: [
        { server: "fs", tool: "write_file", require_aproval: true }] } } }));
    await page.click("#rbac-save");
    await page.waitForTimeout(200);
    check((await page.textContent("#error")).includes("'require_aproval' not allowed"), "schema problem shown");
    check((await writes()).length === before, "data failing the schema not saved");
    await page.fill("#rbac-yaml", "roles: [");
    await page.click("#rbac-save");
    await page.waitForTimeout(200);
    check((await page.textContent("#error")).includes("not valid YAML"), "YAML that does not parse refused");
    const yamlRaw = "# mine, with a comment\n" + JSON.stringify(JSON.parse(await page.evaluate(() => JSON.stringify(rbac))));
    await page.fill("#rbac-yaml", yamlRaw);
    await page.click("#rbac-save");
    await page.waitForFunction(n => __calls.filter(c => c[0] === "policy-write").length > n, before);
    saved = (await writes()).pop();
    check(saved[1] === "write --yaml" && saved[2] === yamlRaw, "raw YAML written as it is (policy write --yaml)");

    // Signing from the page: the key is on the host (stub default).
    check(await page.isVisible("#bundle-sign"), "sign button with a local key");
    check((await page.textContent("#bundle-note-text")).includes("not active yet"), "unsigned changes noted");
    await page.click("#bundle-sign");
    await page.waitForFunction(() => document.querySelector("#bundle-sign-output").textContent.includes("wrote"));
    const sign = (await page.evaluate(() => __calls)).find(c => c[0] === "spawn" && c[1].startsWith("mcp-policy-bundle"));
    check(sign && sign[2] === "require" && /^mcp-policy-bundle -r cockpit-carol-\d{8}T\d{6}Z$/.test(sign[1]),
          "signs as administrator with a named revision: " + (sign && sign[1]));
    check(!(await page.textContent("#bundle-note-text")).includes("not active yet"), "signed changes no longer noted");

    // No role data in /etc: the shipped default is shown; saving writes
    // only the difference, to a drop-in of its own, and the default stays
    // in force.
    await page.goto(url.replace("index.html", "index.html?default") + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    check(await page.isVisible("#rbac-origin") && (await page.textContent("#rbac-origin")).includes("the shipped default is in force") &&
          (await page.textContent("#rbac-origin")).includes("/etc/mcp-gateway/policy/rbac.d/50-mcp-gateway-admin.yaml"),
          "the shipped default in force and the drop-in written are noted");
    check((await page.evaluate(() => __calls)).some(c => c[0] === "spawn" && c[1] === "mcp-gateway-admin policy show"),
          "the role data in force read with policy show");
    await page.fill("#binding-add input[name=name]", "erin");
    await page.selectOption("#binding-add select[name=role]", "admin");
    await page.click("#binding-add button");
    await page.waitForFunction(() => document.querySelector("#whatif") && !document.querySelector("#whatif").hidden ||
                               document.querySelector("#bindings").textContent.includes("erin"));
    if (await page.isVisible("#whatif-save")) await page.click("#whatif-save");
    await page.waitForFunction(() => document.querySelector("#bindings").textContent.includes("erin"));
    saved = (await writes()).pop();
    check(saved && !JSON.parse(saved[2]).roles && JSON.parse(saved[2]).bindings.users.erin[0] === "admin",
          "saving writes only the change (the drop-in), not a copy of the default");
    check((await page.textContent("#rbac-origin")).includes("the shipped default is in force"), "the default stays in force");
    check(!(await page.isHidden("#rbac-merged")), "the merged role data is shown beside the drop-in");
    // A binding of the default is taken away by a removal in the drop-in.
    const row = page.locator("#bindings tbody tr", { hasText: "wheel" });
    check(await row.locator(".chip.locked").count() === 0, "entries of the default can be removed from the page");
    await row.locator("button.chip").first().click();
    await page.waitForFunction(() => __calls.filter(c => c[0] === "policy-write").length > 1);
    saved = (await writes()).pop();
    check(saved && JSON.parse(saved[2]).remove.bindings.groups.wheel.length === 1 && JSON.parse(saved[2]).bindings.users.erin,
          "removing a binding of the default writes a removal into the drop-in");
    // data.json in force, converted with the button.
    await page.goto(url + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    await page.click("#rbac-convert");
    await page.waitForFunction(() => document.querySelector("#rbac-path").textContent.endsWith("data.yaml"));
    check((await page.evaluate(() => __calls)).some(c => c[0] === "spawn" &&
          c[1] === "mcp-gateway-admin policy convert /etc/mcp-gateway/policy/rbac/data.json" && c[2] === "require"),
          "converted with policy convert, with administrative access");
    check(await page.isHidden("#rbac-convert") && (await page.textContent("#rbac-origin")).includes("data.json is ignored") &&
          (await page.inputValue("#rbac-yaml")).startsWith("# Role data, converted from data.json"),
          "after converting: data.yaml in force and shown, data.json ignored");
    // data.yaml in force: edited like any role data.
    await page.goto(url.replace("index.html", "index.html?yaml") + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    check(await page.isHidden("#rbac-origin") && (await page.textContent("#rbac-path")).endsWith("data.yaml"), "data.yaml in force, nothing to note");
    check(!(await page.$eval("#rbac-save", b => b.disabled)), "the raw editor saves data.yaml");
    await page.fill("#binding-add input[name=name]", "frank");
    await page.selectOption("#binding-add select[name=role]", "admin");
    await page.click("#binding-add button");
    await page.waitForFunction(() => document.querySelector("#whatif") && !document.querySelector("#whatif").hidden ||
                               document.querySelector("#bindings").textContent.includes("frank"));
    if (await page.isVisible("#whatif-save")) await page.click("#whatif-save");
    await page.waitForFunction(() => document.querySelector("#bindings").textContent.includes("frank"));
    check(JSON.parse((await writes()).pop()[2]).bindings.users.frank, "a binding saved into data.yaml");

    const policyPage = url.replace("index.html", "index.html?source=server");
    await page.goto(policyPage + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    await page.waitForFunction(() => document.querySelector("#bundle-note-text").textContent !== "");
    check(!(await page.isVisible("#bundle-sign")) && (await page.textContent("#bundle-note-text")).includes("bundle server"),
          "no signing for bundles from a bundle server");
    await page.goto(url.replace("index.html", "index.html?nokey") + "#/policy");
    await page.waitForSelector("#bindings tbody tr td");
    await page.waitForFunction(() => document.querySelector("#bundle-note-text").textContent !== "");
    check(!(await page.isVisible("#bundle-sign")) && (await page.textContent("#bundle-note-text")).includes("-G"),
          "without a key: hint to create one");

    await page.goto(url + "#/audit");
    await page.click("#audit-filter button[type=submit]");
    await page.waitForSelector("#audit tbody tr td");
    let rows = await page.$$eval("#audit tbody tr", trs => trs.map(t => t.textContent));
    check(rows.length === 3, "three audit records (non-audit line skipped): " + rows.length);
    check(rows[0].includes("read_file") && rows[0].includes("/x"), "newest first, full args shown");
    await page.selectOption("#audit-filter select[name=effect]", "deny");
    rows = await page.$$eval("#audit tbody tr", trs => trs.map(t => t.textContent));
    check(rows.length === 1 && rows[0].includes("denied by policy") && rows[0].includes("abcdef0123456789"), "deny filter");
    await page.selectOption("#audit-filter select[name=effect]", "event");
    rows = await page.$$eval("#audit tbody tr", trs => trs.map(t => t.textContent));
    check(rows.length === 1 && rows[0].includes("mcp-approval") && rows[0].includes("carol"), "event filter");
    await page.selectOption("#audit-filter select[name=effect]", "");
    await page.fill("#audit-filter input[name=text]", "bob");
    rows = await page.$$eval("#audit tbody tr", trs => trs.map(t => t.textContent));
    check(rows.length === 1 && rows[0].includes("bob"), "text filter");

    // After an update the page says that a restart is pending.
    await page.goto(url + "?restart#/approvals");
    await page.waitForSelector("#restart-note:not([hidden])");
    check((await page.textContent("#restart-note")).includes("restarted"), "restart note after an update");

    // Narrow screens: no horizontal scrolling.
    await page.setViewportSize({ width: 390, height: 800 });
    for (const tab of ["approvals", "servers", "clients", "tasks", "policy", "audit"]) {
        await page.goto(url + "#/" + tab);
        await page.waitForTimeout(200);
        const wide = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
        check(!wide, tab + " fits a narrow screen");
    }

    check(errors.length === 0, "no page errors " + JSON.stringify(errors));
    await browser.close();
    fs.rmSync(root, { recursive: true, force: true });
})().catch(e => { console.error(e); process.exit(1); });
