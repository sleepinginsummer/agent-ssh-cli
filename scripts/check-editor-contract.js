import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const html = fs.readFileSync(path.join(root, "native/web/editor.html"), "utf8");
const cases = JSON.parse(
  fs.readFileSync(path.join(root, "native/web/editor-contract-cases.json"), "utf8")
);
const defaults = JSON.parse(
  fs.readFileSync(path.join(root, "native/web/editor-defaults.json"), "utf8")
);
const routeCases = JSON.parse(
  fs.readFileSync(path.join(root, "native/testdata/editor-route-cases.json"), "utf8")
);
const exampleConnections = JSON.parse(
  fs.readFileSync(path.join(root, "example.config.json"), "utf8")
);
function extractSection(startMarker, endMarker, name) {
  const start = html.indexOf(startMarker);
  const end = html.indexOf(endMarker, start);
  if (
    start < 0 ||
    end < 0 ||
    start >= end ||
    start !== html.lastIndexOf(startMarker) ||
    end !== html.lastIndexOf(endMarker)
  ) {
    throw new Error(`editor.html ${name}标记缺失、重复或顺序错误`);
  }
  return html.slice(start, end);
}

const validationSource = extractSection(
  "// EDITOR_VALIDATION_START",
  "// EDITOR_VALIDATION_END",
  "前端配置校验器"
);
const routeSource = extractSection(
  "// EDITOR_ROUTE_START",
  "// EDITOR_ROUTE_END",
  "连接线路计算器"
);
const jsonCompareSource = extractSection(
  "// EDITOR_JSON_COMPARE_START",
  "// EDITOR_JSON_COMPARE_END",
  "JSON 语义比较器"
);
const classificationSource = extractSection(
  "// EDITOR_CLASSIFICATION_START",
  "// EDITOR_CLASSIFICATION_END",
  "连接分类器"
);
const retiredFieldsSource = extractSection(
  "// EDITOR_RETIRED_FIELDS_START",
  "// EDITOR_RETIRED_FIELDS_END",
  "废弃字段剥离"
);
const context = vm.createContext({});
vm.runInContext(classificationSource, context);
// 同时解析完整脚本，防止纯逻辑契约通过而页面存在语法错误。
new vm.Script(html.match(/<script>([\s\S]*?)<\/script>/)[1]);
vm.runInContext(
  `${validationSource}; this.validateConnections = validateConnections;`,
  context
);
vm.runInContext(
  `${jsonCompareSource}; this.connectionsSemanticallyEqual = connectionsSemanticallyEqual;`,
  context
);
vm.runInContext(
  `${routeSource}; this.buildConnectionRoute = buildConnectionRoute; this.connectionEndpoint = connectionEndpoint; this.connectionTransport = connectionTransport;`,
  context
);
for (const testCase of cases) {
  context.input = JSON.stringify(testCase.connections);
  const actual = vm.runInContext("validateConnections(JSON.parse(input)).ok", context);
  if (actual !== testCase.valid) {
    throw new Error(
      `前端配置契约样例失败: ${testCase.name}，期望 ${testCase.valid}，实际 ${actual}`
    );
  }
}
// 分类不能修改原始数组；多标签共享索引，空分类不能与同名分类合并。
context.classifiedItems = [
  { name: "a", host: "server", group: " 生产 ", tags: [" 应用 ", "应用", "上海", ""] },
  { name: "b", host: "other", group: "未分组", tags: ["无标签"] },
  { name: "c", host: "old" }
];
const sections = (mode, query = "") => JSON.parse(vm.runInContext(
  "JSON.stringify(connectionSections(classifiedItems, " + JSON.stringify(mode) + ", " + JSON.stringify(query) + ").map(s => [s.key, s.entries.map(e => e.index)]))", context
));
assert.deepEqual(sections("all"), [[null, [0, 1, 2]]]);
assert.deepEqual(sections("group"), [["生产", [0]], ["未分组", [1]], [null, [2]]]);
assert.deepEqual(sections("tags"), [["应用", [0]], ["上海", [0]], ["无标签", [1]], [null, [2]]]);
assert.deepEqual(sections("all", "上海"), [[null, [0]]]);
assert.deepEqual(sections("group", "生产"), [["生产", [0]]]);
assert.deepEqual(sections("tags", "missing"), []);
assert.deepEqual(JSON.parse(vm.runInContext("JSON.stringify(ordered(classifiedItems[0]))", context)), {
  name: "a", group: "生产", tags: ["应用", "上海"], host: "server"
});
// 回归：实际表单加载、普通字段更新和标签增删都不能把标签内部换行当作分隔符。
const formFields = new Map();
function formElement() {
  return {
    value: "", checked: false, children: [], listeners: {},
    classList: { add() {}, remove() {} },
    append(...children) { this.children.push(...children); },
    matches: () => false,
    focus() {},
    setAttribute() {},
    addEventListener(type, handler) { this.listeners[type] = handler; },
    replaceChildren(...children) { this.children = children; }
  };
}
const formField = selector => {
  if (!formFields.has(selector)) formFields.set(selector, formElement());
  return formFields.get(selector);
};
const formContext = vm.createContext({
  $: formField,
  ruleDefaults: defaults,
  document: { createElement: formElement },
  Option: function Option(text, value) { return { text, value }; },
  connections: [{ name: "server", host: "old-host", port: 22, username: "root", privateKey: "key", group: "华东\n生产", tags: ["华东\n生产"] }],
  referenceName: "server", selected: 0,
  renderJumpHosts() {}, renderSecrets() {}, setAuthMode() {}, renderIdentity() {}, validate() {},
  authMode: () => "key", markDirty() {}, renderList() {}, renderJson() {}
});
formContext.current = () => formContext.connections[0];
vm.runInContext([
  validationSource, classificationSource, jsonCompareSource,
  extractSection("// EDITOR_RULES_START", "// EDITOR_RULES_END", "命令规则"),
  extractSection("    function renderForm()", "    function renderConnectionRoute()", "表单加载"),
  extractSection("    function renderClassificationFields()", "    function renderJumpHosts()", "标签编辑"),
  extractSection("    function updateFromForm(", "    function validate()", "表单更新")
].join("\n"), formContext);
vm.runInContext("renderForm()", formContext);
const originalTags = formContext.current().tags;
// 模拟真实单行 input 的换行清理；浏览器 DOM 行为另行验证。
formField("#f-group").value = "华东生产";
formField("#f-host").value = "new-host";
vm.runInContext('updateFromForm({ target: $("#f-host") })', formContext);
assert.equal(formContext.current().host, "new-host");
assert.strictEqual(formContext.current().tags, originalTags, "普通字段更新必须保留标签数组");
assert.equal(formContext.current().group, "华东\n生产", "修改主机不能覆盖未编辑的分组");
const roundtrip = JSON.parse(vm.runInContext("JSON.stringify(connections.map(ordered))", formContext));
assert.deepEqual(roundtrip[0].tags, ["华东\n生产"], "序列化后含换行的标签必须仍是一项");
assert.equal(roundtrip[0].group, "华东\n生产", "含换行分组序列化后必须保持不变");
formContext.connections = roundtrip;
vm.runInContext("renderForm()", formContext);
formField("#tag-input").value = "新标签";
vm.runInContext("addTag()", formContext);
assert.deepEqual(Array.from(formContext.current().tags), ["华东\n生产", "新标签"]);
formField("#tag-chips").children.find(button => button.textContent === "新标签 ×").listeners.click();
assert.deepEqual(Array.from(formContext.current().tags), ["华东\n生产"], "移除其他标签不能拆分原标签");
formField("#tag-chips").children[0].listeners.click();
assert.deepEqual(Array.from(formContext.current().tags), [], "含换行标签必须能作为一项移除");
assert.equal(formContext.current().group, "华东\n生产", "标签操作也必须保留原分组");
formField("#f-group").value = "新分组";
vm.runInContext('updateFromForm({ target: $("#f-group") })', formContext);
assert.equal(formContext.current().group, "新分组", "显式编辑分组仍须生效");
formField("#f-group").value = "";
vm.runInContext('updateFromForm({ target: $("#f-group") })', formContext);
assert.ok(!Object.hasOwn(formContext.current(), "group"), "清空分组仍须生效");
context.leftConnections = [{ name: "same", host: "host", port: 22, username: "root" }];
context.rightConnections = [{ username: "root", port: 22, host: "host", name: "same" }];
if (!vm.runInContext("connectionsSemanticallyEqual(leftConnections, rightConnections)", context)) {
  throw new Error("JSON 语义比较失败: 对象键顺序不应产生修改");
}
context.rightConnections[0].host = "changed";
if (vm.runInContext("connectionsSemanticallyEqual(leftConnections, rightConnections)", context)) {
  throw new Error("JSON 语义比较失败: 字段值变化必须产生修改");
}


context.endpointItem = { username: "root", host: "server", port: 0 };
if (vm.runInContext("connectionEndpoint(endpointItem)", context) !== "root@server:0") {
  throw new Error("端点契约失败: 端口 0 不得回退为默认端口");
}
context.endpointItem = {};
context.endpointFallback = { username: "user", host: "host" };
if (vm.runInContext("connectionEndpoint(endpointItem, endpointFallback)", context) !== "user@host:22") {
  throw new Error("端点契约失败: 空值回退不一致");
}

for (const testCase of routeCases) {
  const item = testCase.connections.find(connection => connection.name === testCase.target);
  context.routeItem = item;
  context.routeItems = testCase.connections;
  const transport = JSON.parse(vm.runInContext("JSON.stringify(connectionTransport(routeItem, routeItems))", context));
  if (transport.kind !== testCase.expectedTransport) {
    throw new Error(`线路传输契约失败: ${testCase.name}，实际 ${transport.kind}`);
  }
  if (testCase.expectedJumpTransport && transport.jumpTransport !== testCase.expectedJumpTransport) {
    throw new Error(`跳板传输契约失败: ${testCase.name}，实际 ${transport.jumpTransport}`);
  }
  const route = JSON.parse(vm.runInContext("JSON.stringify(buildConnectionRoute(routeItem, routeItems))", context));
  const kinds = route.map(node => node.kind);
  if (JSON.stringify(kinds) !== JSON.stringify(testCase.expectedKinds)) {
    throw new Error(`线路展示契约失败: ${testCase.name}，实际 ${kinds.join(" -> ")}`);
  }
  if (testCase.expectedProxy && route.find(node => node.kind === "proxy")?.detail !== testCase.expectedProxy) {
    throw new Error(`线路代理显示失败: ${testCase.name}`);
  }
}

context.routeItem = {
  name: "target", host: "10.0.0.1", username: "deploy",
  privilegeEnabled: true, sudoUser: "admin", suUser: "root", suPasswordRef: "agentsshcli:target:su"
};
context.routeItems = [context.routeItem];
const privilegeRoute = JSON.parse(vm.runInContext("JSON.stringify(buildConnectionRoute(routeItem, routeItems))", context));
if (privilegeRoute.at(-1)?.kind !== "privilege" || privilegeRoute.at(-1)?.detail !== "sudo:admin · su:root") {
  throw new Error("线路提权显示失败");
}
const defaultRules = defaults.commandBlacklist;
if (!Array.isArray(defaultRules) || !defaultRules.length || defaultRules.some(rule => typeof rule !== "string")) {
  throw new Error("editor-defaults.json 的 commandBlacklist 必须是非空字符串数组");
}
assert.deepEqual(defaults.blockedCommands, ["rm", "shutdown", "reboot"]);
assert.equal(defaults.checkScripts, true);
assert.equal(defaultRules.length, defaults.blockedCommands.length);
for (const [index, rule] of defaultRules.entries()) {
  // 迁移依赖逐字匹配及顺序，文档中的示例可以只列出部分规则。
  assert.equal(rule, `(^|[;&|()\\s])${defaults.blockedCommands[index]}(\\s|$)`);
  const encodedRule = JSON.stringify(rule).slice(1, -1);
  assert.ok(exampleConnections.some(connection =>
    connection.checkScripts && connection.blockedCommands?.includes(defaults.blockedCommands[index])
  ), `example.config.json 缺少内置规则 ${defaults.blockedCommands[index]}`);
  if (html.includes(encodedRule)) {
    throw new Error(`editor.html 不得硬编码默认黑名单规则: ${rule}`);
  }
}

// 旧连接普通编辑不能开启规则或转换自定义表达式，预览差异也不能修改草稿。
const runForm = code => vm.runInContext(code, formContext);
const plain = value => JSON.parse(JSON.stringify(value));
const legacy = formContext.current();
const custom = ["  ^custom$ ", "a\nb", `${defaultRules[0]} `, "a\nb"];
legacy.commandWhitelist = ["^ls", "^pwd$"];
legacy.commandBlacklist = [defaultRules[1], ...custom];
runForm('renderForm(); updateFromForm({target: $("#f-host")})');
assert.ok(!Object.hasOwn(legacy, "blockedCommands") && !Object.hasOwn(legacy, "checkScripts"));
assert.deepEqual(legacy.commandBlacklist, [defaultRules[1], ...custom]);
assert.match(formField("#migration-diff").textContent, /shutdown/);
assert.deepEqual(plain(runForm("newRules()")), { blockedCommands: defaults.blockedCommands, checkScripts: true });
assert.equal(formField("#f-blockedCommands").children.length, 11);
runForm("migrateRules()");
assert.deepEqual(plain(legacy.blockedCommands), ["shutdown"]);
assert.equal(legacy.checkScripts, true);
assert.deepEqual(plain(legacy.commandBlacklist), custom);
assert.deepEqual(legacy.commandWhitelist, ["^ls", "^pwd$"]);
assert.equal(runForm("migrationPlan(current())"), null);
legacy.commandBlacklist = [...defaultRules];
legacy.blockedCommands = ["dd", "rm"];
legacy.checkScripts = false;
runForm("migrateRules()");
assert.deepEqual(plain(legacy.blockedCommands), ["dd", ...defaults.blockedCommands]);
assert.equal(legacy.checkScripts, false);
assert.ok(!Object.hasOwn(legacy, "commandBlacklist"));
runForm('for (const blocked of [...current().blockedCommands]) updateRules(current(), {dataset:{blocked},checked:false})');
const savedRule = plain(runForm("ordered(current())"));
assert.deepEqual(savedRule.blockedCommands, []);
assert.equal(savedRule.checkScripts, false);
for (const [fields, valid] of [
  [{ blockedCommands: [], checkScripts: true }, true],
  [{ blockedCommands: null }, false], [{ blockedCommands: "rm" }, false],
  [{ checkScripts: null }, false]
]) {
  formContext.ruleInput = JSON.stringify([{ ...savedRule, ...fields }]);
  assert.equal(runForm("validateConnections(JSON.parse(ruleInput)).ok"), valid);
}
const testCommand = formField("#rule-command");
testCommand.value = "bash demo.sh";
let finishRuleTest;
formContext.apiRequest = (path, options) => {
  assert.equal(path, "/api/rules/test");
  assert.deepEqual(JSON.parse(options.body), { command: testCommand.value, blockedCommands: [], checkScripts: false, commandWhitelist: legacy.commandWhitelist, commandBlacklist: [] });
  return new Promise(resolve => { finishRuleTest = resolve; });
};
const staleRuleTest = runForm("testRules()");
runForm("renderForm()");
finishRuleTest({ ok: true, pendingScripts: [] });
await staleRuleTest;
assert.equal(formField("#rule-result").textContent, "");
assert.equal(formField("#test-rules").disabled, false);
for (const [response, message] of [
  [{ ok: true, pendingScripts: [] }, /本地规则通过/],
  [{ ok: true, pendingScripts: ["demo.sh"] }, /尚需远端检查.*\ndemo\.sh/],
  [{ ok: false, error: "命中黑名单" }, /命中黑名单/]
]) {
  testCommand.value = "bash demo.sh";
  formContext.apiRequest = async () => response;
  await runForm("testRules()");
  assert.match(formField("#rule-result").textContent, message);
  assert.deepEqual(plain(runForm("ordered(current())")), savedRule);
}

// 删除只改内存草稿。取消和仅剩一个连接时都必须保持原样。
const deletion = vm.createContext({
  connections: [{ name: "first" }, { name: "second" }], selected: 0,
  current() { return deletion.connections[deletion.selected]; },
  window: { confirm: () => false },
  commitPendingJsonSource: () => true, markDirty() {}, renderAll() {}, toast() {}
});
vm.runInContext(extractSection("    function deleteConnection()", "    function parseAndValidateSource(", "删除连接"), deletion);
deletion.deleteConnection();
assert.equal(deletion.connections.length, 2);
deletion.window.confirm = () => true;
deletion.deleteConnection();
deletion.deleteConnection();
assert.deepEqual(deletion.connections, [{ name: "second" }]);
assert.equal(deletion.selected, 0);
// 普通字段改动和新增连接也要显示未保存状态，不能只看密码草稿。
const dirtyContext = vm.createContext({
  savedByItem: new WeakMap(), secretUi: new WeakMap(), SECRET_KINDS: [], ordered: value => value
});
vm.runInContext(extractSection("    function connectionChanged(", "    function markDirty(", "连接改动标记"), dirtyContext);
const original = { name: "server", host: "one" };
assert.equal(dirtyContext.connectionChanged(original), true);
dirtyContext.savedByItem.set(original, { ...original });
assert.equal(dirtyContext.connectionChanged(original), false);
original.host = "two";
assert.equal(dirtyContext.connectionChanged(original), true);
// 当前连接可引用同组跳板机，旁边未完成的新草稿不应锁住源码面板。
vm.runInContext(`
  let selected = 0, jsonScope = "current";
  let connections = [
    {name:"target", host:"host", username:"user", privateKey:"key", jumpHost:"jump"},
    {name:"jump", host:"gateway", username:"user", privateKey:"key"},
    {name:"draft", host:""}
  ];
  const jsonSource = {value:"unchanged", classList:{contains:()=>true}};
  function jsonText() { return "unchanged"; }
  function applySource() { return false; }
  ${extractSection("    function parseAndValidateSource(", "    function renderJsonStatus(", "源码校验")}
  ${extractSection("    function commitPendingJsonSource()", "    // JSON 解析会替换对象", "退出源码")}
`, context);
assert.equal(vm.runInContext("commitPendingJsonSource()", context), true);
const checkSource = patch => {
  context.patch = patch;
  return vm.runInContext("parseAndValidateSource(JSON.stringify({...connections[0], ...patch})).ok", context);
};
assert.equal(checkSource({host:"edited"}), true);
assert.equal(checkSource({name:"jump"}), false);
assert.equal(checkSource({jumpHost:"missing"}), false);
assert.equal(checkSource({port:"invalid"}), false);
assert.equal(vm.runInContext("validateConnections(connections).ok", context), false);
assert.equal(vm.runInContext('jsonScope = "all"; parseAndValidateSource(JSON.stringify(connections)).ok', context), false);
assert.equal(vm.runInContext("commitPendingJsonSource()", context), true);
// 编译整个页面脚本，并验证首次信任流程的关键异步边界。
new vm.Script(html.match(/<script>([\s\S]*?)<\/script>/)[1]);
const trustFlowSource = extractSection("    function hostTrustRequest(", "    async function testConnection()", "主机信任流程");
const challenge = { connection: "server", host: "127.0.0.1", port: 22, fingerprint: "SHA256:test" };
async function checkTrustFlow({ responses, approved = true, invalidateAt, failAt, snapshot = { connection: "server", connections: [{ name: "server", host: "127.0.0.1" }], passwordUpdates: [] } }) {
  const requests = [];
  const statuses = [];
  let valid = true;
  const flowContext = vm.createContext({
    apiRequest: async (url, options) => {
      const body = JSON.parse(options.body);
      requests.push({ url, body });
      // 按后端的连接范围约束拒绝无关草稿，避免模拟成功掩盖授权请求冲突。
      const target = body.connections.find(item => item.name === body.name);
      if (body.passwordUpdates.some(update => update.name !== body.name && update.name !== target?.jumpHost)) {
        throw new Error("临时密码只能用于当前连接或跳板机");
      }
      if (invalidateAt === requests.length) valid = false;
      if (failAt === requests.length) throw new Error("登记失败");
      return responses.shift();
    },
    confirmHostTrust: async () => {
      if (invalidateAt === "confirm") valid = false;
      return approved;
    },
    setTestStatus: (...args) => statuses.push(args)
  });
  vm.runInContext(`${trustFlowSource}; this.run = testAndTrustConnection;`, flowContext);
  let error;
  try {
    await flowContext.run(snapshot, () => valid);
  } catch (caught) { error = caught.message; }
  return { requests, statuses, error };
}
const unknown = () => ({ ok: false, unknownHostKey: challenge });
const accepted = await checkTrustFlow({ responses: [unknown(), { ok: true }, { ok: true }] });
assert.deepEqual(accepted.requests.map(item => item.url), ["/api/connections/test", "/api/connections/trust-host", "/api/connections/test"]);
assert.equal(accepted.requests[1].body.fingerprint, challenge.fingerprint);
assert.deepEqual(accepted.requests[0].body, accepted.requests[2].body);
assert.deepEqual(accepted.statuses.at(-1), ["连接成功", "success"]);
const cancelled = await checkTrustFlow({ responses: [unknown()], approved: false });
assert.equal(cancelled.requests.length, 1);
assert.match(cancelled.statuses.at(-1)[0], /已取消信任/);
for (const invalidateAt of [1, "confirm", 2]) {
  const stale = await checkTrustFlow({ responses: [unknown(), { ok: true }], invalidateAt });
  assert.equal(stale.requests.length, invalidateAt === 2 ? 2 : 1);
  assert.ok(!stale.statuses.some(([message]) => message === "连接成功"));
}
const changed = await checkTrustFlow({ responses: [{ ok: false, error: "公钥不符" }] });
assert.equal(changed.requests.length, 1);
assert.deepEqual(changed.statuses.at(-1), ["连接失败：公钥不符", "failure"]);
const failed = await checkTrustFlow({ responses: [unknown()], failAt: 2 });
assert.equal(failed.error, "登记失败");
assert.equal(failed.requests.length, 2);
const jumpSnapshot = {
  name: "server",
  connections: [
    { name: "server", host: "127.0.0.1", jumpHost: "jump" },
    { name: "jump", host: "127.0.0.2" }
  ],
  passwordUpdates: [
    { name: "server", value: "target-draft" },
    { name: "jump", value: "jump-draft" }
  ]
};
const jumpBefore = structuredClone(jumpSnapshot);
const jump = await checkTrustFlow({ responses: [{ ok: false, unknownHostKey: { ...challenge, connection: "jump" } }, { ok: true }, unknown(), { ok: true }, { ok: true }], snapshot: jumpSnapshot });
assert.equal(jump.error, undefined);
assert.equal(jump.requests[1].body.name, "jump");
assert.deepEqual(jump.requests[1].body.passwordUpdates, [jumpBefore.passwordUpdates[1]]);
assert.equal(jump.requests[3].body.name, "server");
assert.deepEqual(jump.requests[3].body.passwordUpdates, jumpBefore.passwordUpdates);
assert.deepEqual(jump.requests[0].body, jump.requests[2].body);
assert.deepEqual(jump.requests[0].body, jump.requests[4].body);
assert.deepEqual(jumpSnapshot, jumpBefore);
assert.deepEqual(jump.statuses.at(-1), ["连接成功", "success"]);
const targetDraftOnly = await checkTrustFlow({
  responses: [{ ok: false, unknownHostKey: { ...challenge, connection: "jump" } }, { ok: true }, { ok: true }],
  snapshot: { ...jumpBefore, passwordUpdates: [jumpBefore.passwordUpdates[0]] }
});
assert.equal(targetDraftOnly.error, undefined);
assert.deepEqual(targetDraftOnly.requests[1].body.passwordUpdates, []);
assert.deepEqual(targetDraftOnly.requests[2].body.passwordUpdates, [jumpBefore.passwordUpdates[0]]);
assert.deepEqual(targetDraftOnly.statuses.at(-1), ["连接成功", "success"]);
// 回归：已废弃的 allowedLocalPaths 必须在加载时剥离，否则旧配置会因“不支持字段”卡死编辑器。
const retiredContext = vm.createContext({});
vm.runInContext(retiredFieldsSource, retiredContext);
retiredContext.items = [
  { name: "a", host: "h", allowedLocalPaths: ["./x"] },
  { name: "b" }
];
vm.runInContext("stripRetiredFields(items)", retiredContext);
assert.equal(retiredContext.items[0].allowedLocalPaths, undefined);
assert.equal(retiredContext.items[0].host, "h");
assert.deepEqual(JSON.parse(JSON.stringify(retiredContext.items[1])), { name: "b" });
assert.equal(vm.runInContext("stripRetiredFields(undefined)", retiredContext), undefined);
console.log(`编辑器前端配置契约检查通过（${cases.length} 个样例，含命令规则、迁移、主机信任流程与废弃字段剥离）`);
